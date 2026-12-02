package gh

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/VSN2015/agentctl/internal/model"
	"github.com/VSN2015/agentctl/internal/scan"
)

// Resolve runs one read-only `gh api user` call against the credential's host.
//
// gh never reads the real configuration directory: the AI agent being audited can write there (api_host, http_unix_socket,
// hosts: in config.yml, anything a newer gh adds), and the two programs' YAML readers disagree about what such a file means.
// gh runs with GH_CONFIG_DIR pointing at a fresh private directory that holds only text agentctl writes (see privateConfig).
// The token still comes from the environment or the system keyring; agentctl never reads or passes one.
func (s *Scanner) Resolve(ctx context.Context, c model.Credential) (*model.Resolution, error) {
	switch {
	case c.Host == "":
		return nil, &scan.SkipError{Reason: "no host to query"}
	case c.Kind != "env-token" && !(c.Kind == "file-host" && !s.envHost[c.Host]):
		return nil, nil // gh answers for another token; leave this one unchecked, without a note
	case !validHost.MatchString(c.Host): // the name is written into the private hosts file
		return nil, &scan.SkipError{Reason: "invalid host name; not checked online"}
	case c.Kind == "env-token" && s.unnamed[c.Host]: // never send the user's token to a host only hosts.yml names
		return nil, &scan.SkipError{Reason: "the host comes only from the gh hosts file; set GH_HOST to check it online"}
	case c.Kind == "file-host" && s.fileToken[c.Host]: // the private directory cannot supply it
		return nil, &scan.SkipError{Reason: "the token is stored in the gh hosts file, which is not passed to gh; not checked online"}
	}
	dir, err := privateConfig(c.Host)
	if err != nil {
		return nil, &scan.SkipError{Reason: "could not prepare a private gh configuration; not checked online"}
	}
	defer os.RemoveAll(dir)
	// ExecRunner inherits the parent environment (scan/runner.go:27), so a GH_TOKEN set for agentctl is what gh uses here.
	// XDG_* keep gh's state, data and cache (update state, refresh lock, extensions) out of the real home too.
	// GH_TELEMETRY=0: the private config cannot carry the user's own telemetry setting, so never send any.
	out, err := s.run.Run(ctx, "gh", []string{"api", "-i", "--hostname", c.Host, "user"}, []string{
		"GH_NO_UPDATE_NOTIFIER=1", "GH_PROMPT_DISABLED=1", "GH_TELEMETRY=0", "GH_CONFIG_DIR=" + dir,
		"XDG_STATE_HOME=" + filepath.Join(dir, "state"), "XDG_DATA_HOME=" + filepath.Join(dir, "data"), "XDG_CACHE_HOME=" + filepath.Join(dir, "cache")})
	if errors.Is(err, exec.ErrNotFound) {
		return nil, &scan.SkipError{Reason: "gh not installed"}
	}
	if err != nil { // raw output may hold response text; report only the fact
		return nil, errors.New("gh api user failed")
	}
	login, scopes, readable, err := ParseAPIResponse(out)
	if err != nil {
		return nil, err
	}
	// GitHub logins are case-insensitive.
	// shortcut: a host entry with no known user accepts any login; tighten if gh starts exposing the account name offline.
	if c.Kind == "file-host" && c.Identity != "" && !strings.EqualFold(login, c.Identity) {
		return nil, errors.New("gh answered for a different account than hosts.yml names")
	}
	return &model.Resolution{Identity: model.Sanitize(login), Scopes: scopes, ScopesReadable: readable}, nil
}

// ParseAPIResponse parses `gh api -i` output: status line, headers, blank line, JSON body.
// A missing X-Oauth-Scopes header means scopes are not readable (e.g. fine-grained tokens).
func ParseAPIResponse(raw []byte) (login string, scopes []string, scopesReadable bool, err error) {
	// gh prints the status line ending "\n", header lines ending "\r\n", then "\r\n" before the body.
	head, body, ok := bytes.Cut(raw, []byte("\n\r\n"))
	if !ok {
		return "", nil, false, errors.New("unexpected gh api output")
	}
	for _, line := range strings.Split(string(head), "\n")[1:] {
		name, val, found := strings.Cut(strings.TrimSuffix(line, "\r"), ":")
		if found && strings.EqualFold(strings.TrimSpace(name), "x-oauth-scopes") {
			scopesReadable, scopes = true, []string{}
			for _, s := range strings.Split(val, ",") {
				if s = strings.TrimSpace(s); s != "" {
					scopes = append(scopes, s)
				}
			}
		}
	}
	var u struct {
		Login string `json:"login"`
	}
	if json.Unmarshal(body, &u) != nil || u.Login == "" {
		return "", nil, false, errors.New("gh api output has no login")
	}
	return u.Login, scopes, scopesReadable, nil
}

// privateConfig creates the directory gh is run with (mode 0700, absolute, removed by the caller) and writes the only two
// files it holds. host has passed validHost, so quoting it is enough for YAML.
//   - hosts.yml: one entry for the host, so gh's authentication check passes; no user, no token, no other key. With no user
//     gh falls back to the keyring token stored for the host.
//   - config.yml: version "1", so a gh that still migrates old configuration at start-up (a network call) does not.
func privateConfig(host string) (string, error) {
	made, err := os.MkdirTemp("", "agentctl-gh-")
	if err != nil {
		return "", err
	}
	dir, err := filepath.Abs(made)
	if err != nil {
		os.RemoveAll(made)
		return "", err
	}
	for name, body := range map[string]string{
		"hosts.yml":  "\"" + host + "\":\n    git_protocol: https\n",
		"config.yml": "version: \"1\"\n",
	} {
		if err = os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			os.RemoveAll(dir)
			return "", err
		}
	}
	return dir, nil
}
