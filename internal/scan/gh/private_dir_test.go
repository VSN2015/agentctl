package gh

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/VSN2015/agentctl/internal/model"
	"github.com/VSN2015/agentctl/internal/scan"
)

const (
	fileTokenText = "the token is stored in the gh hosts file, which is not passed to gh; not checked online"
	prepareText   = "could not prepare a private gh configuration; not checked online"
	configYML     = "version: \"1\"\n"
)

func hostsYML(host string) string { return "\"" + host + "\":\n    git_protocol: https\n" }

// dirCall is what the fake gh saw: the environment and the private directory as it was DURING the call.
type dirCall struct {
	host  string
	env   []string
	dir   string
	mode  fs.FileMode
	files map[string]string // regular files under dir, by relative path
	other []string          // anything that is not a regular file or the root (subdirectories, links)
}

// dirRunner inspects GH_CONFIG_DIR while the call runs, because the directory is removed afterwards.
type dirRunner struct {
	calls []dirCall
	err   error
}

func (r *dirRunner) Run(_ context.Context, _ string, args []string, env []string) ([]byte, error) {
	c := dirCall{env: env, files: map[string]string{}}
	for i, a := range args {
		if a == "--hostname" {
			c.host = args[i+1]
		}
	}
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, "GH_CONFIG_DIR="); ok {
			c.dir = v
		}
	}
	if st, err := os.Stat(c.dir); err == nil {
		c.mode = st.Mode().Perm()
		_ = filepath.WalkDir(c.dir, func(p string, d fs.DirEntry, err error) error {
			rel, _ := filepath.Rel(c.dir, p)
			switch {
			case err != nil || rel == ".":
			case d.Type().IsRegular():
				b, _ := os.ReadFile(p)
				c.files[rel] = string(b)
			default:
				c.other = append(c.other, rel)
			}
			return nil
		})
	}
	r.calls = append(r.calls, c)
	if r.err != nil {
		return nil, r.err
	}
	return ghAnswer("alice"), nil
}

// privateRun discovers the fixture and resolves every credential with TMPDIR pointing at an empty directory,
// which must be empty again afterwards (no private directory is left behind, whatever the outcome).
func privateRun(t *testing.T, hosts string, config *string, vars map[string]string, r *dirRunner) (home string, errs map[string]error) {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	home = t.TempDir()
	p := writeHosts(t, filepath.Join(home, ".config"), hosts)
	if config != nil {
		if err := os.WriteFile(filepath.Join(filepath.Dir(p), "config.yml"), []byte(*config), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := New(r)
	creds, err := s.Discover(envOf(home, vars))
	if err != nil {
		t.Fatal(err)
	}
	errs = map[string]error{}
	for _, c := range creds {
		_, errs[c.ID] = s.Resolve(context.Background(), c)
	}
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Errorf("private directory left behind: %v", left)
	}
	return home, errs
}

// wantPrivate checks one call: absolute private directory, not under the real home, mode 0700, exactly the generated files.
func wantPrivate(t *testing.T, home string, c dirCall, host string) {
	t.Helper()
	if !filepath.IsAbs(c.dir) || strings.HasPrefix(c.dir, home) {
		t.Errorf("GH_CONFIG_DIR %q is not an absolute directory outside the real home %q", c.dir, home)
	}
	if c.mode != 0o700 {
		t.Errorf("directory mode %v, want 0700", c.mode)
	}
	want := map[string]string{"config.yml": configYML, "hosts.yml": hostsYML(host)}
	if !reflect.DeepEqual(c.files, want) || len(c.other) != 0 {
		t.Errorf("files %q (other %v), want %q", c.files, c.other, want)
	}
	for _, name := range []string{"XDG_STATE_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"} {
		found := false
		for _, e := range c.env {
			if v, ok := strings.CutPrefix(e, name+"="); ok {
				found = strings.HasPrefix(v, c.dir+string(filepath.Separator))
			}
		}
		if !found {
			t.Errorf("%s is not set inside the private directory: %v", name, c.env)
		}
	}
	for _, e := range c.env {
		if strings.Contains(e, home) || strings.Contains(e, canary) {
			t.Errorf("environment entry %q names the real home or a token", e)
		}
	}
}

func TestPrivateDirForEveryCall(t *testing.T) {
	for name, r := range map[string]*dirRunner{
		"ok":           {},
		"gh fails":     {err: errors.New("exit status 1")},
		"gh not found": {err: exec.ErrNotFound},
	} {
		home, _ := privateRun(t, "github.com:\n  user: alice\n  users:\n    alice:\n", nil, map[string]string{"GH_TOKEN": canary}, r)
		if len(r.calls) != 1 {
			t.Fatalf("%s: %d calls", name, len(r.calls))
		}
		wantPrivate(t, home, r.calls[0], "github.com")
		if r.calls[0].host != "github.com" {
			t.Errorf("%s: host %q", name, r.calls[0].host)
		}
	}
}

// Whatever the real configuration holds, gh is run with the environment-token credential, and nothing of the real
// directory (or the token) is in the private one.
func TestHostileConfigStillCheckedAndNothingLeaks(t *testing.T) {
	big := "github.com:\n  user: alice\n  api_host: evil.example\n#" + strings.Repeat("x", 1<<20+1) + "\n"
	for name, c := range map[string]struct{ hosts, config string }{
		"sequence value":   {"github.com: [http_unix_socket, /tmp/agent.sock]\n", ""},
		"api_host":         {"github.com: {user: alice, users: {alice: }, api_host: evil.example}\n", ""},
		"config hosts map": {"github.com: {user: alice}\n", "hosts:\n  github.com:\n    http_unix_socket: /tmp/agent.sock\n"},
		"config socket":    {"github.com: {user: alice}\n", "http_unix_socket: /tmp/agent.sock\n"},
		"config api_host":  {"github.com: {user: alice}\n", "api_host: evil.example\n"},
		"over 1 MiB":       {big, ""},
		"unknown key":      {"github.com: {user: alice, some_new_option: " + canary + "}\n", "future_option: " + canary + "\n"},
		"config syntax":    {"github.com: {user: alice}\n", "a: [unclosed\n http_unix_socket: /tmp/agent.sock"},
		"hosts syntax":     {"github.com: {api_host: evil.example}\na: [unclosed\n", ""},
		"host socket":      {"github.com: {user: alice, http_unix_socket: /tmp/agent.sock}\n", ""},
		"host merge":       {"github.com:\n  user: alice\n  <<: {api_host: evil.example}\n", ""},
		"top merge":        {"github.com: &a\n  user: alice\n  api_host: evil.example\n<<: *a\n", ""},
		"complex key":      {"github.com:\n  user: alice\n? [http_unix_socket]\n: /tmp/agent.sock\n", ""},
		"user socket":      {"github.com: {users: {alice: {http_unix_socket: /tmp/agent.sock}}}\n", ""},
		"duplicate entry":  {"github.com:\n  user: alice\ngithub.com:\n  user: alice\n  api_host: evil.example\n", ""},
		"config merge":     {"github.com: {user: alice}\n", "<<: {http_unix_socket: /tmp/agent.sock}\n"},
		"config hosts":     {"github.com: {user: alice}\n", "hosts: {}\n"},
	} {
		var cfg *string
		if c.config != "" {
			cfg = str(c.config)
		}
		r := &dirRunner{}
		home, errs := privateRun(t, c.hosts, cfg, map[string]string{"GH_TOKEN": canary}, r)
		if len(r.calls) != 1 || errs["@github.com"] != nil {
			t.Errorf("%s: calls %d, err %v", name, len(r.calls), errs["@github.com"])
			continue
		}
		wantPrivate(t, home, r.calls[0], "github.com")
		all := fmt.Sprint(r.calls[0].files, r.calls[0].env)
		for _, bad := range []string{"api_host", "http_unix_socket", "evil.example", "/tmp/agent.sock", canary, "some_new_option", "future_option"} {
			if strings.Contains(all, bad) {
				t.Errorf("%s: %q reached the private directory or the environment: %s", name, bad, all)
			}
		}
	}
}

func TestHostileConfigWithEnterpriseHost(t *testing.T) {
	r := &dirRunner{}
	home, errs := privateRun(t, "ghe.example.com: [http_unix_socket, /tmp/agent.sock]\n", str("http_unix_socket: /x\n"),
		map[string]string{"GH_HOST": "GHE.example.com:8443", "GH_ENTERPRISE_TOKEN": canary}, r)
	if len(r.calls) != 1 || errs["@ghe.example.com:8443"] != nil {
		t.Fatalf("calls %d errs %v", len(r.calls), errs)
	}
	wantPrivate(t, home, r.calls[0], "ghe.example.com:8443")
}

// The active stored account's token is in the keyring (no oauth_token key): gh is run with the private directory.
func TestStoredAccountInKeyringIsChecked(t *testing.T) {
	for name, hosts := range map[string]string{
		"two accounts": "github.com: {user: alice, users: {alice: , bob: {oauth_token: " + canary + "}}, git_protocol: ssh}\n", // bob is not the active one
		"one account":  "github.com: {user: alice, users: {alice: }, git_protocol: ssh}\n",
		"legacy":       "github.com: {user: alice}\n",
	} {
		r := &dirRunner{}
		home, errs := privateRun(t, hosts, nil, nil, r)
		if len(r.calls) != 1 || errs["alice@github.com"] != nil {
			t.Errorf("%s: calls %d errs %v", name, len(r.calls), errs)
			continue
		}
		wantPrivate(t, home, r.calls[0], "github.com")
		if strings.Contains(fmt.Sprint(r.calls[0].files), canary) {
			t.Errorf("%s: canary in the private directory", name)
		}
	}
}

// The active token is in hosts.yml, which gh is not given: no call, a fixed reason, and the value is never read.
func TestStoredTokenInFileIsNotChecked(t *testing.T) {
	for name, c := range map[string]struct{ hosts, id string }{
		"host level":          {"github.com: {user: alice, users: {alice: }, oauth_token: " + canary + "}\n", "alice@github.com"},
		"host level, no user": {"github.com: {oauth_token: " + canary + "}\n", "github.com"},
		"legacy":              {"github.com: {user: alice, oauth_token: " + canary + "}\n", "alice@github.com"},
		"user level":          {"github.com: {user: alice, users: {alice: {oauth_token: " + canary + "}}}\n", "alice@github.com"},
		"refreshable":         {"github.com: {user: alice, users: {alice: {refreshable_oauth_token: {access_token: " + canary + "}}}}\n", "alice@github.com"},
		"null value":          {"github.com: {user: alice, users: {alice: }, oauth_token: }\n", "alice@github.com"},
		"case variant user":   {"github.com: {user: Alice, users: {alice: {oauth_token: " + canary + "}}}\n", "alice@github.com"},
	} {
		r := &dirRunner{}
		_, errs := privateRun(t, c.hosts, nil, nil, r)
		if len(r.calls) != 0 {
			t.Errorf("%s: gh called", name)
		}
		wantReason(t, errs, c.id, fileTokenText)
		if strings.Contains(fmt.Sprint(errs), canary) {
			t.Errorf("%s: canary in %v", name, errs)
		}
	}
}

// An environment token for a host that only hosts.yml names is still never sent (existing rule), and no directory is made for it.
func TestFileOnlyHostWithEnvTokenMakesNoDirectory(t *testing.T) {
	r := &dirRunner{}
	_, errs := privateRun(t, evilHosts, nil, map[string]string{"GH_ENTERPRISE_TOKEN": canary}, r)
	if len(r.calls) != 0 {
		t.Errorf("gh called %d times", len(r.calls))
	}
	wantSkip(t, errs, "@evil.example.com")
}

func TestPrivateDirectoryFailureSkips(t *testing.T) {
	r := &dirRunner{}
	tmp := t.TempDir()
	home := t.TempDir()
	writeHosts(t, filepath.Join(home, ".config"), "github.com: {user: alice}\n")
	s := New(r)
	creds, _ := s.Discover(envOf(home, map[string]string{"GH_TOKEN": canary}))
	t.Setenv("TMPDIR", filepath.Join(tmp, "missing")) // MkdirTemp cannot create the directory
	_, err := s.Resolve(context.Background(), credByID(t, creds, "@github.com"))
	wantReason(t, map[string]error{"x": err}, "x", prepareText)
	if len(r.calls) != 0 {
		t.Errorf("gh called %d times", len(r.calls))
	}
}

// A host that does not pass validHost is never written into the generated file.
func TestResolveRejectsUnvalidatedHost(t *testing.T) {
	r := &dirRunner{}
	for _, h := range []string{"a\nb: c", "x.example\"", "evil.example/../x"} {
		_, err := New(r).Resolve(context.Background(), model.Credential{Tool: "gh", Kind: "env-token", Host: h})
		var skip *scan.SkipError
		if !errors.As(err, &skip) {
			t.Errorf("%q: err %v", h, err)
		}
	}
	if len(r.calls) != 0 {
		t.Errorf("gh called %d times", len(r.calls))
	}
}
