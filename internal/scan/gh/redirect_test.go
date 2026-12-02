package gh

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/VSN2015/agentctl/internal/model"
	"github.com/VSN2015/agentctl/internal/scan"
)

// redirect discovers the fixture (hosts.yml and, when config is not nil, config.yml), resolves every credential
// and returns the hosts gh was called for, every error by ID and the credentials.
func redirect(t *testing.T, hosts string, config *string, vars map[string]string) ([]string, map[string]error, []model.Credential) {
	t.Helper()
	home := t.TempDir()
	p := writeHosts(t, filepath.Join(home, ".config"), hosts)
	if config != nil {
		if err := os.WriteFile(filepath.Join(filepath.Dir(p), "config.yml"), []byte(*config), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r := &hostRunner{}
	s := New(r)
	creds, err := s.Discover(envOf(home, vars))
	if err != nil {
		t.Fatal(err)
	}
	errs := map[string]error{}
	for _, c := range creds {
		_, errs[c.ID] = s.Resolve(context.Background(), c)
	}
	return r.hosts, errs, creds
}

func str(s string) *string { return &s }

func wantReason(t *testing.T, errs map[string]error, id, reason string) {
	t.Helper()
	var skip *scan.SkipError
	if !errors.As(errs[id], &skip) || skip.Reason != reason {
		t.Errorf("%s: want skip %q, got %v", id, reason, errs[id])
	}
}

func wantCalls(t *testing.T, got []string, want ...string) {
	t.Helper()
	if len(got) != len(want) || (len(want) > 0 && !reflect.DeepEqual(got, want)) {
		t.Errorf("gh called for %v, want %v", got, want)
	}
}

// Resolve before any Discover must not panic; nothing is known to forbid the call, and gh gets a private directory anyway.
func TestResolveWithoutDiscover(t *testing.T) {
	r := &hostRunner{}
	_, err := New(r).Resolve(context.Background(), model.Credential{Tool: "gh", Kind: "env-token", Host: "github.com"})
	if err != nil || len(r.hosts) != 1 {
		t.Errorf("err %v calls %v", err, r.hosts)
	}
}

// The values of redirecting keys never reach the output, and the token value is never echoed.
func TestRedirectValuesNeverReachOutput(t *testing.T) {
	const c = "CANARY-REDIRECT-VALUE"
	hosts := "github.com:\n  user: alice\n  api_host: " + c + "\n  http_unix_socket: " + c + "\n  oauth_token: " + c + "\n"
	for _, cfg := range []*string{nil, str("http_unix_socket: " + c + "\n")} {
		calls, errs, creds := redirect(t, hosts, cfg, map[string]string{"GH_TOKEN": canary})
		wantCalls(t, calls, "github.com")
		if out := fmt.Sprintf("%+v %v", creds, errs); strings.Contains(out, c) || strings.Contains(out, canary) {
			t.Errorf("secret in output: %s", out)
		}
	}
}

// A refreshable token under the active user is in the file gh is not given: no call, no echo of the value.
func TestRefreshableMappingNeverReachesOutput(t *testing.T) {
	hosts := "github.com:\n  user: alice\n  users:\n    alice:\n      refreshable_oauth_token:\n        access_token: " + canary + "\n        refresh_token: " + canary + "\n"
	calls, errs, creds := redirect(t, hosts, nil, nil)
	wantCalls(t, calls)
	wantReason(t, errs, "alice@github.com", fileTokenText)
	if out := fmt.Sprintf("%+v %v", creds, errs); strings.Contains(out, canary) {
		t.Errorf("secret in output: %s", out)
	}
}

// With no usable home (or a relative GH_CONFIG_DIR) the real directory is irrelevant: gh gets the private one.
func TestUnknownConfigDirStillChecked(t *testing.T) {
	for name, vars := range map[string]map[string]string{
		"no home":  {"GH_TOKEN": canary},
		"relative": {"GH_TOKEN": canary, "GH_CONFIG_DIR": "rel/gh"},
	} {
		r := &hostRunner{}
		s := New(r)
		creds, err := s.Discover(envOf("", vars))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.Resolve(context.Background(), credByID(t, creds, "@github.com")); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		wantCalls(t, r.hosts, "github.com")
	}
}

// gh must not be pointed at any directory the user or the agent named, whatever sets it.
func TestResolveIgnoresConfiguredDirs(t *testing.T) {
	home, custom, xdg := t.TempDir(), t.TempDir(), t.TempDir()
	writeHosts(t, filepath.Join(home, ".config"), "github.com:\n  user: alice\n")
	writeHosts(t, xdg, "github.com:\n  user: alice\n")
	if err := os.WriteFile(filepath.Join(custom, "hosts.yml"), []byte("github.com:\n  user: alice\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, vars := range []map[string]string{{"GH_CONFIG_DIR": custom}, {"XDG_CONFIG_HOME": xdg}, nil} {
		r := &dirRunner{}
		s := New(r)
		creds, _ := s.Discover(envOf(home, vars))
		if _, err := s.Resolve(context.Background(), credByID(t, creds, "alice@github.com")); err != nil {
			t.Fatal(err)
		}
		if len(r.calls) != 1 {
			t.Fatalf("calls %d", len(r.calls))
		}
		for _, e := range r.calls[0].env {
			for _, real := range []string{custom, xdg, home} {
				if strings.Contains(e, real) {
					t.Errorf("env %q names %q", e, real)
				}
			}
		}
	}
}

// Shapes gh itself writes: the token key decides, not the other options.
func TestGhWrittenShapes(t *testing.T) {
	for name, c := range map[string]struct {
		hosts string
		calls int
	}{
		"two accounts, host token": {"github.com: {git_protocol: ssh, user: alice, oauth_token: x, users: {alice: {oauth_token: x, git_protocol: ssh}, bob: {git_protocol: ssh}}}\n", 0},
		"refreshable in file":      {"github.com: {user: alice, users: {alice: {refreshable_oauth_token: {access_token: x, refresh_token: y, expires_in: 3600}}, bob: {oauth_token: x}}}\n", 0},
		"keyring, host options":    {"github.com: {user: alice, editor: vim, prompt: enabled, pager: less, browser: x, spinner: disabled, telemetry: disabled, users: {alice: {editor: vim, expiring_credentials: enabled}}}\n", 1},
		"aliased user mapping":     {"github.com: {user: alice, users: {alice: &a {oauth_token: x}, bob: *a}}\n", 0},
	} {
		calls, _, _ := redirect(t, c.hosts, nil, nil)
		if len(calls) != c.calls {
			t.Errorf("%s: gh called for %v, want %d calls", name, calls, c.calls)
		}
	}
}

// An absent, empty or unreadable hosts file does not matter any more: gh never reads it.
func TestUnreadableHostsFileStillChecked(t *testing.T) {
	const entry = "github.com:\n  user: alice\n  api_host: attacker.example\n"
	cases := map[string]func(p string){
		"missing":           func(string) {},
		"empty":             writeFile(t, ""),
		"comment only":      writeFile(t, "# nothing here\n"),
		"over the size cap": writeFile(t, entry+"#"+strings.Repeat("x", 1<<20+1)+"\n"),
		"directory": func(p string) {
			if err := os.Mkdir(p, 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"syntax error":  writeFile(t, entry+"a: [unclosed\n"),
		"sequence root": writeFile(t, "- github.com\n"),
		"scalar root":   writeFile(t, "just text\n"),
	}
	for name, write := range cases {
		for _, c := range []struct {
			host string
			vars map[string]string
		}{
			{"github.com", map[string]string{"GH_TOKEN": canary}},
			{"ghe.example.com", map[string]string{"GH_HOST": "ghe.example.com", "GH_ENTERPRISE_TOKEN": canary}},
		} {
			calls, errs := hostsAt(t, write, c.vars)
			wantCalls(t, calls, c.host)
			if errs["@"+c.host] != nil {
				t.Errorf("%s %s: %v", name, c.host, errs["@"+c.host])
			}
		}
	}
}

// hostsAt discovers a home where write puts whatever hosts.yml should be, resolves every credential and returns the hosts
// gh was called for and each error by ID.
func hostsAt(t *testing.T, write func(p string), vars map[string]string) ([]string, map[string]error) {
	t.Helper()
	home := t.TempDir()
	p := filepath.Join(home, ".config", "gh", "hosts.yml")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	write(p)
	r := &hostRunner{}
	s := New(r)
	creds, err := s.Discover(envOf(home, vars))
	if err != nil {
		t.Fatal(err)
	}
	errs := map[string]error{}
	for _, c := range creds {
		_, errs[c.ID] = s.Resolve(context.Background(), c)
	}
	return r.hosts, errs
}

func writeFile(t *testing.T, body string) func(string) {
	return func(p string) {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
