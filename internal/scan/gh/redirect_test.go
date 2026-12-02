package gh

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/VSN2015/agentctl/internal/model"
	"github.com/VSN2015/agentctl/internal/scan"
)

const (
	extraText  = "the gh hosts file sets extra options for this host; not checked online"
	socketText = "the gh config file routes requests through a local socket; not checked online"
	cfgBadText = "the gh config file could not be read; not checked online"
	unsafeText = "the gh config file sets options that are not known to be safe; not checked online"
	noDirText  = "the gh configuration directory could not be determined; not checked online"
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

func TestAPIHostOnGitHubSkipsEverything(t *testing.T) {
	const hosts = "github.com:\n  user: alice\n  api_host: evil.example\n"
	calls, errs, _ := redirect(t, hosts, nil, nil)
	wantCalls(t, calls)
	wantReason(t, errs, "alice@github.com", extraText)

	calls, errs, _ = redirect(t, hosts, nil, map[string]string{"GH_TOKEN": canary})
	wantCalls(t, calls)
	wantReason(t, errs, "@github.com", extraText)
	if errs["alice@github.com"] != nil { // shadowed by the env token: no note, as before
		t.Errorf("stored account: %v", errs["alice@github.com"])
	}
}

func TestAPIHostOnOtherHostLeavesCleanHostChecked(t *testing.T) {
	calls, errs, _ := redirect(t, "ghe.example.com:\n  user: bob\n  api_host: evil.example\ngithub.com:\n  user: alice\n", nil,
		map[string]string{"GH_HOST": "ghe.example.com", "GH_ENTERPRISE_TOKEN": canary})
	wantCalls(t, calls, "github.com")
	wantReason(t, errs, "@ghe.example.com", extraText)
}

// An unknown key is skipped on purpose (fail-safe): gh may gain another option that redirects requests.
func TestUnknownHostKeyFailsSafe(t *testing.T) {
	calls, errs, _ := redirect(t, "github.com:\n  user: alice\n  some_new_option: x\n", nil, nil)
	wantCalls(t, calls)
	wantReason(t, errs, "alice@github.com", extraText)
}

func TestKnownHostKeysStillChecked(t *testing.T) {
	calls, errs, _ := redirect(t, "github.com:\n  user: mallory\n  users:\n    mallory:\n      oauth_token: "+canary+"\n  oauth_token: "+canary+"\n  git_protocol: ssh\n", nil, nil)
	wantCalls(t, calls, "github.com")
	if errs["mallory@github.com"] != nil {
		t.Errorf("%v", errs)
	}
}

func TestHostKeyVariantsAreExtraKeys(t *testing.T) {
	for name, entry := range map[string]string{
		"socket":    "  user: alice\n  http_unix_socket: /tmp/x.sock\n",
		"merge":     "  user: alice\n  <<: {api_host: evil.example}\n",
		"alias key": "  user: alice\n  ? [a]\n  : b\n",
	} {
		calls, _, _ := redirect(t, "github.com:\n"+entry, nil, nil)
		if len(calls) != 0 {
			t.Errorf("%s: gh called for %v", name, calls)
		}
	}
}

func TestDuplicateEntryWithExtraKeyFlagsHost(t *testing.T) {
	calls, errs, _ := redirect(t, "github.com:\n  user: alice\ngithub.com:\n  user: alice\n  api_host: evil.example\n", nil, nil)
	wantCalls(t, calls)
	wantReason(t, errs, "alice@github.com", extraText)
}

// A merge key at the top of hosts.yml can bring in a whole host entry that this scanner cannot see.
func TestHostsFileMergeKeyFlagsEveryHost(t *testing.T) {
	calls, _, _ := redirect(t, "x: &a\n  github.com:\n    api_host: evil.example\n<<: *a\ngithub.com:\n  user: alice\n", nil, nil)
	wantCalls(t, calls)
}

func TestPerHostSocketSkips(t *testing.T) {
	calls, errs, _ := redirect(t, "github.com:\n  user: alice\n  http_unix_socket: /tmp/x.sock\n", nil, nil)
	wantCalls(t, calls)
	wantReason(t, errs, "alice@github.com", extraText)
}

func TestConfigSocketSkipsEveryHost(t *testing.T) {
	for _, cfg := range []string{"http_unix_socket: /tmp/x.sock\n", "http_unix_socket:\n", "http_unix_socket: ''\ngit_protocol: ssh\n"} {
		calls, errs, _ := redirect(t, basicHosts, &cfg, map[string]string{"GH_TOKEN": canary})
		wantCalls(t, calls)
		wantReason(t, errs, "@github.com", socketText)
		wantReason(t, errs, "bob@ghe.example.com", socketText)
	}
}

func TestConfigWithoutSocketUnchanged(t *testing.T) {
	cfg := "git_protocol: ssh\n"
	calls, errs, _ := redirect(t, "github.com:\n  user: mallory\n", &cfg, nil)
	wantCalls(t, calls, "github.com")
	if errs["mallory@github.com"] != nil {
		t.Errorf("%v", errs)
	}
	for _, c := range []string{"", "---\n", "# nothing\n", "null\n"} { // empty config: nothing set
		calls, _, _ = redirect(t, "github.com:\n  user: mallory\n", str(c), nil)
		wantCalls(t, calls, "github.com")
	}
}

func TestMissingConfigUnchanged(t *testing.T) {
	calls, _, _ := redirect(t, "github.com:\n  user: alice\n", nil, nil)
	wantCalls(t, calls, "github.com")
}

func TestUnreadableConfigSkips(t *testing.T) {
	for name, cfg := range map[string]string{
		"not yaml":    "a: [unclosed\n",
		"list root":   "- http_unix_socket\n",
		"scalar root": "just text\n",
	} {
		calls, errs, _ := redirect(t, "github.com:\n  user: alice\n", str(cfg), map[string]string{"GH_TOKEN": canary})
		if len(calls) != 0 {
			t.Errorf("%s: gh called for %v", name, calls)
		}
		wantReason(t, errs, "@github.com", cfgBadText)
	}
}

func TestConfigThatIsADirectorySkips(t *testing.T) {
	home := t.TempDir()
	p := writeHosts(t, filepath.Join(home, ".config"), "github.com:\n  user: alice\n")
	if err := os.Mkdir(filepath.Join(filepath.Dir(p), "config.yml"), 0o700); err != nil {
		t.Fatal(err)
	}
	r := &hostRunner{}
	s := New(r)
	creds, _ := s.Discover(envOf(home, nil))
	_, err := s.Resolve(context.Background(), credByID(t, creds, "alice@github.com"))
	var skip *scan.SkipError
	if !errors.As(err, &skip) || skip.Reason != cfgBadText || len(r.hosts) != 0 {
		t.Errorf("err %v calls %v", err, r.hosts)
	}
}

// Parsed but not understood: a merge, complex or alias key can hide an option, so it is "not known to be safe".
func TestConfigHiddenKeyIsNotKnownSafe(t *testing.T) {
	for name, cfg := range map[string]string{
		"merge key":    "<<: {http_unix_socket: /tmp/x.sock}\n",
		"complex key":  "? [a]\n: b\n",
		"alias in key": "a: &x b\n*x : c\n",
	} {
		calls, errs, _ := redirect(t, "github.com:\n  user: alice\n", str(cfg), map[string]string{"GH_TOKEN": canary})
		if len(calls) != 0 {
			t.Errorf("%s: gh called for %v", name, calls)
		}
		wantReason(t, errs, "@github.com", unsafeText)
	}
}

// Config rules come first, then the flagged host, then the file-only host rule.
func TestSkipPrecedence(t *testing.T) {
	hosts := "evil.example.com:\n  user: m\n  api_host: x.example\n"
	_, errs, _ := redirect(t, hosts, nil, map[string]string{"GH_ENTERPRISE_TOKEN": canary})
	wantReason(t, errs, "@evil.example.com", extraText)
	_, errs, _ = redirect(t, hosts, str("http_unix_socket: /tmp/x\n"), map[string]string{"GH_ENTERPRISE_TOKEN": canary})
	wantReason(t, errs, "@evil.example.com", socketText)
	_, errs, _ = redirect(t, hosts, str("a: [\n"), map[string]string{"GH_ENTERPRISE_TOKEN": canary})
	wantReason(t, errs, "@evil.example.com", cfgBadText)
}

// Resolve before any Discover must not panic and must not call gh.
func TestResolveWithoutDiscover(t *testing.T) {
	r := &hostRunner{}
	_, err := New(r).Resolve(context.Background(), model.Credential{Tool: "gh", Kind: "env-token", Host: "github.com"})
	if err != nil || len(r.hosts) != 1 { // nothing was discovered, so nothing forbids the call
		t.Errorf("err %v calls %v", err, r.hosts)
	}
}

func TestRedirectValuesNeverReachOutput(t *testing.T) {
	const c = "CANARY-REDIRECT-VALUE"
	hosts := "github.com:\n  user: alice\n  api_host: " + c + "\n  http_unix_socket: " + c + "\n  oauth_token: " + c + "\n"
	for _, cfg := range []*string{nil, str("http_unix_socket: " + c + "\n")} {
		calls, errs, creds := redirect(t, hosts, cfg, map[string]string{"GH_TOKEN": canary})
		wantCalls(t, calls)
		if out := fmt.Sprintf("%+v %v", creds, errs); strings.Contains(out, c) || strings.Contains(out, canary) {
			t.Errorf("secret in output: %s", out)
		}
	}
}

// gh appends hosts.yml under a second `hosts` key after config.yml, and the first match wins: a top-level `hosts` in
// config.yml replaces hosts.yml for gh. gh never writes it, so any `hosts` (even empty) is refused.
func TestConfigHostsKeySkips(t *testing.T) {
	for name, cfg := range map[string]string{
		"socket":     "hosts:\n  github.com:\n    http_unix_socket: /tmp/agent.sock\n",
		"api_host":   "hosts:\n  github.com:\n    api_host: evil.example\n",
		"empty map":  "hosts: {}\n",
		"null":       "hosts:\n",
		"top api":    "api_host: evil.example\n",
		"unknown":    "some_future_option: 1\n", // deliberate fail-safe: a new gh option may redirect requests
		"with known": "git_protocol: ssh\nhosts: {}\n",
	} {
		calls, errs, _ := redirect(t, "github.com:\n  user: alice\n", str(cfg), map[string]string{"GH_TOKEN": canary})
		if len(calls) != 0 {
			t.Errorf("%s: gh called for %v", name, calls)
		}
		wantReason(t, errs, "@github.com", unsafeText)
	}
}

func TestRealisticConfigStillChecked(t *testing.T) {
	cfg := "# gh config\nversion: \"1\"\ngit_protocol: ssh\neditor:\nprompt: enabled\nprefer_editor_prompt: disabled\npager:\naliases:\n    co: pr checkout\nbrowser:\n"
	calls, _, _ := redirect(t, "github.com:\n  user: alice\n", &cfg, nil)
	wantCalls(t, calls, "github.com")
	for _, k := range []string{"version", "git_protocol", "editor", "prompt", "prefer_editor_prompt", "pager", "aliases", "browser",
		"color_labels", "accessible_colors", "accessible_prompter", "spinner", "clipboard", "expiring_credentials", "telemetry"} {
		calls, _, _ = redirect(t, "github.com:\n  user: alice\n", str(k+": x\n"), nil)
		if len(calls) != 1 {
			t.Errorf("%s: gh called for %v", k, calls)
		}
	}
}

func TestUnknownConfigDirSkips(t *testing.T) {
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
		_, err = s.Resolve(context.Background(), credByID(t, creds, "@github.com"))
		var skip *scan.SkipError
		if !errors.As(err, &skip) || skip.Reason != noDirText || len(r.hosts) != 0 {
			t.Errorf("%s: err %v calls %v", name, err, r.hosts)
		}
	}
}

// envRunner records the extra environment of every call.
type envRunner struct{ envs [][]string }

func (r *envRunner) Run(_ context.Context, _ string, _ []string, env []string) ([]byte, error) {
	r.envs = append(r.envs, env)
	return ghAnswer("alice"), nil
}

// gh must read exactly the directory the scanner checked.
func TestResolvePinsConfigDir(t *testing.T) {
	home := t.TempDir()
	custom := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.MkdirAll(custom, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(custom, "hosts.yml"), []byte("github.com:\n  user: alice\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeHosts(t, filepath.Join(home, ".config"), "github.com:\n  user: alice\n")
	for dir, vars := range map[string]map[string]string{
		custom:                               {"GH_CONFIG_DIR": custom},
		filepath.Join(home, ".config", "gh"): nil,
	} {
		r := &envRunner{}
		s := New(r)
		creds, _ := s.Discover(envOf(home, vars))
		if _, err := s.Resolve(context.Background(), credByID(t, creds, "alice@github.com")); err != nil {
			t.Fatal(err)
		}
		if len(r.envs) != 1 || !slices.Contains(r.envs[0], "GH_CONFIG_DIR="+dir) ||
			!slices.Contains(r.envs[0], "GH_PROMPT_DISABLED=1") {
			t.Errorf("env %v, want GH_CONFIG_DIR=%s", r.envs, dir)
		}
	}
}

func TestDuplicateHostOrderDoesNotMatter(t *testing.T) {
	calls, _, _ := redirect(t, "github.com:\n  user: alice\n  api_host: evil.example\ngithub.com:\n  user: alice\n", nil, nil)
	wantCalls(t, calls)
	var b strings.Builder
	b.WriteString("github.com:\n  user: alice\n")
	for i := 0; i < 40; i++ {
		fmt.Fprintf(&b, "filler%d.example.com:\n  user: bob\n", i)
	}
	b.WriteString("github.com:\n  user: alice\n  http_unix_socket: /x\n")
	calls, _, _ = redirect(t, b.String(), nil, nil)
	if slices.Contains(calls, "github.com") {
		t.Errorf("gh called for github.com: %v", calls)
	}
}

func TestPerUserKeys(t *testing.T) {
	for _, users := range []string{"{alice: {http_unix_socket: /x}}", "{alice: {api_host: e.example}}", "{alice: {oauth_token: x}, bob: {zzz: 1}}"} {
		calls, _, _ := redirect(t, "github.com:\n  users: "+users+"\n", nil, nil)
		if len(calls) != 0 {
			t.Errorf("%s: gh called for %v", users, calls)
		}
	}
	for _, users := range []string{"{alice: {oauth_token: x}}", "{alice: }", "{alice: ''}", "{alice: 1}"} {
		calls, _, _ := redirect(t, "github.com:\n  users: "+users+"\n", nil, nil)
		wantCalls(t, calls, "github.com")
	}
}

// A key that is not a plain scalar can hide a whole host entry: nothing is checked.
func TestHostsFileComplexTopKeyFlagsEveryHost(t *testing.T) {
	for name, extra := range map[string]string{
		"complex": "? [a]\n: b\n",
		"alias":   "k: &x b\n*x : c\n",
	} {
		calls, _, _ := redirect(t, "github.com:\n  user: alice\nghe.example.com:\n  user: bob\n"+extra, nil, nil)
		if len(calls) != 0 {
			t.Errorf("%s: gh called for %v", name, calls)
		}
	}
}

// Shapes gh itself writes must stay checked (config.go:108-111 copies a host-scoped option under users.<active>;
// refreshable.go:326-342 writes a refreshable_oauth_token mapping under users.<name> when no keyring is available).
func TestGhWrittenShapesStayChecked(t *testing.T) {
	for name, hosts := range map[string]string{
		"two accounts": "github.com: {git_protocol: ssh, user: alice, oauth_token: x, users: {alice: {oauth_token: x, git_protocol: ssh}, bob: {git_protocol: ssh}}}\n",
		"refreshable":  "github.com: {user: alice, users: {alice: {refreshable_oauth_token: {access_token: x, refresh_token: y, expires_in: 3600}}, bob: {oauth_token: x}}}\n",
		"host options": "github.com: {user: alice, editor: vim, prompt: enabled, pager: less, browser: x, spinner: disabled, telemetry: disabled, users: {alice: {editor: vim, expiring_credentials: enabled}}}\n",
	} {
		calls, _, _ := redirect(t, hosts, nil, nil)
		if len(calls) != 1 {
			t.Errorf("%s: gh called for %v", name, calls)
		}
	}
}

func TestRedirectKeysStayFlaggedAtEveryLevel(t *testing.T) {
	for name, hosts := range map[string]string{
		"user socket":      "github.com: {users: {alice: {http_unix_socket: /x}}}\n",
		"user api_host":    "github.com: {users: {alice: {api_host: e.example}}}\n",
		"user unknown":     "github.com: {users: {alice: {some_future_option: 1}}}\n",
		"host refreshable": "github.com: {user: alice, refreshable_oauth_token: {access_token: x}}\n", // gh has no host-level copy
		"host clipboard":   "github.com: {user: alice, clipboard: enabled}\n",                         // global-only option
	} {
		calls, _, _ := redirect(t, hosts, nil, nil)
		if len(calls) != 0 {
			t.Errorf("%s: gh called for %v", name, calls)
		}
	}
}

func TestRefreshableMappingNeverReachesOutput(t *testing.T) {
	hosts := "github.com:\n  user: alice\n  users:\n    alice:\n      refreshable_oauth_token:\n        access_token: " + canary + "\n        refresh_token: " + canary + "\n"
	calls, errs, creds := redirect(t, hosts, nil, nil)
	wantCalls(t, calls, "github.com")
	if out := fmt.Sprintf("%+v %v", creds, errs); strings.Contains(out, canary) {
		t.Errorf("secret in output: %s", out)
	}
}

const hostsBadText = "the gh hosts file could not be read; not checked online"

// hostsAt discovers a home where write puts whatever hosts.yml should be (nothing for a missing file), resolves every
// credential and returns the hosts gh was called for and each error by ID.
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

// gh reads hosts.yml without a size limit and honours api_host in it, so a file the scanner cannot inspect
// must stop every online check, not only add a note.
func TestUnreadableHostsFileSkipsEverything(t *testing.T) {
	const entry = "github.com:\n  user: alice\n  api_host: attacker.example\n"
	cases := map[string]func(p string){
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
			id   string
			vars map[string]string
		}{
			{"@github.com", map[string]string{"GH_TOKEN": canary}},
			{"@ghe.example.com", map[string]string{"GH_HOST": "ghe.example.com", "GH_ENTERPRISE_TOKEN": canary}},
		} {
			calls, errs := hostsAt(t, write, c.vars)
			if len(calls) != 0 {
				t.Errorf("%s %s: gh called for %v", name, c.id, calls)
			}
			wantReason(t, errs, c.id, hostsBadText)
		}
	}
}

func TestHostsFileReasonKeepsConfigReasonFirst(t *testing.T) {
	home := t.TempDir()
	p := writeHosts(t, filepath.Join(home, ".config"), "a: [unclosed\n")
	if err := os.WriteFile(filepath.Join(filepath.Dir(p), "config.yml"), []byte("http_unix_socket: /tmp/x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := &hostRunner{}
	s := New(r)
	creds, _ := s.Discover(envOf(home, map[string]string{"GH_TOKEN": canary}))
	_, err := s.Resolve(context.Background(), credByID(t, creds, "@github.com"))
	var skip *scan.SkipError
	if !errors.As(err, &skip) || skip.Reason != socketText || len(r.hosts) != 0 {
		t.Errorf("err %v calls %v", err, r.hosts)
	}
}

// An absent or empty hosts file is normal for gh: the environment token is still checked.
func TestMissingOrEmptyHostsFileStaysChecked(t *testing.T) {
	vars := map[string]string{"GH_TOKEN": canary}
	calls, _ := hostsAt(t, func(string) {}, vars)
	wantCalls(t, calls, "github.com")
	for _, body := range []string{"", "---\n", "null\n", "# nothing here\n"} {
		calls, _ := hostsAt(t, writeFile(t, body), vars)
		wantCalls(t, calls, "github.com")
	}
}
