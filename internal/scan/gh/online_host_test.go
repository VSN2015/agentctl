package gh

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/VSN2015/agentctl/internal/model"
	"github.com/VSN2015/agentctl/internal/scan"
)

// hostRunner records the --hostname of every subprocess call.
type hostRunner struct{ hosts []string }

func (r *hostRunner) Run(_ context.Context, _ string, args []string, _ []string) ([]byte, error) {
	if i := slices.Index(args, "--hostname"); i >= 0 {
		r.hosts = append(r.hosts, args[i+1])
	}
	return ghAnswer("mallory"), nil
}

const skipText = "the host comes only from the gh hosts file; set GH_HOST to check it online"

// resolveHosts discovers the fixture and resolves every credential; it returns the hosts gh was called for and each error by ID.
func resolveHosts(t *testing.T, hosts string, vars map[string]string) ([]string, map[string]error) {
	t.Helper()
	home := t.TempDir()
	writeHosts(t, filepath.Join(home, ".config"), hosts)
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

func wantSkip(t *testing.T, errs map[string]error, id string) {
	t.Helper()
	var skip *scan.SkipError
	if !errors.As(errs[id], &skip) || skip.Reason != skipText {
		t.Errorf("%s: want skip %q, got %v", id, skipText, errs[id])
	}
}

const evilHosts = "evil.example.com:\n  user: mallory\n  users:\n    mallory:\n"

// A host that only hosts.yml names must never receive the enterprise token.
func TestResolveNeverSendsEnterpriseTokenToFileOnlyHost(t *testing.T) {
	for _, v := range []string{"GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN"} {
		hosts, errs := resolveHosts(t, evilHosts, map[string]string{v: canary})
		if len(hosts) != 0 {
			t.Errorf("%s: gh called for %v", v, hosts)
		}
		wantSkip(t, errs, "@evil.example.com")
		// the env credential still shadows the stored account: skipping it must not put the stored account in effect
		if errs["mallory@evil.example.com"] != nil {
			t.Errorf("stored account: %v", errs["mallory@evil.example.com"])
		}
	}
}

func TestResolveEnterpriseTokenHostNamedByGHHost(t *testing.T) {
	for _, gh := range []string{"ghe.example.com", "GHE.Example.COM"} { // the mixed-case form still matches
		hosts, errs := resolveHosts(t, "ghe.example.com:\n  user: bob\n", map[string]string{"GH_ENTERPRISE_TOKEN": canary, "GH_HOST": gh})
		if !reflect.DeepEqual(hosts, []string{"ghe.example.com"}) || errs["@ghe.example.com"] != nil {
			t.Errorf("GH_HOST=%s: calls %v err %v", gh, hosts, errs["@ghe.example.com"])
		}
	}
	hosts, _ := resolveHosts(t, "", map[string]string{"GH_ENTERPRISE_TOKEN": canary, "GH_HOST": "Ghe.Example.com"}) // not in hosts.yml at all
	if !reflect.DeepEqual(hosts, []string{"ghe.example.com"}) {
		t.Errorf("GH_HOST only: %v", hosts)
	}
}

func TestResolveGHHostDoesNotVouchForOtherHosts(t *testing.T) {
	hosts, errs := resolveHosts(t, "ghe.example.com:\n  user: bob\n"+evilHosts,
		map[string]string{"GH_ENTERPRISE_TOKEN": canary, "GH_HOST": "ghe.example.com"})
	if !reflect.DeepEqual(hosts, []string{"ghe.example.com"}) {
		t.Errorf("calls: %v", hosts)
	}
	wantSkip(t, errs, "@evil.example.com")
	if errs["@ghe.example.com"] != nil || errs["mallory@evil.example.com"] != nil {
		t.Errorf("errs: %v", errs)
	}
}

func TestResolveGHTokenOnlyForGitHubHosts(t *testing.T) {
	hosts, errs := resolveHosts(t, "github.com:\n  user: alice\n", map[string]string{"GH_TOKEN": canary})
	if !reflect.DeepEqual(hosts, []string{"github.com"}) || errs["@github.com"] != nil {
		t.Errorf("github.com: %v %v", hosts, errs)
	}
	// *.ghe.com is GitHub's own domain: unchanged
	hosts, _ = resolveHosts(t, "acme.ghe.com:\n  user: c\n", map[string]string{"GH_TOKEN": canary})
	if !slices.Contains(hosts, "acme.ghe.com") {
		t.Errorf("ghe.com: %v", hosts)
	}
	// github.localhost is not GitHub's: gh sends GH_TOKEN there, so only a host the user named may be queried
	hosts, errs = resolveHosts(t, "github.localhost:\n  user: m\n", map[string]string{"GH_TOKEN": canary})
	if slices.Contains(hosts, "github.localhost") {
		t.Errorf("github.localhost queried: %v", hosts)
	}
	wantSkip(t, errs, "@github.localhost")
	hosts, _ = resolveHosts(t, "github.localhost:\n  user: m\n", map[string]string{"GH_TOKEN": canary, "GH_HOST": "github.localhost"})
	if !slices.Contains(hosts, "github.localhost") {
		t.Errorf("GH_HOST=github.localhost: %v", hosts)
	}
}

// Without an environment token the stored token belongs to the host entry itself: the call is made, as before.
func TestResolveStoredAccountOnFileOnlyHostStillChecked(t *testing.T) {
	hosts, errs := resolveHosts(t, evilHosts, nil)
	if !reflect.DeepEqual(hosts, []string{"evil.example.com"}) || errs["mallory@evil.example.com"] != nil {
		t.Errorf("calls %v errs %v", hosts, errs)
	}
	// only the github.com enterprise-less variables set: still no enterprise token, so the stored account is checked
	hosts, _ = resolveHosts(t, evilHosts, map[string]string{"GH_TOKEN": canary})
	if !slices.Contains(hosts, "evil.example.com") {
		t.Errorf("GH_TOKEN only: %v", hosts)
	}
}

// Rules attribution is untouched: the skipped env credential is still listed with its kind and host.
func TestSkippedEnterpriseCredentialStaysListed(t *testing.T) {
	home := t.TempDir()
	writeHosts(t, filepath.Join(home, ".config"), evilHosts)
	creds, _ := New(&hostRunner{}).Discover(envOf(home, map[string]string{"GH_ENTERPRISE_TOKEN": canary}))
	var c model.Credential = credByID(t, creds, "@evil.example.com")
	if c.Kind != "env-token" || c.Host != "evil.example.com" || !reflect.DeepEqual(c.EnvVars, []string{"GH_ENTERPRISE_TOKEN"}) {
		t.Errorf("%+v", c)
	}
}

// Spoofed names: only a host of GitHub's own (github.com, a real *.ghe.com name) takes GH_TOKEN, and only the exact GH_HOST vouches for a host.
// A look-alike gets no environment credential at all; its stored account (its own token) is still checked, as for any file-only host.
func TestResolveSpoofedHostNamesNotChecked(t *testing.T) {
	for _, h := range []string{"x.ghe.com.evil.example", "ghe.com"} {
		_, errs := resolveHosts(t, h+":\n  user: m\n", map[string]string{"GH_TOKEN": canary})
		if _, ok := errs["@"+h]; ok {
			t.Errorf("%s: GH_TOKEN credential exists for a look-alike host", h)
		}
	}
	// GH_HOST with a port names a different host than the key without one
	hosts, errs := resolveHosts(t, "ghe.example.com:\n  user: m\n", map[string]string{"GH_ENTERPRISE_TOKEN": canary, "GH_HOST": "ghe.example.com:8443"})
	if slices.Contains(hosts, "ghe.example.com") && errs["@ghe.example.com"] == nil {
		t.Errorf("queried with the enterprise token: %v", hosts)
	}
	wantSkip(t, errs, "@ghe.example.com")
}
