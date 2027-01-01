package config

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, s string) string {
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoad(t *testing.T) {
	c, err := Load(write(t, "listen: 127.0.0.1:3128\nsandboxes:\n  - id: t\n    source_ip: 127.0.0.1\n    allow:\n      - host: api.anthropic.com\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != "127.0.0.1:3128" || len(c.Sandboxes) != 1 || len(c.Sandboxes[0].Allow) != 1 || c.Sandboxes[0].Allow[0].Host != "api.anthropic.com" {
		t.Fatalf("%+v", c)
	}
}

// A misspelled key in a security policy (e.g. "allwo") would otherwise load as
// an empty allowlist or silently drop a rule; it must be a hard error.
func TestLoadRejectsUnknownKeys(t *testing.T) {
	if _, err := Load(write(t, "listen: :3128\nallwo:\n      - host: x\n")); err == nil {
		t.Fatal("unknown key accepted")
	}
}

func TestLoadRequiresListenAndHost(t *testing.T) {
	if _, err := Load(write(t, "allow: []\n")); err == nil {
		t.Fatal("missing listen accepted")
	}
	if _, err := Load(write(t, "listen: :3128\nsandboxes:\n  - id: t\n    source_ip: 127.0.0.1\n    allow:\n      - host: \"\"\n")); err == nil {
		t.Fatal("empty host accepted")
	}
}

func TestLoadInject(t *testing.T) {
	t.Setenv("TEST_API_KEY", "k")
	base := "listen: :3128\nca: {cert: /x/ca.crt, key: /x/ca.key}\nsandboxes:\n  - id: t\n    source_ip: 127.0.0.1\n    allow:\n      - host: api.anthropic.com\n        inject: "
	if _, err := Load(write(t, base+"{header: x-api-key, from_env: TEST_API_KEY}\n")); err != nil {
		t.Fatal(err)
	}
	bad := map[string]string{
		// Starting with a missing secret would only fail later, per request.
		"env not set":  base + "{header: x-api-key, from_env: TEST_UNSET_KEY}\n",
		"no source":    base + "{header: x-api-key}\n",
		"two sources":  base + "{header: x-api-key, from_env: TEST_API_KEY, from_file: /x}\n",
		"no header":    base + "{from_env: TEST_API_KEY}\n",
		"missing file": base + "{header: x-api-key, from_file: /does/not/exist}\n",
		// Injection needs interception, which needs a CA.
		"no ca": "listen: :3128\nsandboxes:\n  - id: t\n    source_ip: 127.0.0.1\n    allow:\n      - host: a\n        inject: {header: x, from_env: TEST_API_KEY}\n",
	}
	for name, cfg := range bad {
		if _, err := Load(write(t, cfg)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadGitHubRepos(t *testing.T) {
	t.Setenv("TEST_GH", "t")
	ca := "listen: :3128\nca: {cert: /x/c, key: /x/k}\nsandboxes:\n  - id: t\n    source_ip: 127.0.0.1\n    allow:\n"
	ok := ca + "      - host: github.com\n        github_repos: [cdalar/onctl]\n        inject: {basic_user: x-access-token, from_env: TEST_GH}\n"
	if _, err := Load(write(t, ok)); err != nil {
		t.Fatal(err)
	}
	bad := map[string]string{
		// The path rules only know GitHub's URL layouts.
		"other host":     ca + "      - host: gitlab.com\n        github_repos: [a/b]\n",
		"not owner/repo": ca + "      - host: github.com\n        github_repos: [onctl]\n",
		"too many parts": ca + "      - host: github.com\n        github_repos: [a/b/c]\n",
		// Filtering paths needs interception, which needs a CA.
		"no ca":             "listen: :3128\nsandboxes:\n  - id: t\n    source_ip: 127.0.0.1\n    allow:\n      - host: github.com\n        github_repos: [a/b]\n",
		"header and basic":  ca + "      - host: github.com\n        inject: {header: x, basic_user: u, from_env: TEST_GH}\n",
		"basic with prefix": ca + "      - host: github.com\n        inject: {basic_user: u, prefix: p, from_env: TEST_GH}\n",
	}
	for name, cfg := range bad {
		if _, err := Load(write(t, cfg)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadAzureDevOpsRepos(t *testing.T) {
	t.Setenv("TEST_PAT", "t")
	ca := "listen: :3128\nca: {cert: /x/c, key: /x/k}\nupstream_ca: /x/internal.pem\nsandboxes:\n  - id: t\n    source_ip: 127.0.0.1\n    allow:\n"
	ok := ca + "      - host: ado.internal\n        azure_devops_repos: [DefaultCollection/proj/repo, tfs/Coll/proj/repo]\n        inject: {basic_user: pat, from_env: TEST_PAT}\n"
	c, err := Load(write(t, ok))
	if err != nil {
		t.Fatal(err)
	}
	if c.UpstreamCA != "/x/internal.pem" || !c.Sandboxes[0].Allow[0].Intercepts() {
		t.Errorf("upstream_ca %q, intercepts %v", c.UpstreamCA, c.Sandboxes[0].Allow[0].Intercepts())
	}
	bad := map[string]string{
		"two parts":   ca + "      - host: ado.internal\n        azure_devops_repos: [proj/repo]\n",
		"empty part":  ca + "      - host: ado.internal\n        azure_devops_repos: [Coll//repo]\n",
		"with github": ca + "      - host: github.com\n        github_repos: [a/b]\n        azure_devops_repos: [c/p/r]\n",
		"no ca":       "listen: :3128\nsandboxes:\n  - id: t\n    source_ip: 127.0.0.1\n    allow:\n      - host: ado.internal\n        azure_devops_repos: [c/p/r]\n",
	}
	for name, cfg := range bad {
		if _, err := Load(write(t, cfg)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadSandboxes(t *testing.T) {
	t.Setenv("TEST_TOKEN", "t")
	head := "listen: :3128\nsandboxes:\n"
	ok := head + "  - {id: a, source_ip: 172.16.0.2}\n  - {id: b, token: {from_env: TEST_TOKEN}}\n  - {id: c, source_ip: 172.16.0.3, token: {from_env: TEST_TOKEN}}\n  - {id: d, source_ip: 172.16.0.4, token: {from_env: TEST_TOKEN}}\n  - {id: e, source_ip: 172.16.0.4, token: {from_env: TEST_TOKEN}}\n"
	if _, err := Load(write(t, ok)); err != nil {
		t.Fatal(err)
	}
	bad := map[string]string{
		"no id":        head + "  - {source_ip: 172.16.0.2}\n",
		"duplicate id": head + "  - {id: a, source_ip: 172.16.0.2}\n  - {id: a, source_ip: 172.16.0.3}\n",
		// A sandbox with no identifier would match every client.
		"no identifier": head + "  - {id: a}\n",
		"bad ip":        head + "  - {id: a, source_ip: not-an-ip}\n",
		// Two sandboxes on one address, neither with a token, are indistinguishable.
		"shared ip": head + "  - {id: a, source_ip: 172.16.0.2}\n  - {id: b, source_ip: 172.16.0.2}\n",
		// a would match b's clients too and give them a's policy.
		"ip-only before token": head + "  - {id: a, source_ip: 172.16.0.2}\n  - {id: b, source_ip: 172.16.0.2, token: {from_env: TEST_TOKEN}}\n",
		"ip-only after token":  head + "  - {id: b, source_ip: 172.16.0.2, token: {from_env: TEST_TOKEN}}\n  - {id: a, source_ip: 172.16.0.2}\n",
		"token not set":        head + "  - {id: a, token: {from_env: TEST_UNSET}}\n",
		"old top-level allow":  "listen: :3128\nallow:\n  - host: a\n",
	}
	for name, cfg := range bad {
		if _, err := Load(write(t, cfg)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDefaultRulesGoModules(t *testing.T) {
	var sb Sandbox
	got := sb.DefaultRules()
	if len(got) != 2 || got[0].Host != "proxy.golang.org" || got[1].Host != "sum.golang.org" {
		t.Fatalf("default rules = %+v", got)
	}
	off := false
	if r := (Sandbox{GoModules: &off}).DefaultRules(); len(r) != 0 {
		t.Fatalf("go_modules: false still gives %+v", r)
	}
}
