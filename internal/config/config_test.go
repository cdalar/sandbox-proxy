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
	c, err := Load(write(t, "listen: 127.0.0.1:3128\nallow:\n  - host: api.anthropic.com\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != "127.0.0.1:3128" || len(c.Allow) != 1 || c.Allow[0].Host != "api.anthropic.com" {
		t.Fatalf("%+v", c)
	}
}

// A misspelled key in a security policy (e.g. "allwo") would otherwise load as
// an empty allowlist or silently drop a rule; it must be a hard error.
func TestLoadRejectsUnknownKeys(t *testing.T) {
	if _, err := Load(write(t, "listen: :3128\nallwo:\n  - host: x\n")); err == nil {
		t.Fatal("unknown key accepted")
	}
}

func TestLoadRequiresListenAndHost(t *testing.T) {
	if _, err := Load(write(t, "allow: []\n")); err == nil {
		t.Fatal("missing listen accepted")
	}
	if _, err := Load(write(t, "listen: :3128\nallow:\n  - host: \"\"\n")); err == nil {
		t.Fatal("empty host accepted")
	}
}

func TestLoadInject(t *testing.T) {
	t.Setenv("TEST_API_KEY", "k")
	base := "listen: :3128\nca: {cert: /x/ca.crt, key: /x/ca.key}\nallow:\n  - host: api.anthropic.com\n    inject: "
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
		"no ca": "listen: :3128\nallow:\n  - host: a\n    inject: {header: x, from_env: TEST_API_KEY}\n",
	}
	for name, cfg := range bad {
		if _, err := Load(write(t, cfg)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadGitHubRepos(t *testing.T) {
	t.Setenv("TEST_GH", "t")
	ca := "listen: :3128\nca: {cert: /x/c, key: /x/k}\nallow:\n"
	ok := ca + "  - host: github.com\n    github_repos: [cdalar/onctl]\n    inject: {basic_user: x-access-token, from_env: TEST_GH}\n"
	if _, err := Load(write(t, ok)); err != nil {
		t.Fatal(err)
	}
	bad := map[string]string{
		// The path rules only know GitHub's URL layouts.
		"other host":     ca + "  - host: gitlab.com\n    github_repos: [a/b]\n",
		"not owner/repo": ca + "  - host: github.com\n    github_repos: [onctl]\n",
		"too many parts": ca + "  - host: github.com\n    github_repos: [a/b/c]\n",
		// Filtering paths needs interception, which needs a CA.
		"no ca":             "listen: :3128\nallow:\n  - host: github.com\n    github_repos: [a/b]\n",
		"header and basic":  ca + "  - host: github.com\n    inject: {header: x, basic_user: u, from_env: TEST_GH}\n",
		"basic with prefix": ca + "  - host: github.com\n    inject: {basic_user: u, prefix: p, from_env: TEST_GH}\n",
	}
	for name, cfg := range bad {
		if _, err := Load(write(t, cfg)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
