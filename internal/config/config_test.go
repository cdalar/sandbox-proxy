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
