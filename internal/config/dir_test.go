package config

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func ids(sbs []Sandbox) []string {
	var out []string
	for _, s := range sbs {
		out = append(out, s.ID)
	}
	return out
}

func put(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Sandboxes come and go with VMs. One broken or conflicting file must not
// take down the policies of every other sandbox on the host.
func TestAllSandboxesSkipsOnlyBadFiles(t *testing.T) {
	dir := t.TempDir()
	c := &Config{SandboxesDir: dir, Sandboxes: []Sandbox{{ID: "static", SourceIP: "172.16.0.2"}}}
	put(t, dir, "b.yaml", "id: b\nsource_ip: 172.16.0.4\n")
	put(t, dir, "a.yaml", "id: a\nsource_ip: 172.16.0.3\n")
	put(t, dir, "c.yaml", "id: c\nsourc_ip: 172.16.0.5\n")       // typo: unknown key
	put(t, dir, "d.yaml", "id: static\nsource_ip: 172.16.0.6\n") // duplicate id
	put(t, dir, "e.yaml", "id: e\nsource_ip: 172.16.0.2\n")      // steals static's IP
	put(t, dir, "notes.txt", "id: x\n")                          // not *.yaml
	sbs, errs := c.AllSandboxes()
	if got := ids(sbs); len(got) != 3 || got[0] != "static" || got[1] != "a" || got[2] != "b" {
		t.Fatalf("sandboxes %v, want [static a b]", got)
	}
	if len(errs) != 3 {
		t.Fatalf("errors %v, want one each for c, d and e", errs)
	}
}

// Adding or removing a file takes effect without a restart.
func TestWatchSandboxesAppliesChanges(t *testing.T) {
	dir := t.TempDir()
	c := &Config{SandboxesDir: dir}
	got := make(chan []string, 10)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.WatchSandboxes(ctx, 5*time.Millisecond, func(sbs []Sandbox) { got <- ids(sbs) }, func(error) {})

	next := func() []string {
		select {
		case v := <-got:
			return v
		case <-time.After(2 * time.Second):
			t.Fatal("no reload")
			return nil
		}
	}
	if v := next(); len(v) != 0 {
		t.Fatalf("initial %v, want none", v)
	}
	put(t, dir, "vm1.yaml", "id: vm1\nsource_ip: 172.16.0.2\n")
	if v := next(); len(v) != 1 || v[0] != "vm1" {
		t.Fatalf("after add %v", v)
	}
	if err := os.Remove(filepath.Join(dir, "vm1.yaml")); err != nil {
		t.Fatal(err)
	}
	if v := next(); len(v) != 0 {
		t.Fatalf("after remove %v, want none", v)
	}
}
