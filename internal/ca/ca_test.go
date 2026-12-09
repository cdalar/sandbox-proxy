package ca

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func paths(t *testing.T) (string, string) {
	d := t.TempDir()
	return filepath.Join(d, "ca.crt"), filepath.Join(d, "ca.key")
}

// Sandboxes are built with the root baked into their trust store, so a restart
// of the proxy must reuse the same root, not mint a new one.
func TestLoadOrCreatePersistsTheSameRoot(t *testing.T) {
	cp, kp := paths(t)
	a, err := LoadOrCreate(cp, kp)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadOrCreate(cp, kp)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Cert.Equal(b.Cert) {
		t.Fatal("second start created a different root")
	}
	st, err := os.Stat(kp)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("root key mode %v, want 0600: anyone who reads it can impersonate every host", st.Mode().Perm())
	}
}

func TestLoadOrCreateRefusesHalfAPair(t *testing.T) {
	cp, kp := paths(t)
	if _, err := LoadOrCreate(cp, kp); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(kp); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate(cp, kp); err == nil {
		t.Fatal("a lost key must not be silently replaced by a new root")
	}
}

func TestLeafVerifiesAgainstRoot(t *testing.T) {
	cp, kp := paths(t)
	c, err := LoadOrCreate(cp, kp)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(c.Cert)
	for _, host := range []string{"api.anthropic.com", "127.0.0.1"} {
		l, err := c.Leaf(host)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := l.Leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots}); err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		if _, err := l.Leaf.Verify(x509.VerifyOptions{DNSName: "evil.example", Roots: roots}); err == nil {
			t.Fatalf("%s: leaf must not be valid for other hosts", host)
		}
	}
}

func TestLeafIsCachedAndRenewed(t *testing.T) {
	cp, kp := paths(t)
	c, err := LoadOrCreate(cp, kp)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := c.Leaf("x.example")
	b, _ := c.Leaf("x.example")
	if a != b {
		t.Fatal("leaf not cached: every connection would pay for a key generation")
	}
	a.Leaf.NotAfter = time.Now().Add(time.Minute) // about to expire
	if n, _ := c.Leaf("x.example"); n == a {
		t.Fatal("a leaf about to expire must be replaced")
	}
}
