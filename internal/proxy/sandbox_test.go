package proxy

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/cdalar/sandbox-proxy/internal/ca"
	"github.com/cdalar/sandbox-proxy/internal/config"
)

// multiEnv runs one TLS upstream and a proxy with several sandboxes that all
// connect from 127.0.0.1 and are told apart by their proxy tokens:
//   - "a" and "b" may both reach the upstream, each with its own credential;
//   - "c" may reach nothing.
type multiEnv struct {
	up       *httptest.Server
	proxyURL string
	roots    *x509.CertPool // the proxy CA, as installed in every sandbox
	audit    *bytes.Buffer
	mu       sync.Mutex
	gotAuth  []string
}

func newMultiEnv(t *testing.T, sandboxes func(secretA, secretB string) []config.Sandbox) *multiEnv {
	e := &multiEnv{audit: &bytes.Buffer{}}
	e.up = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.gotAuth = append(e.gotAuth, r.Header.Get("Authorization"))
		e.mu.Unlock()
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(e.up.Close)
	dir := t.TempDir()
	secretA, secretB := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	for f, v := range map[string]string{secretA: "credential-of-a", secretB: "credential-of-b"} {
		if err := os.WriteFile(f, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("TOKEN_A", "token-a")
	t.Setenv("TOKEN_B", "token-b")
	t.Setenv("TOKEN_C", "token-c")
	root, err := ca.LoadOrCreate(filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	p := New(sandboxes(secretA, secretB), root, slog.New(slog.NewJSONHandler(e.audit, nil)))
	upRoots := x509.NewCertPool()
	upRoots.AddCert(e.up.Certificate())
	p.transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: upRoots}}
	ps := httptest.NewServer(p)
	t.Cleanup(ps.Close)
	e.proxyURL = ps.URL
	e.roots = x509.NewCertPool()
	e.roots.AddCert(root.Cert)
	return e
}

func byToken(secretA, secretB string) []config.Sandbox {
	inject := func(secret string) []config.Rule {
		return []config.Rule{{Host: "127.0.0.1", Inject: &config.Inject{
			Header: "Authorization", Prefix: "Bearer ", Source: config.Source{FromFile: secret}}}}
	}
	return []config.Sandbox{
		{ID: "a", Token: &config.Source{FromEnv: "TOKEN_A"}, Allow: inject(secretA)},
		{ID: "b", Token: &config.Source{FromEnv: "TOKEN_B"}, Allow: inject(secretB)},
		{ID: "c", Token: &config.Source{FromEnv: "TOKEN_C"}},
	}
}

// get requests the upstream as a sandbox presenting token ("" for none).
// It returns the status, or 0 with the error if the proxy refused CONNECT.
func (e *multiEnv) get(t *testing.T, token string) (int, error) {
	pu, _ := url.Parse(e.proxyURL)
	if token != "" {
		pu.User = url.UserPassword("sandbox", token)
	}
	c := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(pu),
		TLSClientConfig: &tls.Config{RootCAs: e.roots},
	}}
	resp, err := c.Get(e.up.URL)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// Each sandbox gets its own credential, never another's.
func TestSandboxesGetOnlyTheirOwnCredential(t *testing.T) {
	e := newMultiEnv(t, byToken)
	for _, tok := range []string{"token-a", "token-b"} {
		if status, err := e.get(t, tok); err != nil || status != 200 {
			t.Fatalf("%s: status %d, err %v", tok, status, err)
		}
	}
	if len(e.gotAuth) != 2 || e.gotAuth[0] != "Bearer credential-of-a" || e.gotAuth[1] != "Bearer credential-of-b" {
		t.Fatalf("upstream saw %q", e.gotAuth)
	}
	if !strings.Contains(e.audit.String(), `"sandbox":"a"`) || !strings.Contains(e.audit.String(), `"sandbox":"b"`) {
		t.Fatalf("audit log does not say which sandbox made each request:\n%s", e.audit)
	}
}

// A sandbox's allowlist is its own: what another may reach, it may not.
func TestSandboxAllowlistsAreSeparate(t *testing.T) {
	e := newMultiEnv(t, byToken)
	_, err := e.get(t, "token-c")
	if err == nil || !strings.Contains(err.Error(), "Forbidden") {
		t.Fatalf("sandbox c reached a host only a and b may reach: %v", err)
	}
	if len(e.gotAuth) != 0 {
		t.Fatalf("upstream hit: %q", e.gotAuth)
	}
}

// A client that is no configured sandbox reaches nothing.
func TestUnknownClientIsRefused(t *testing.T) {
	e := newMultiEnv(t, byToken)
	for _, tok := range []string{"", "wrong-token"} {
		_, err := e.get(t, tok)
		if err == nil || !strings.Contains(err.Error(), "Proxy Authentication Required") {
			t.Fatalf("token %q: want 407, got %v", tok, err)
		}
	}
	if len(e.gotAuth) != 0 {
		t.Fatalf("upstream hit: %q", e.gotAuth)
	}
}

// With source_ip, the token alone is not enough: a leaked token is useless
// from another machine.
func TestSourceIPMustMatch(t *testing.T) {
	e := newMultiEnv(t, func(secretA, _ string) []config.Sandbox {
		sbs := byToken(secretA, secretA)[:1]
		sbs[0].SourceIP = "10.9.9.9" // the tests connect from 127.0.0.1
		return sbs
	})
	if _, err := e.get(t, "token-a"); err == nil || !strings.Contains(err.Error(), "Proxy Authentication Required") {
		t.Fatalf("right token from the wrong address: want 407, got %v", err)
	}
	if len(e.gotAuth) != 0 {
		t.Fatalf("upstream hit: %q", e.gotAuth)
	}
}
