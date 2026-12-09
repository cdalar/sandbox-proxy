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

// injectEnv is a TLS upstream, a proxy that injects a credential read from a
// file into requests for it, and a client that trusts only the proxy's CA,
// the way a sandbox would.
type injectEnv struct {
	up      *httptest.Server
	secret  string // path of the secret file
	audit   *bytes.Buffer
	client  *http.Client
	mu      sync.Mutex
	gotAuth []string // Authorization headers the upstream received
}

func newInjectEnv(t *testing.T) *injectEnv {
	e := &injectEnv{audit: &bytes.Buffer{}}
	e.up = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.gotAuth = append(e.gotAuth, r.Header.Get("Authorization"))
		e.mu.Unlock()
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(e.up.Close)

	dir := t.TempDir()
	e.secret = filepath.Join(dir, "token")
	if err := os.WriteFile(e.secret, []byte("real-token-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := ca.LoadOrCreate(filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	rules := []config.Rule{{Host: "127.0.0.1", Inject: &config.Inject{
		Header: "Authorization", Prefix: "Bearer ", Source: config.Source{FromFile: e.secret},
	}}}
	p := New(local(rules), root, slog.New(slog.NewJSONHandler(e.audit, nil)))
	// The proxy must trust the real upstream; in tests that is httptest's cert.
	upRoots := x509.NewCertPool()
	upRoots.AddCert(e.up.Certificate())
	p.transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: upRoots}}
	ps := httptest.NewServer(p)
	t.Cleanup(ps.Close)

	sandboxRoots := x509.NewCertPool()
	sandboxRoots.AddCert(root.Cert)
	pu, _ := url.Parse(ps.URL)
	e.client = &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(pu),
		TLSClientConfig: &tls.Config{RootCAs: sandboxRoots},
	}}
	return e
}

func (e *injectEnv) get(t *testing.T, auth string) *http.Response {
	req, _ := http.NewRequest("GET", e.up.URL+"/v1/messages", nil)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp
}

// The core promise: the sandbox holds only a dummy value, the upstream only
// ever sees the real one.
func TestInjectReplacesDummyCredential(t *testing.T) {
	e := newInjectEnv(t)
	if resp := e.get(t, "Bearer dummy"); resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	e.get(t, "") // a client that sends nothing gets the credential too
	if len(e.gotAuth) != 2 || e.gotAuth[0] != "Bearer real-token-1" || e.gotAuth[1] != "Bearer real-token-1" {
		t.Fatalf("upstream saw %q", e.gotAuth)
	}
}

// Short-lived tokens (GitHub App, 1 hour) are rotated by rewriting the file;
// the proxy must use the new value without a restart.
func TestInjectRereadsRotatedSecret(t *testing.T) {
	e := newInjectEnv(t)
	e.get(t, "")
	if err := os.WriteFile(e.secret, []byte("real-token-2"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.get(t, "")
	if e.gotAuth[1] != "Bearer real-token-2" {
		t.Fatalf("after rotation upstream saw %q", e.gotAuth[1])
	}
}

func TestInjectedSecretNeverInAuditLog(t *testing.T) {
	e := newInjectEnv(t)
	e.get(t, "Bearer dummy")
	if strings.Contains(e.audit.String(), "real-token") {
		t.Fatal("audit log contains the injected credential")
	}
	if !strings.Contains(e.audit.String(), `"path":"/v1/messages"`) {
		t.Fatalf("intercepted request not audited with its path: %s", e.audit)
	}
}

// If the secret disappears, fail the request; do not forward it without the
// credential (or with the client's dummy) as if all were well.
func TestInjectMissingSecretFailsClosed(t *testing.T) {
	e := newInjectEnv(t)
	if err := os.Remove(e.secret); err != nil {
		t.Fatal(err)
	}
	if resp := e.get(t, "Bearer dummy"); resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %d, want 502", resp.StatusCode)
	}
	if len(e.gotAuth) != 0 {
		t.Fatalf("request reached upstream without the credential: %q", e.gotAuth)
	}
}

// Credentials are never sent in cleartext: plain HTTP to an inject host is
// refused rather than forwarded without the credential.
func TestInjectHostRefusesPlainHTTP(t *testing.T) {
	e := newInjectEnv(t)
	plain := strings.Replace(e.up.URL, "https://", "http://", 1)
	resp, err := e.client.Get(plain)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || len(e.gotAuth) != 0 {
		t.Fatalf("status %d, upstream hits %d", resp.StatusCode, len(e.gotAuth))
	}
}

// A tunnel opened for an allowed host must not carry requests for another
// virtual host.
func TestInterceptRejectsMismatchedHostHeader(t *testing.T) {
	e := newInjectEnv(t)
	req, _ := http.NewRequest("GET", e.up.URL, nil)
	req.Host = "evil.example"
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || len(e.gotAuth) != 0 {
		t.Fatalf("status %d, upstream hits %d", resp.StatusCode, len(e.gotAuth))
	}
}
