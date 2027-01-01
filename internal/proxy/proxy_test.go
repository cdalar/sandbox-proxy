package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cdalar/sandbox-proxy/internal/config"
)

// upstream counts the requests that reach it, so a test can prove that a
// denied request never left the proxy (the point of an egress allowlist).
func upstream(t *testing.T, tls bool) (*httptest.Server, *atomic.Int32) {
	var hits atomic.Int32
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Error("Proxy-Authorization leaked to upstream")
		}
		_, _ = io.WriteString(w, "ok")
	})
	var s *httptest.Server
	if tls {
		s = httptest.NewTLSServer(h)
	} else {
		s = httptest.NewServer(h)
	}
	t.Cleanup(s.Close)
	return s, &hits
}

func start(t *testing.T, hosts ...string) (*httptest.Server, *bytes.Buffer) {
	var audit bytes.Buffer
	var rules []config.Rule
	for _, h := range hosts {
		rules = append(rules, config.Rule{Host: h})
	}
	p := httptest.NewServer(New(local(rules), nil, slog.New(slog.NewJSONHandler(&audit, nil))))
	t.Cleanup(p.Close)
	return p, &audit
}

func client(proxyURL string, base *http.Client) *http.Client {
	u, _ := url.Parse(proxyURL)
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if base != nil {
		tr.TLSClientConfig = base.Transport.(*http.Transport).TLSClientConfig
	}
	tr.Proxy = http.ProxyURL(u)
	return &http.Client{Transport: tr}
}

func auditLines(t *testing.T, b *bytes.Buffer) []map[string]any {
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(b.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("audit line is not JSON: %q", l)
		}
		out = append(out, m)
	}
	return out
}

func TestAllowedHostHTTPAndHTTPS(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		up, hits := upstream(t, useTLS)
		p, audit := start(t, "127.0.0.1")
		var base *http.Client
		if useTLS {
			base = up.Client()
		}
		resp, err := client(p.URL, base).Get(up.URL + "/x")
		if err != nil {
			t.Fatalf("tls=%v: %v", useTLS, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 200 || string(body) != "ok" || hits.Load() != 1 {
			t.Fatalf("tls=%v: status=%d body=%q hits=%d", useTLS, resp.StatusCode, body, hits.Load())
		}
		lines := auditLines(t, audit)
		if len(lines) != 1 || lines[0]["decision"] != "allow" {
			t.Fatalf("tls=%v: audit=%v", useTLS, lines)
		}
	}
}

func TestDeniedHostNeverReachesUpstream(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		up, hits := upstream(t, useTLS)
		p, audit := start(t, "api.anthropic.com") // 127.0.0.1 is not allowed
		var base *http.Client
		if useTLS {
			base = up.Client()
		}
		resp, err := client(p.URL, base).Get(up.URL)
		if useTLS {
			// Go's client reports a refused CONNECT as an error.
			if err == nil || !strings.Contains(err.Error(), "Forbidden") {
				t.Fatalf("tls: want Forbidden error, got resp=%v err=%v", resp, err)
			}
		} else {
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status=%d, want 403", resp.StatusCode)
			}
		}
		if hits.Load() != 0 {
			t.Fatalf("tls=%v: denied request reached upstream %d times", useTLS, hits.Load())
		}
		lines := auditLines(t, audit)
		if len(lines) != 1 || lines[0]["decision"] != "deny" || lines[0]["host"] != "127.0.0.1" {
			t.Fatalf("tls=%v: audit=%v", useTLS, lines)
		}
	}
}

func TestHostMatchIsCaseInsensitive(t *testing.T) {
	p := New(local([]config.Rule{{Host: "API.GitHub.com"}}), nil, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	if _, ok := (*p.sandboxes.Load())[0].rules["api.github.com"]; !ok {
		t.Fatal("config hostnames must match regardless of case, as DNS does")
	}
}

func TestAuditNeverContainsHeaders(t *testing.T) {
	up, _ := upstream(t, false)
	p, audit := start(t, "127.0.0.1")
	req, _ := http.NewRequest("GET", up.URL+"/repos", nil)
	req.Header.Set("Authorization", "Bearer secret-token-value")
	resp, err := client(p.URL, nil).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if strings.Contains(audit.String(), "secret-token-value") {
		t.Fatal("audit log must never contain credentials")
	}
}

// local puts rules in a single sandbox identified by the loopback address the
// tests connect from.
func local(rules []config.Rule) []config.Sandbox {
	return []config.Sandbox{{ID: "test", SourceIP: "127.0.0.1", Allow: rules}}
}

// When a VM is destroyed its sandbox is removed; a client still using its
// identity must be refused from the next request on.
func TestRemovedSandboxIsRefused(t *testing.T) {
	up, hits := upstream(t, false)
	p := New(local([]config.Rule{{Host: "127.0.0.1"}}), nil, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	ps := httptest.NewServer(p)
	t.Cleanup(ps.Close)
	c := client(ps.URL, nil)
	get := func() int {
		resp, err := c.Get(up.URL)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if s := get(); s != 200 {
		t.Fatalf("before removal: %d", s)
	}
	p.SetSandboxes(nil)
	if s := get(); s != http.StatusProxyAuthRequired || hits.Load() != 1 {
		t.Fatalf("after removal: status %d, upstream hits %d", s, hits.Load())
	}
}

// A rule with ports opens those ports of its host only, over CONNECT and plain
// HTTP: an LLM server on the proxy's machine must not open the rest of it.
func TestRulePorts(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		up, hits := upstream(t, useTLS)
		other, otherHits := upstream(t, useTLS)
		u, _ := url.Parse(up.URL)
		port, err := strconv.Atoi(u.Port())
		if err != nil {
			t.Fatal(err)
		}
		p := httptest.NewServer(New(local([]config.Rule{{Host: "127.0.0.1", Ports: []int{port}}}), nil, slog.New(slog.DiscardHandler)))
		t.Cleanup(p.Close)
		get := func(s *httptest.Server) int {
			var base *http.Client
			if useTLS {
				base = s.Client()
			}
			resp, err := client(p.URL, base).Get(s.URL)
			if err != nil {
				return 0 // a refused CONNECT
			}
			_ = resp.Body.Close()
			return resp.StatusCode
		}
		if got := get(up); got != 200 || hits.Load() != 1 {
			t.Errorf("tls=%v: allowed port: status %d, %d hits", useTLS, got, hits.Load())
		}
		if got := get(other); got == 200 || otherHits.Load() != 0 {
			t.Errorf("tls=%v: other port: status %d, %d hits", useTLS, got, otherHits.Load())
		}
	}
	if r := (config.Rule{Ports: []int{80}}); !r.AllowsPort("80") || r.AllowsPort("") || r.AllowsPort("8080") {
		t.Error("AllowsPort")
	}
}

// A streamed plain-HTTP response reaches the client as it's produced: the
// upstream here finishes only once the client has read the first event.
func TestForwardStreams(t *testing.T) {
	read := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "data: 1\n")
		w.(http.Flusher).Flush()
		select {
		case <-read:
		case <-time.After(5 * time.Second):
			t.Error("the first event never reached the client")
		}
	}))
	t.Cleanup(up.Close)
	p, _ := start(t, "127.0.0.1")
	resp, err := client(p.URL, nil).Get(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if line, err := bufio.NewReader(resp.Body).ReadString('\n'); err != nil || line != "data: 1\n" {
		t.Errorf("first event %q, %v", line, err)
	}
	close(read)
}

func TestGoModuleHostsAllowedByDefault(t *testing.T) {
	off := false
	p := New([]config.Sandbox{
		{ID: "a", SourceIP: "127.0.0.1"},
		{ID: "b", SourceIP: "127.0.0.2", GoModules: &off},
		{ID: "c", SourceIP: "127.0.0.3", Allow: []config.Rule{{Host: "proxy.golang.org", Ports: []int{8443}}}},
	}, nil, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	sbs := *p.sandboxes.Load()
	for _, h := range []string{"proxy.golang.org", "sum.golang.org"} {
		if r, ok := sbs[0].rules[h]; !ok || !r.AllowsPort("443") || r.AllowsPort("22") || r.Intercepts() {
			t.Errorf("default sandbox: %s rule = %+v, %v", h, r, ok)
		}
		if _, ok := sbs[1].rules[h]; ok {
			t.Errorf("go_modules: false still allows %s", h)
		}
	}
	if r := sbs[2].rules["proxy.golang.org"]; !r.AllowsPort("8443") || r.AllowsPort("443") {
		t.Errorf("explicit rule did not override the default: %+v", r)
	}
}
