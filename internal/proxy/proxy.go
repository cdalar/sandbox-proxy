// Package proxy implements the egress proxy: an HTTP proxy that only lets
// clients reach allowlisted hosts, adds credentials the client never sees, and
// records every decision.
package proxy

import (
	"bufio"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cdalar/sandbox-proxy/internal/ca"
	"github.com/cdalar/sandbox-proxy/internal/config"
)

// Proxy is an http.Handler serving HTTP CONNECT (for HTTPS) and plain HTTP
// proxy requests.
type Proxy struct {
	sandboxes atomic.Pointer[[]sandbox]
	ca        *ca.CA
	audit     *slog.Logger
	transport http.RoundTripper
	dial      func(network, addr string) (net.Conn, error)
}

// sandbox is one configured client and its rules, keyed by lowercase host.
type sandbox struct {
	id    string
	ip    net.IP         // nil: not checked
	token *config.Source // nil: not checked
	rules map[string]config.Rule
}

type ctxKey struct{}

// New returns a proxy serving the given sandboxes, each allowed exactly the
// hosts in its rules, and writing one audit record per request to audit. ca
// may be nil if no rule intercepts.
func New(sandboxes []config.Sandbox, root *ca.CA, audit *slog.Logger) *Proxy {
	d := &net.Dialer{Timeout: 10 * time.Second}
	p := &Proxy{
		ca:    root,
		audit: audit,
		// Never chain to another proxy from the environment: the allowlist is
		// only meaningful if this process makes the connection itself.
		// DisableCompression: relay the client's Accept-Encoding and the
		// upstream's body as they are. Otherwise the transport asks for gzip
		// itself and decompresses, which drops Content-Length; the answer then
		// has no length on a kept-alive connection, and the client waits for
		// its end forever.
		// MaxIdleConnsPerHost: Go keeps 2 idle connections per host unless
		// told otherwise, so a sandbox with more requests in flight than
		// that reconnects to the upstream, with a TLS handshake when
		// intercepting, for most of them. IdleConnTimeout: the ones kept
		// are closed when unused, not held open for good.
		transport: &http.Transport{
			Proxy:               nil,
			DialContext:         d.DialContext,
			DisableCompression:  true,
			MaxIdleConnsPerHost: 256,
			IdleConnTimeout:     90 * time.Second,
		},
		dial: d.Dial,
	}
	p.SetSandboxes(sandboxes)
	return p
}

// SetSandboxes replaces the sandboxes the proxy serves. Requests already
// being handled finish under the old set; new ones use the new set, so a
// removed sandbox's clients are refused from the next request on.
func (p *Proxy) SetSandboxes(sandboxes []config.Sandbox) {
	sbs := make([]sandbox, len(sandboxes))
	for i, c := range sandboxes {
		m := make(map[string]config.Rule, len(c.Allow))
		for _, r := range c.DefaultRules() {
			m[strings.ToLower(r.Host)] = r
		}
		for _, r := range c.Allow { // explicit rules override the defaults
			m[strings.ToLower(r.Host)] = r
		}
		sbs[i] = sandbox{id: c.ID, ip: net.ParseIP(c.SourceIP), token: c.Token, rules: m}
	}
	p.sandboxes.Store(&sbs)
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host, port := r.URL.Hostname(), r.URL.Port()
	if r.Method == http.MethodConnect {
		host, port, _ = net.SplitHostPort(r.Host)
	} else if port == "" {
		port = "80"
	}
	sb := p.identify(r)
	if sb == nil {
		p.record(r, host, "deny", http.StatusProxyAuthRequired)
		w.Header().Set("Proxy-Authenticate", `Basic realm="sandbox-proxy"`)
		http.Error(w, "sandbox-proxy: unknown client", http.StatusProxyAuthRequired)
		return
	}
	r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, sb.id))
	rule, ok := sb.rules[strings.ToLower(host)]
	if !ok {
		p.record(r, host, "deny", http.StatusForbidden)
		http.Error(w, "sandbox-proxy: host not allowed: "+host, http.StatusForbidden)
		return
	}
	if !rule.AllowsPort(port) {
		p.record(r, host, "deny", http.StatusForbidden)
		http.Error(w, "sandbox-proxy: port "+port+" of "+host+" not allowed", http.StatusForbidden)
		return
	}
	switch {
	case r.Method == http.MethodConnect && rule.Intercepts():
		p.intercept(w, r, host, rule)
	case r.Method == http.MethodConnect:
		p.tunnel(w, r, host)
	case rule.Intercepts():
		// Never send a credential in cleartext, and never forward the
		// request without its checks as if nothing were configured.
		p.record(r, host, "deny", http.StatusForbidden)
		http.Error(w, "sandbox-proxy: "+host+" is only reachable over HTTPS", http.StatusForbidden)
	default:
		p.forward(w, r, host)
	}
}

// intercept terminates the client's TLS with a leaf from our CA, then relays
// each request inside the tunnel to the real host, applying the rule.
func (p *Proxy) intercept(w http.ResponseWriter, r *http.Request, host string, rule config.Rule) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "sandbox-proxy: hijacking not supported", http.StatusInternalServerError)
		return
	}
	raw, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer func() { _ = raw.Close() }()
	if _, err := io.WriteString(raw, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	conn := tls.Server(raw, &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return p.ca.Leaf(host) },
		NextProtos:     []string{"http/1.1"},
		MinVersion:     tls.VersionTLS12,
	})
	if err := conn.Handshake(); err != nil {
		p.audit.Info("tls handshake failed", "client", r.RemoteAddr, "host", host, "error", err.Error())
		return
	}
	br := bufio.NewReader(conn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		req.RemoteAddr = r.RemoteAddr
		req = req.WithContext(r.Context()) // carries the sandbox id for the audit log
		resp := p.relay(req, r.Host, host, rule)
		err = resp.Write(conn)
		_ = resp.Body.Close()
		if err != nil || req.Close || resp.Close {
			return
		}
	}
}

// relay sends one intercepted request upstream. It always returns a response
// to write back to the client.
func (p *Proxy) relay(req *http.Request, target, host string, rule config.Rule) *http.Response {
	// The tunnel was allowed for host; a different Host header inside it would
	// let a client reach another virtual host on the same server unaudited.
	if h, _, err := net.SplitHostPort(req.Host); (err == nil && !strings.EqualFold(h, host)) || (err != nil && !strings.EqualFold(req.Host, host)) {
		p.record(req, host, "deny", http.StatusForbidden)
		return errResponse(req, http.StatusForbidden, "Host header does not match the tunnel")
	}
	if len(rule.GitHubRepos) > 0 {
		if reason := githubRepo(host, req.URL, rule.GitHubRepos); reason != "" {
			p.record(req, host, "deny", http.StatusForbidden)
			return errResponse(req, http.StatusForbidden, reason)
		}
		if reason := githubRefs(host, req); reason != "" {
			return p.denyRefs(req, host, reason)
		}
	}
	if len(rule.AzureDevOpsRepos) > 0 {
		reason, kind, rest := azureDevOpsRepo(req.URL, rule.AzureDevOpsRepos)
		if reason != "" {
			p.record(req, host, "deny", http.StatusForbidden)
			return errResponse(req, http.StatusForbidden, reason)
		}
		if reason := azureDevOpsRefs(req, kind, rest); reason != "" {
			return p.denyRefs(req, host, reason)
		}
	}
	if in := rule.Inject; in != nil {
		secret, err := in.Secret()
		if err != nil {
			p.audit.Error("credential unavailable", "host", host, "error", err.Error())
			p.record(req, host, "allow", http.StatusBadGateway)
			return errResponse(req, http.StatusBadGateway, "credential unavailable")
		}
		// Set replaces whatever the client sent.
		if in.BasicUser != "" {
			req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(in.BasicUser+":"+secret)))
		} else {
			req.Header.Set(in.Header, in.Prefix+secret)
		}
	}
	req.URL.Scheme = "https"
	req.URL.Host = target
	req.RequestURI = ""
	resp, err := p.transport.RoundTrip(req)
	if err != nil {
		p.record(req, host, "allow", http.StatusBadGateway)
		return errResponse(req, http.StatusBadGateway, "upstream: "+err.Error())
	}
	p.record(req, host, "allow", resp.StatusCode)
	return resp
}

// denyRefs refuses a request whose body may be partly unread, so the
// connection is closed after the answer.
func (p *Proxy) denyRefs(req *http.Request, host, reason string) *http.Response {
	p.record(req, host, "deny", http.StatusForbidden)
	resp := errResponse(req, http.StatusForbidden, reason)
	resp.Close = true
	return resp
}

// TrustUpstream adds the PEM certificates in pem to the roots the proxy
// trusts, besides the system's, when it connects to intercepted hosts.
func (p *Proxy) TrustUpstream(pem []byte) error {
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	if !roots.AppendCertsFromPEM(pem) {
		return errors.New("no certificates found")
	}
	t, ok := p.transport.(*http.Transport)
	if !ok {
		return errors.New("transport is not an *http.Transport")
	}
	t.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	return nil
}

func errResponse(req *http.Request, status int, msg string) *http.Response {
	// The client believes it is talking to the upstream, and clients of JSON
	// APIs (gh among them) parse every error body as JSON. GitHub's error
	// shape, {"message": ...}, gets the reason shown instead of a parse error.
	b, _ := json.Marshal(struct {
		Message string `json:"message"`
	}{"sandbox-proxy: " + msg})
	body := string(b) + "\n"
	return &http.Response{
		StatusCode:    status,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Request:       req,
		Header:        http.Header{"Content-Type": {"application/json; charset=utf-8"}},
		ContentLength: int64(len(body)),
		Body:          io.NopCloser(strings.NewReader(body)),
	}
}

// tunnel splices the client connection to the upstream after CONNECT.
func (p *Proxy) tunnel(w http.ResponseWriter, r *http.Request, host string) {
	up, err := p.dial("tcp", r.Host)
	if err != nil {
		p.record(r, host, "allow", http.StatusBadGateway)
		http.Error(w, "sandbox-proxy: upstream: "+err.Error(), http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = up.Close()
		http.Error(w, "sandbox-proxy: hijacking not supported", http.StatusInternalServerError)
		return
	}
	client, _, err := hj.Hijack()
	if err != nil {
		_ = up.Close()
		return
	}
	p.record(r, host, "allow", http.StatusOK)
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = client.Close()
		_ = up.Close()
		return
	}
	var wg sync.WaitGroup
	wg.Add(2)
	pipe := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if c, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = c.CloseWrite()
		}
	}
	go pipe(up, client)
	go pipe(client, up)
	wg.Wait()
	_ = client.Close()
	_ = up.Close()
}

// forward relays a plain-HTTP proxy request.
func (p *Proxy) forward(w http.ResponseWriter, r *http.Request, host string) {
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.Header.Del("Proxy-Authorization")
	out.Header.Del("Proxy-Connection")
	resp, err := p.transport.RoundTrip(out)
	if err != nil {
		p.record(r, host, "allow", http.StatusBadGateway)
		http.Error(w, "sandbox-proxy: upstream: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	p.record(r, host, "allow", resp.StatusCode)
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(flushWriter{w, http.NewResponseController(w)}, resp.Body)
}

// flushWriter passes each write on at once, so a streamed response (an LLM's
// server-sent events) arrives as it's produced, not when a buffer fills.
type flushWriter struct {
	w  io.Writer
	rc *http.ResponseController
}

func (f flushWriter) Write(b []byte) (int, error) {
	n, err := f.w.Write(b)
	if err == nil {
		err = f.rc.Flush()
	}
	return n, err
}

// identify returns the sandbox the request comes from, or nil. A sandbox
// matches when every identifier it has configured matches.
func (p *Proxy) identify(r *http.Request) *sandbox {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	ip := net.ParseIP(host)
	_, token, hasToken := proxyBasicAuth(r)
	sbs := *p.sandboxes.Load()
	for i := range sbs {
		sb := &sbs[i]
		if sb.ip != nil && !sb.ip.Equal(ip) {
			continue
		}
		if sb.token != nil {
			want, err := sb.token.Secret()
			if err != nil {
				p.audit.Error("sandbox token unavailable", "sandbox", sb.id, "error", err.Error())
				continue
			}
			if !hasToken || subtle.ConstantTimeCompare([]byte(token), []byte(want)) != 1 {
				continue
			}
		}
		return sb
	}
	return nil
}

// proxyBasicAuth parses HTTP Basic credentials from Proxy-Authorization.
func proxyBasicAuth(r *http.Request) (user, pass string, ok bool) {
	h := r.Header.Get("Proxy-Authorization")
	scheme, enc, found := strings.Cut(h, " ")
	if !found || !strings.EqualFold(scheme, "Basic") {
		return "", "", false
	}
	b, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return "", "", false
	}
	return strings.Cut(string(b), ":")
}

// record writes one audit line. It never logs headers or bodies, so secrets
// added in later stages cannot leak into the audit log through it.
func (p *Proxy) record(r *http.Request, host, decision string, status int) {
	path := ""
	if r.Method != http.MethodConnect {
		path = r.URL.Path
	}
	id, _ := r.Context().Value(ctxKey{}).(string)
	p.audit.Info("request",
		"sandbox", id,
		"client", r.RemoteAddr,
		"method", r.Method,
		"host", host,
		"path", path,
		"decision", decision,
		"status", status,
	)
}
