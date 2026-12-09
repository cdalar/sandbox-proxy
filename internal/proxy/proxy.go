// Package proxy implements the egress proxy: an HTTP proxy that only lets
// clients reach allowlisted hosts, adds credentials the client never sees, and
// records every decision.
package proxy

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/cdalar/sandbox-proxy/internal/ca"
	"github.com/cdalar/sandbox-proxy/internal/config"
)

// Proxy is an http.Handler serving HTTP CONNECT (for HTTPS) and plain HTTP
// proxy requests.
type Proxy struct {
	rules     map[string]config.Rule
	ca        *ca.CA
	audit     *slog.Logger
	transport http.RoundTripper
	dial      func(network, addr string) (net.Conn, error)
}

// New returns a proxy that allows exactly the hosts in rules and writes one
// audit record per request to audit. ca may be nil if no rule injects.
func New(rules []config.Rule, root *ca.CA, audit *slog.Logger) *Proxy {
	m := make(map[string]config.Rule, len(rules))
	for _, r := range rules {
		m[strings.ToLower(r.Host)] = r
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	return &Proxy{
		rules: m,
		ca:    root,
		audit: audit,
		// Never chain to another proxy from the environment: the allowlist is
		// only meaningful if this process makes the connection itself.
		transport: &http.Transport{Proxy: nil, DialContext: d.DialContext},
		dial:      d.Dial,
	}
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Hostname()
	if r.Method == http.MethodConnect {
		host, _, _ = net.SplitHostPort(r.Host)
	}
	rule, ok := p.rules[strings.ToLower(host)]
	if !ok {
		p.record(r, host, "deny", http.StatusForbidden)
		http.Error(w, "sandbox-proxy: host not allowed: "+host, http.StatusForbidden)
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

func errResponse(req *http.Request, status int, msg string) *http.Response {
	body := "sandbox-proxy: " + msg + "\n"
	return &http.Response{
		StatusCode:    status,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Request:       req,
		Header:        http.Header{"Content-Type": {"text/plain; charset=utf-8"}},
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
	_, _ = io.Copy(w, resp.Body)
}

// record writes one audit line. It never logs headers or bodies, so secrets
// added in later stages cannot leak into the audit log through it.
func (p *Proxy) record(r *http.Request, host, decision string, status int) {
	path := ""
	if r.Method != http.MethodConnect {
		path = r.URL.Path
	}
	p.audit.Info("request",
		"client", r.RemoteAddr,
		"method", r.Method,
		"host", host,
		"path", path,
		"decision", decision,
		"status", status,
	)
}
