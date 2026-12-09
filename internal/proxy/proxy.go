// Package proxy implements the egress proxy: an HTTP proxy that only lets
// clients reach allowlisted hosts and records every decision.
package proxy

import (
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Proxy is an http.Handler serving HTTP CONNECT (for HTTPS) and plain HTTP
// proxy requests.
type Proxy struct {
	allowed   map[string]bool
	audit     *slog.Logger
	transport http.RoundTripper
	dial      func(network, addr string) (net.Conn, error)
}

// New returns a proxy that allows exactly the given hostnames and writes one
// audit record per request to audit.
func New(hosts []string, audit *slog.Logger) *Proxy {
	allowed := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		allowed[strings.ToLower(h)] = true
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	return &Proxy{
		allowed: allowed,
		audit:   audit,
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
	if !p.allowed[strings.ToLower(host)] {
		p.record(r, host, "deny", http.StatusForbidden)
		http.Error(w, "sandbox-proxy: host not allowed: "+host, http.StatusForbidden)
		return
	}
	if r.Method == http.MethodConnect {
		p.tunnel(w, r, host)
		return
	}
	p.forward(w, r, host)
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
