package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/iotest"

	"github.com/cdalar/sandbox-proxy/internal/ca"
	"github.com/cdalar/sandbox-proxy/internal/config"
)

func TestGitHubRepoPaths(t *testing.T) {
	repos := []string{"cdalar/onctl"}
	cases := []struct {
		host, path string
		allow      bool
		why        string
	}{
		{"api.github.com", "/repos/cdalar/onctl", true, "the repository itself"},
		{"api.github.com", "/repos/cdalar/onctl/pulls/1", true, "a resource of the repository"},
		{"api.github.com", "/repos/CDalar/ONCTL/issues", true, "GitHub names are case-insensitive"},
		{"api.github.com", "/repos/cdalar/other/contents/x", false, "another repository"},
		{"api.github.com", "/repos/cdalar/onctl-secret", false, "a prefix of an allowed name is another repository"},
		{"api.github.com", "/graphql", false, "GraphQL carries the repository in the body"},
		{"api.github.com", "/search/code", false, "search reaches across repositories"},
		{"api.github.com", "/user/repos", false, "lists repositories the token can see"},
		{"api.github.com", "/repos/cdalar/onctl/../../other/x", false, "dot segments could resolve elsewhere"},
		{"api.github.com", "/repos/cdalar%2Fother/x", false, "an encoded slash could resolve elsewhere"},
		{"api.github.com", "/repos//cdalar/onctl", false, "empty segments are not canonical"},
		{"github.com", "/cdalar/onctl.git/info/refs", true, "git ref discovery"},
		{"github.com", "/cdalar/onctl/info/refs", true, "git ref discovery without .git"},
		{"github.com", "/cdalar/onctl.git/git-upload-pack", true, "fetch"},
		{"github.com", "/cdalar/onctl.git/git-receive-pack", true, "push"},
		{"github.com", "/cdalar/onctl.git/info/lfs/objects/batch", true, "LFS"},
		{"github.com", "/cdalar/other.git/git-upload-pack", false, "another repository"},
		{"github.com", "/cdalar/onctl", false, "the web UI is not git"},
		{"github.com", "/login", false, "not a repository path"},
	}
	for _, c := range cases {
		u, err := url.ParseRequestURI(c.path)
		if err != nil {
			t.Fatal(err)
		}
		if got := githubRepo(c.host, u, repos) == ""; got != c.allow {
			t.Errorf("%s%s: allowed=%v, want %v (%s)", c.host, c.path, got, c.allow, c.why)
		}
	}
}

// githubEnv runs the proxy with rules for api.github.com and github.com, whose
// upstream connections all go to one local TLS server. That server records
// each request and serves git repositories with git http-backend.
type githubEnv struct {
	proxyURL string
	caPath   string
	gitRoot  string
	client   *http.Client
	mu       sync.Mutex
	seen     []string // "path auth" of each request the upstream received
}

func newGitHubEnv(t *testing.T) *githubEnv {
	repos := []string{"cdalar/onctl"}
	return newRepoEnv(t, func(secret string) []config.Rule {
		return []config.Rule{
			{Host: "api.github.com", GitHubRepos: repos,
				Inject: &config.Inject{Header: "Authorization", Prefix: "Bearer ", Source: config.Source{FromFile: secret}}},
			{Host: "github.com", GitHubRepos: repos,
				Inject: &config.Inject{BasicUser: "x-access-token", Source: config.Source{FromFile: secret}}},
		}
	})
}

// newRepoEnv runs the proxy with the rules makeRules returns for a secret
// file holding "real-token". Every upstream connection goes to one local TLS
// server, which serves git over HTTP for any path ending in a git service
// (repositories under gitRoot) and echoes every other request's body.
func newRepoEnv(t *testing.T, makeRules func(secret string) []config.Rule) *githubEnv {
	dir := t.TempDir()
	e := &githubEnv{gitRoot: filepath.Join(dir, "git"), caPath: filepath.Join(dir, "ca.crt")}
	secret := filepath.Join(dir, "token")
	if err := os.WriteFile(secret, []byte("real-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	backend := &cgi.Handler{
		Path: gitPath(t, "git-http-backend"),
		Env:  []string{"GIT_PROJECT_ROOT=" + e.gitRoot, "GIT_HTTP_EXPORT_ALL=1"},
	}
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.seen = append(e.seen, r.URL.Path+" "+r.Header.Get("Authorization"))
		e.mu.Unlock()
		if p := r.URL.Path; strings.HasSuffix(p, "/info/refs") || strings.HasSuffix(p, "/git-upload-pack") || strings.HasSuffix(p, "/git-receive-pack") {
			if len(r.TransferEncoding) > 0 { // which net/http/cgi refuses
				b, _ := io.ReadAll(r.Body)
				r.Body, r.ContentLength, r.TransferEncoding = io.NopCloser(bytes.NewReader(b)), int64(len(b)), nil
			}
			backend.ServeHTTP(w, r)
			return
		}
		_, _ = io.Copy(w, r.Body) // echoed, so tests see what reached upstream
	}))
	t.Cleanup(up.Close)

	root, err := ca.LoadOrCreate(e.caPath, filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	p := New(local(makeRules(secret)), root, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	upRoots := x509.NewCertPool()
	upRoots.AddCert(up.Certificate())
	upAddr := up.Listener.Addr().String()
	p.transport = &http.Transport{
		// Every upstream is the local server; its certificate is for example.com.
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upAddr)
		},
		TLSClientConfig: &tls.Config{RootCAs: upRoots, ServerName: "example.com"},
	}
	ps := httptest.NewServer(p)
	t.Cleanup(ps.Close)
	e.proxyURL = ps.URL

	sandboxRoots := x509.NewCertPool()
	sandboxRoots.AddCert(root.Cert)
	pu, _ := url.Parse(ps.URL)
	e.client = &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(pu),
		TLSClientConfig: &tls.Config{RootCAs: sandboxRoots},
	}}
	return e
}

func gitPath(t *testing.T, name string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	out, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(strings.TrimSpace(string(out)), name)
}

// git runs git as a sandbox would: through the proxy, trusting its CA, with
// no credentials of its own.
func (e *githubEnv) git(t *testing.T, dir string, args ...string) (string, error) {
	home := t.TempDir()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + home, "GIT_CONFIG_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0", "GIT_SSL_CAINFO=" + e.caPath,
		"HTTPS_PROXY=" + e.proxyURL, "https_proxy=" + e.proxyURL, "NO_PROXY=", "no_proxy=",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com",
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (e *githubEnv) bareRepo(t *testing.T, name string) {
	p := filepath.Join(e.gitRoot, name)
	for _, args := range [][]string{
		{"init", "-q", "--bare", "-b", "main", p},
		{"-C", p, "config", "http.receivepack", "true"},
	} {
		if out, err := e.git(t, "", args...); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
}

// The agent can clone and push its task's repository, authenticated by a
// token it never sees, and cannot reach any other repository.
func TestGitCloneAndPushOnlyAllowedRepo(t *testing.T) {
	e := newGitHubEnv(t)
	e.bareRepo(t, "cdalar/onctl.git")
	e.bareRepo(t, "cdalar/other.git")
	work := t.TempDir()

	steps := [][]string{
		{"clone", "-q", "https://github.com/cdalar/onctl.git", "onctl"},
		{"-C", "onctl", "commit", "-q", "--allow-empty", "-m", "agent change"},
		{"-C", "onctl", "push", "-q", "origin", "HEAD:main"},
	}
	for _, args := range steps {
		if out, err := e.git(t, work, args...); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	if out, err := e.git(t, work, "clone", "-q", "https://github.com/cdalar/other.git", "other"); err == nil {
		t.Fatalf("clone of a repository outside the task succeeded:\n%s", out)
	}

	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:real-token"))
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.seen) == 0 {
		t.Fatal("upstream saw no requests")
	}
	for _, s := range e.seen {
		if strings.Contains(s, "/other.git") {
			t.Errorf("request for a denied repository reached upstream: %s", s)
		}
		if !strings.HasSuffix(s, " "+want) {
			t.Errorf("upstream request without the injected credential: %s", s)
		}
	}
}

func TestGitHubAPIThroughProxy(t *testing.T) {
	e := newGitHubEnv(t)
	cases := map[string]int{
		"https://api.github.com/repos/cdalar/onctl/pulls": 200,
		"https://api.github.com/repos/cdalar/other/pulls": 403,
		"https://api.github.com/graphql":                  403,
	}
	for u, want := range cases {
		req, _ := http.NewRequest("POST", u, bytes.NewReader(nil))
		resp, err := e.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%s: status %d, want %d", u, resp.StatusCode, want)
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.seen) != 1 || e.seen[0] != "/repos/cdalar/onctl/pulls Bearer real-token" {
		t.Fatalf("upstream saw %q, want only the allowed request with the real token", e.seen)
	}
}

// A request denied inside the tunnel looks like the upstream's answer, so its
// body must be what a JSON API client can parse: gh shows the message of a
// {"message": ...} body, and reports any other body as a parse error.
func TestDeniedRequestCarriesJSONMessage(t *testing.T) {
	e := newGitHubEnv(t)
	cases := map[string]string{
		"https://api.github.com/repos/cdalar/other/pulls": "repository cdalar/other is not allowed",
		// The hint lets Claude switch to REST instead of retrying gh pr.
		"https://api.github.com/graphql": "gh api repos/{owner}/{repo}/",
	}
	for u, want := range cases {
		req, _ := http.NewRequest("POST", u, bytes.NewReader(nil))
		resp, err := e.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var body struct{ Message string }
		err = json.NewDecoder(resp.Body).Decode(&body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("%s: body is not JSON: %v", u, err)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Errorf("%s: Content-Type %q", u, ct)
		}
		if !strings.HasPrefix(body.Message, "sandbox-proxy: ") || !strings.Contains(body.Message, want) {
			t.Errorf("%s: message %q, want it from sandbox-proxy and containing %q", u, body.Message, want)
		}
	}
}

// A sandbox may push branches, but not delete them or push anything else, such
// as tags. A denied push never reaches upstream.
func TestGitPushOnlyUpdatesBranches(t *testing.T) {
	e := newGitHubEnv(t)
	e.bareRepo(t, "cdalar/onctl.git")
	work := t.TempDir()
	for _, args := range [][]string{
		{"clone", "-q", "https://github.com/cdalar/onctl.git", "onctl"},
		{"-C", "onctl", "commit", "-q", "--allow-empty", "-m", "first"},
		{"-C", "onctl", "push", "-q", "origin", "HEAD:main", "HEAD:feature"},
		{"-C", "onctl", "tag", "v1"},
	} {
		if out, err := e.git(t, work, args...); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	denied := [][]string{
		{"push", "origin", "v1"},
		{"push", "origin", "--delete", "feature"},
		{"push", "origin", "HEAD:refs/notes/x"},
		{"push", "origin", "HEAD:main", "v1"}, // one bad ref denies the whole push
	}
	for _, args := range denied {
		e.mu.Lock()
		before := len(e.seen)
		e.mu.Unlock()
		if out, err := e.git(t, filepath.Join(work, "onctl"), args...); err == nil {
			t.Errorf("git %v succeeded:\n%s", args, out)
		}
		e.mu.Lock()
		for _, s := range e.seen[before:] {
			if strings.Contains(s, "git-receive-pack ") {
				t.Errorf("git %v: denied push reached upstream: %s", args, s)
			}
		}
		e.mu.Unlock()
	}
	out, err := e.git(t, "", "--git-dir", filepath.Join(e.gitRoot, "cdalar/onctl.git"), "for-each-ref", "--format=%(refname)")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Fields(out); strings.Join(got, " ") != "refs/heads/feature refs/heads/main" {
		t.Errorf("upstream refs %v, want only the two branches", got)
	}
}

// The REST API's git references endpoint follows the same rules as git push.
func TestGitHubAPIRefsOnlyUpdateBranches(t *testing.T) {
	e := newGitHubEnv(t)
	const refs = "https://api.github.com/repos/cdalar/onctl/git/refs"
	cases := []struct {
		method, url, body string
		want              int
	}{
		{"POST", refs, `{"ref":"refs/heads/x","sha":"abc"}`, 200},
		{"POST", refs, `{"ref":"refs/tags/v1","sha":"abc"}`, 403},
		{"POST", refs, `{"ref":"refs/tags/v1","Ref":"refs/heads/x"}`, 403}, // GitHub reads "ref"
		{"POST", refs, `{"sha":"abc"}`, 403},
		{"PATCH", refs + "/heads/x", `{"sha":"abc"}`, 200},
		{"PATCH", refs + "/heads/x", `{"sha":"abc","force":false}`, 200},
		{"PATCH", refs + "/heads/x", `{"sha":"abc","force":true}`, 403},
		{"PATCH", refs + "/heads/x", `{"sha":"abc","force":"true"}`, 403},
		{"PATCH", refs + "/heads/x", `sha=abc&force=true`, 403},
		{"POST", refs + "/heads/x", `{"sha":"abc","force":true}`, 403}, // the same as PATCH
		{"PATCH", refs + "/tags/v1", `{"sha":"abc"}`, 403},
		{"DELETE", refs + "/heads/x", "", 403},
		{"DELETE", refs + "/tags/v1", "", 403},
		{"GET", refs + "/tags/v1", "", 200},
	}
	for _, c := range cases {
		req, _ := http.NewRequest(c.method, c.url, strings.NewReader(c.body))
		resp, err := e.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != c.want {
			t.Errorf("%s %s %s: status %d, want %d", c.method, c.url, c.body, resp.StatusCode, c.want)
		}
		if c.want == 200 && string(got) != c.body {
			t.Errorf("%s %s: upstream got body %q, want %q", c.method, c.url, got, c.body)
		}
	}
}

// receivePack must hand the whole body on unchanged, however the reads that
// check it split it.
func TestReceivePackPutsBackTheBody(t *testing.T) {
	pkt := func(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }
	old, new := strings.Repeat("0", 40), strings.Repeat("a", 40)
	body := pkt(old+" "+new+" refs/heads/x\x00report-status\n") + "0000" + "PACK...rest of the pack"
	req := httptest.NewRequest("POST", "https://github.com/o/r.git/git-receive-pack", iotest.OneByteReader(strings.NewReader(body)))
	if reason := receivePack(req); reason != "" {
		t.Fatalf("denied: %s", reason)
	}
	got, _ := io.ReadAll(req.Body)
	if string(got) != body {
		t.Fatalf("body after the check %q, want %q", got, body)
	}
	for name, b := range map[string]string{
		"delete":         pkt(new+" "+old+" refs/heads/x\x00report-status\n") + "0000",
		"tag":            pkt(old+" "+new+" refs/tags/v1\x00report-status\n") + "0000",
		"second command": pkt(old+" "+new+" refs/heads/x\x00report-status\n") + pkt(old+" "+new+" refs/tags/v1\n") + "0000",
		"no flush":       pkt(old + " " + new + " refs/heads/x\n"),
		"bad length":     "zzzz",
		"short length":   "0003",
	} {
		req := httptest.NewRequest("POST", "https://github.com/o/r.git/git-receive-pack", strings.NewReader(b))
		if receivePack(req) == "" {
			t.Errorf("%s: allowed", name)
		}
	}
}
