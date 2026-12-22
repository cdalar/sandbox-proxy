package proxy

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cdalar/sandbox-proxy/internal/ca"
	"github.com/cdalar/sandbox-proxy/internal/config"
)

func TestAzureDevOpsRepoPaths(t *testing.T) {
	repos := []string{"DefaultCollection/proj/repo", "tfs/Coll/other proj/r2"}
	cases := []struct {
		path  string
		allow bool
		why   string
	}{
		{"/DefaultCollection/proj/_git/repo/info/refs", true, "git ref discovery"},
		{"/DefaultCollection/proj/_git/repo/git-upload-pack", true, "fetch"},
		{"/DefaultCollection/proj/_git/repo/git-receive-pack", true, "push"},
		{"/defaultcollection/PROJ/_GIT/Repo/info/refs", true, "Azure DevOps paths are case-insensitive"},
		{"/DefaultCollection/proj/_apis/git/repositories/repo", true, "the repository"},
		{"/DefaultCollection/proj/_apis/git/repositories/repo/pullrequests", true, "its pull requests"},
		{"/DefaultCollection/proj/_apis/git/repositories/repo/pullRequests/1/threads", true, "PR comments"},
		{"/tfs/Coll/other%20proj/_git/r2/info/refs", true, "a collection under a virtual directory, a project with a space"},
		{"/DefaultCollection/proj/_apis/git/repositories/0b785637-0d84-4fc9-8e18-7da1c9235219/pullrequests", false, "a repository ID could be any repository"},
		{"/DefaultCollection/proj/_apis/git/repositories", false, "lists the project's repositories"},
		{"/DefaultCollection/proj/_apis/git/repositories/repo2", false, "another repository"},
		{"/DefaultCollection/proj/_git/repo2/info/refs", false, "another repository over git"},
		{"/DefaultCollection/proj2/_git/repo/info/refs", false, "the same name in another project"},
		{"/Other/proj/_git/repo/info/refs", false, "another collection"},
		{"/DefaultCollection/proj/_apis/wit/workitems/1", false, "work items"},
		{"/DefaultCollection/_apis/git/repositories/repo", false, "collection-level API"},
		{"/DefaultCollection/proj/_git/repo", false, "the web UI is not git"},
		{"/DefaultCollection/proj/_apis/git/repositories/repo/../repo2", false, "dot segments could resolve elsewhere"},
		{"/DefaultCollection/proj/_apis/git/repositories/repo%2F..%2Frepo2", false, "an encoded slash could resolve elsewhere"},
	}
	for _, c := range cases {
		u, err := url.ParseRequestURI(c.path)
		if err != nil {
			t.Fatal(err)
		}
		reason, _, _ := azureDevOpsRepo(u, repos)
		if got := reason == ""; got != c.allow {
			t.Errorf("%s: allowed=%v, want %v (%s): %s", c.path, got, c.allow, c.why, reason)
		}
	}
}

const adoHost = "ado.example.com"

func newAzureDevOpsEnv(t *testing.T) *githubEnv {
	return newRepoEnv(t, func(secret string) []config.Rule {
		return []config.Rule{{Host: adoHost, AzureDevOpsRepos: []string{"DefaultCollection/proj/repo"},
			Inject: &config.Inject{BasicUser: "pat", Source: config.Source{FromFile: secret}}}}
	})
}

// git through the proxy reaches only the run's repository, with the PAT
// added by the proxy, and pushes only branches.
func TestAzureDevOpsGit(t *testing.T) {
	e := newAzureDevOpsEnv(t)
	e.bareRepo(t, "DefaultCollection/proj/_git/repo")
	e.bareRepo(t, "DefaultCollection/proj/_git/other")
	work := t.TempDir()
	base := "https://" + adoHost + "/DefaultCollection/proj/_git/"
	for _, args := range [][]string{
		{"clone", "-q", base + "repo", "repo"},
		{"-C", "repo", "commit", "-q", "--allow-empty", "-m", "first"},
		{"-C", "repo", "push", "-q", "origin", "HEAD:main", "HEAD:feature"},
		{"-C", "repo", "tag", "v1"},
	} {
		if out, err := e.git(t, work, args...); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	for _, args := range [][]string{
		{"clone", "-q", base + "other", "other"},
		{"-C", "repo", "push", "origin", "v1"},
		{"-C", "repo", "push", "origin", "--delete", "feature"},
	} {
		if out, err := e.git(t, work, args...); err == nil {
			t.Errorf("git %v succeeded:\n%s", args, out)
		}
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("pat:real-token"))
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, s := range e.seen {
		if strings.Contains(s, "/_git/other/") {
			t.Errorf("request for a denied repository reached upstream: %s", s)
		}
		if !strings.HasSuffix(s, " "+want) {
			t.Errorf("upstream request without the injected PAT: %s", s)
		}
	}
}

// The REST API's ref-changing endpoints follow the same rules as git push;
// pull requests and their comments go through.
func TestAzureDevOpsRESTRefs(t *testing.T) {
	e := newAzureDevOpsEnv(t)
	const repo = "https://" + adoHost + "/DefaultCollection/proj/_apis/git/repositories/repo"
	zero := strings.Repeat("0", 40)
	cases := []struct {
		method, url, body string
		want              int
	}{
		{"POST", repo + "/pullrequests?api-version=7.0", `{"sourceRefName":"refs/heads/x","targetRefName":"refs/heads/main","title":"t"}`, 200},
		{"POST", repo + "/pullRequests/1/threads?api-version=7.0", `{"comments":[{"content":"hi"}]}`, 200},
		{"POST", repo + "/refs?api-version=7.0", `[{"name":"refs/heads/x","oldObjectId":"` + zero + `","newObjectId":"abc"}]`, 200},
		{"POST", repo + "/refs?api-version=7.0", `[{"name":"refs/heads/x","oldObjectId":"abc","newObjectId":"` + zero + `"}]`, 403},
		{"POST", repo + "/refs?api-version=7.0", `[{"name":"refs/heads/x","newObjectId":"abc"},{"name":"refs/tags/v1","newObjectId":"abc"}]`, 403},
		{"POST", repo + "/refs?api-version=7.0", `[{"name":"refs/heads/x","Name":"refs/tags/v1","newObjectId":"abc"}]`, 403}, // which one counts is ambiguous
		{"POST", repo + "/refs?api-version=7.0", `[{"NAME":"refs/tags/v1","newObjectId":"abc"}]`, 403},                       // keys match without regard to case
		{"POST", repo + "/pushes?api-version=7.0", `{"refUpdates":[{"name":"refs/heads/x","oldObjectId":"abc"}],"commits":[]}`, 200},
		{"POST", repo + "/refs?api-version=7.0", `[{"name":"refs/heads/x","oldObjectId":"abc","newObjectId":"def"}]`, 403}, // may rewrite history
		{"POST", repo + "/refs?api-version=7.0", `[{"name":"refs/heads/x","newObjectId":"def"}]`, 403},
		{"POST", repo + "/pushes?api-version=7.0", `{"refUpdates":[{"name":"refs/heads/x","oldObjectId":"abc","newObjectId":"def"}],"commits":[]}`, 403},
		{"POST", repo + "/pushes?api-version=7.0", `{"refUpdates":[{"name":"refs/heads/x","oldObjectId":"abc"}],"commits":[{"Parents":["def"]}]}`, 403},
		{"POST", repo + "/pushes?api-version=7.0", `{"refUpdates":[{"name":"refs/tags/v1","oldObjectId":"abc"}],"commits":[]}`, 403},
		{"POST", repo + "/annotatedtags?api-version=7.0", `{"name":"v1","taggedObject":{"objectId":"abc"}}`, 403},
		{"GET", repo + "/refs?api-version=7.0", "", 200},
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
			t.Errorf("%s %s %s: status %d, want %d: %s", c.method, c.url, c.body, resp.StatusCode, c.want, got)
		}
		if c.want == 200 && string(got) != c.body {
			t.Errorf("%s %s: upstream got body %q, want %q", c.method, c.url, got, c.body)
		}
	}
}

// With upstream_ca, the proxy connects to a server whose certificate comes
// from a CA the system doesn't trust; without it, it doesn't.
func TestTrustUpstream(t *testing.T) {
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(up.Close)
	dir := t.TempDir()
	e := newRepoEnv(t, func(secret string) []config.Rule {
		return []config.Rule{{Host: "example.com", Inject: &config.Inject{Header: "X-Key", Source: config.Source{FromFile: secret}}}}
	})
	// newRepoEnv's proxy trusts its own upstream; build one that trusts nothing extra.
	p := New(local([]config.Rule{{Host: "example.com", Inject: &config.Inject{Header: "X-Key", Source: config.Source{FromFile: writeSecret(t, dir)}}}}),
		envCA(t, e), slog.New(slog.NewJSONHandler(io.Discard, nil)))
	tr := p.transport.(*http.Transport)
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, up.Listener.Addr().String())
	}
	ps := httptest.NewServer(p)
	t.Cleanup(ps.Close)
	pu, _ := url.Parse(ps.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: e.client.Transport.(*http.Transport).TLSClientConfig}}
	get := func() int {
		resp, err := client.Get("https://example.com/")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if s := get(); s != http.StatusBadGateway {
		t.Fatalf("without upstream_ca: status %d, want 502", s)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: up.Certificate().Raw})
	if err := p.TrustUpstream(cert); err != nil {
		t.Fatal(err)
	}
	if s := get(); s != http.StatusOK {
		t.Fatalf("with upstream_ca: status %d, want 200", s)
	}
	if err := p.TrustUpstream([]byte("not a certificate")); err == nil {
		t.Error("TrustUpstream accepted a file with no certificates")
	}
}

func writeSecret(t *testing.T, dir string) string {
	f := filepath.Join(dir, "secret")
	if err := os.WriteFile(f, []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

// envCA loads the CA the environment's proxy intercepts with, which its
// client trusts.
func envCA(t *testing.T, e *githubEnv) *ca.CA {
	root, err := ca.LoadOrCreate(e.caPath, filepath.Join(filepath.Dir(e.caPath), "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// A client that doesn't ask for compression must get the upstream's answer
// as the upstream sent it, with its length. Azure DevOps Server's IIS
// compresses whenever asked; a proxy that asked on its own decompressed the
// answer, dropped Content-Length and left the client waiting for its end.
func TestRelayDoesNotAskForCompression(t *testing.T) {
	var asked []string
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.Header.Get("Accept-Encoding"))
		_, _ = io.WriteString(w, "plain")
	}))
	t.Cleanup(up.Close)
	e := newRepoEnv(t, func(secret string) []config.Rule {
		return []config.Rule{{Host: "example.com", Inject: &config.Inject{Header: "X-Key", Source: config.Source{FromFile: secret}}}}
	})
	p := New(local([]config.Rule{{Host: "example.com", Inject: &config.Inject{Header: "X-Key", Source: config.Source{FromFile: writeSecret(t, t.TempDir())}}}}),
		envCA(t, e), slog.New(slog.NewJSONHandler(io.Discard, nil)))
	tr := p.transport.(*http.Transport)
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, up.Listener.Addr().String())
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: up.Certificate().Raw})
	if err := p.TrustUpstream(cert); err != nil {
		t.Fatal(err)
	}
	ps := httptest.NewServer(p)
	t.Cleanup(ps.Close)
	pu, _ := url.Parse(ps.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableCompression: true,
		TLSClientConfig: e.client.Transport.(*http.Transport).TLSClientConfig}}
	resp, err := client.Get("https://example.com/")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.ContentLength != int64(len("plain")) {
		t.Errorf("Content-Length %d, want %d", resp.ContentLength, len("plain"))
	}
	if len(asked) != 1 || asked[0] != "" {
		t.Errorf("upstream was asked for Accept-Encoding %q, want none", asked)
	}
}
