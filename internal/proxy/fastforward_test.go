package proxy

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"crypto/rand"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An agent once force-pushed over someone's branch. A sandbox may add to a
// branch, and never make commits that are on the server disappear from it.
func TestGitPushOnlyAddsToBranches(t *testing.T) {
	for _, format := range []string{"sha1", "sha256"} {
		t.Run(format, func(t *testing.T) {
			t.Parallel()
			e := newGitHubEnv(t)
			e.bareRepo(t, "cdalar/onctl.git")
			bare := filepath.Join(e.gitRoot, "cdalar/onctl.git")
			if format == "sha256" {
				if err := os.RemoveAll(bare); err != nil {
					t.Fatal(err)
				}
				if out, err := e.git(t, "", "init", "-q", "--bare", "-b", "main", "--object-format=sha256", bare); err != nil {
					t.Skipf("git without SHA-256 repositories: %s", out)
				}
				if out, err := e.git(t, "", "-C", bare, "config", "http.receivepack", "true"); err != nil {
					t.Fatal(out)
				}
			}
			if out, err := e.git(t, "", "-C", bare, "config", "receive.advertisePushOptions", "true"); err != nil {
				t.Fatal(out)
			}
			work := filepath.Join(t.TempDir(), "w")
			run := func(args ...string) string {
				t.Helper()
				out, err := e.git(t, work, args...)
				if err != nil {
					t.Fatalf("git %v: %v\n%s", args, err, out)
				}
				return strings.TrimSpace(out)
			}
			tip := func(branch string) string {
				t.Helper()
				return run("--git-dir", bare, "rev-parse", branch)
			}
			pushed := func(branch string, args ...string) {
				t.Helper()
				run(append([]string{"push", "-q"}, args...)...)
				if got, want := tip(branch), run("rev-parse", "HEAD"); got != want {
					t.Errorf("push %v: %s is at %s, want %s", args, branch, got, want)
				}
			}
			refused := func(branch string, args ...string) {
				t.Helper()
				before := tip(branch)
				if out, err := e.git(t, work, append([]string{"push"}, args...)...); err == nil {
					t.Errorf("push %v succeeded:\n%s", args, out)
				}
				if got := tip(branch); got != before {
					t.Errorf("push %v moved %s from %s to %s", args, branch, before, got)
				}
			}
			commit := func(name string, content []byte) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(work, name), content, 0o600); err != nil {
					t.Fatal(err)
				}
				run("add", ".")
				run("commit", "-q", "-m", name)
			}

			if out, err := e.git(t, "", "clone", "-q", "https://github.com/cdalar/onctl.git", work); err != nil {
				t.Fatal(out)
			}
			commit("base", []byte("base"))
			pushed("main", "origin", "HEAD:main")
			run("checkout", "-q", "-b", "x")
			commit("one", []byte("1"))
			pushed("x", "origin", "x") // a new branch
			commit("two", []byte("2"))
			commit("three", []byte("3"))
			pushed("x", "origin", "x")
			commit("four", []byte("4"))
			pushed("x", "-o", "ci.skip", "origin", "x")
			commit("five", []byte("5"))
			pushed("x", "--force", "origin", "x") // forced, but only adds

			// Larger than http.postBuffer: git probes, then sends in chunks.
			big := make([]byte, 3<<20)
			_, _ = rand.Read(big)
			commit("big", big)
			pushed("x", "origin", "x")

			// Commits stored as deltas of each other, as a repack leaves them.
			long := strings.Repeat("a line that every message has\n", 200)
			for i := range 30 {
				run("commit", "-q", "--allow-empty", "-m", fmt.Sprintf("%d\n\n%s", i, long))
			}
			run("repack", "-adfq", "--depth=50", "--window=50")
			pushed("x", "origin", "x")

			run("commit", "-q", "--amend", "--allow-empty", "-m", "amended")
			refused("x", "--force", "origin", "x")
			refused("x", "--force-with-lease", "origin", "x")
			refused("x", "origin", "+x")
			refused("main", "--force", "origin", "x~20:main", "x") // one bad update refuses both
			run("reset", "-q", "--hard", "x~5")
			refused("x", "--force", "origin", "x") // back to an older commit
			run("checkout", "-q", "--orphan", "other")
			run("commit", "-q", "--allow-empty", "-m", "unrelated")
			refused("x", "--force", "origin", "other:x")

			// Someone else's work arrives on main; a merge keeps both histories.
			run("checkout", "-q", "-B", "main", "origin/main")
			commit("theirs", []byte("theirs"))
			pushed("main", "origin", "main")
			run("checkout", "-q", "-B", "x", "origin/x")
			run("merge", "-q", "--no-ff", "-m", "merge", "main")
			pushed("x", "origin", "x")

			// The commits in between are on the server already, so they are not in the
			// pack: refused, though harmless. The message says to merge with --no-ff.
			run("push", "-q", "origin", "x~30:refs/heads/behind")
			refused("behind", "origin", "x:behind")
		})
	}
}

// The client writes the pack, so nothing in it but a commit's content may
// count: the ID it is pushed under is checked against its hash.
func TestReceivePackProvesFastForward(t *testing.T) {
	pkt := func(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }
	tree := "tree " + strings.Repeat("1", 40) + "\n"
	rest := "author t <t@example.com> 1 +0000\ncommitter t <t@example.com> 1 +0000\n\n"
	old := strings.Repeat("a", 40)
	onOld := tree + "parent " + old + "\n" + rest + "m\n"
	root := tree + rest + "parent " + old + "\n"
	entry := func(kind byte, s string) string {
		var b bytes.Buffer
		n := len(s)
		c := kind<<4 | byte(n&15)
		for n >>= 4; n > 0; n >>= 7 {
			b.WriteByte(c | 0x80)
			c = byte(n & 0x7f)
		}
		b.WriteByte(c)
		z := zlib.NewWriter(&b)
		_, _ = z.Write([]byte(s))
		_ = z.Close()
		return b.String()
	}
	pack := func(entries ...string) string {
		return fmt.Sprintf("PACK\x00\x00\x00\x02\x00\x00\x00%c", len(entries)) + strings.Join(entries, "") + "trailer"
	}
	push := func(new, pack string) string {
		return pkt(old+" "+new+" refs/heads/x\x00report-status\n") + "0000" + pack
	}
	id := func(c string) string { return commitID([]byte(c), 40) }
	cases := []struct {
		name, body string
		allow      bool
	}{
		{"on top of the old commit", push(id(onOld), pack(entry(1, onOld))), true},
		{"followed by other objects", push(id(onOld), pack(entry(1, onOld), entry(2, "x"), "\xffjunk")), true},
		{"no pack", push(id(onOld), ""), false},
		{"an empty pack", push(id(onOld), pack()), false},
		{"a commit of another ID", push(strings.Repeat("b", 40), pack(entry(1, onOld))), false},
		{"the parent only in the message", push(id(root), pack(entry(1, root))), false},
		{"a blob that looks like a commit", push(id(onOld), pack(entry(3, onOld))), false},
		{"a truncated commit", push(id(onOld), pack(entry(1, onOld)[:20])), false},
		{"no change", push(old, ""), true},
	}
	for _, c := range cases {
		req := httptest.NewRequest("POST", "https://github.com/o/r.git/git-receive-pack", strings.NewReader(c.body))
		reason := receivePack(req)
		if (reason == "") != c.allow {
			t.Errorf("%s: allowed=%v, want %v (%s)", c.name, reason == "", c.allow, reason)
		}
		if got, _ := io.ReadAll(req.Body); c.allow && string(got) != c.body {
			t.Errorf("%s: the body changed", c.name)
		}
	}
}

// A sandbox can't make the proxy hold an endless push in memory.
func TestPackCommitsStopsReading(t *testing.T) {
	t.Parallel()
	// A commit whose compressed data never ends: empty stored blocks.
	endless := io.MultiReader(strings.NewReader("PACK\x00\x00\x00\x02\x00\x00\x00\x01\x15\x78\x01"), repeat("\x00\x00\x00\xff\xff"))
	r := &recorder{r: bufio.NewReader(endless)}
	if got := packCommits(r, 40); len(got) != 0 {
		t.Errorf("commits %v from an endless one", got)
	}
	if n := r.read.Len(); n > maxPackRead+maxCommit {
		t.Errorf("held %d bytes", n)
	}
}

type repeat string

func (s repeat) Read(p []byte) (int, error) {
	n := 0
	for n+len(s) <= len(p) {
		n += copy(p[n:], s)
	}
	return n, nil
}
