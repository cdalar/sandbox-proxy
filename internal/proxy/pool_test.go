package proxy

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// barrier holds callers until n of them wait, then lets those n go.
type barrier struct {
	mu      sync.Mutex
	n       int
	waiting int
	release chan struct{}
}

func (b *barrier) wait() {
	b.mu.Lock()
	b.waiting++
	release := b.release
	if b.waiting == b.n {
		close(release)
		b.release, b.waiting = make(chan struct{}), 0
	}
	b.mu.Unlock()
	<-release
}

// A sandbox that makes many requests at once (an agent's parallel tool calls,
// a package install) must not cost a new upstream connection, and for HTTPS a
// new handshake, for most of them.
func TestUpstreamConnectionsAreReused(t *testing.T) {
	const clients = 16
	var conns atomic.Int32
	together := &barrier{n: clients, release: make(chan struct{})}
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		together.wait() // all of a round's requests are in flight at once
		_, _ = io.WriteString(w, "ok")
	}))
	up.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	up.Start()
	t.Cleanup(up.Close)
	p, _ := start(t, "127.0.0.1")
	c := client(p.URL, nil)

	round := func() {
		var wg sync.WaitGroup
		for range clients {
			wg.Add(1)
			go func() {
				defer wg.Done()
				resp, err := c.Get(up.URL)
				if err != nil {
					t.Error(err)
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}()
		}
		wg.Wait()
	}
	round()
	if got := conns.Load(); got != clients {
		t.Fatalf("first round: %d upstream connections, want %d", got, clients)
	}
	time.Sleep(50 * time.Millisecond) // the proxy has put them back in its pool
	round()
	if got := conns.Load(); got != clients {
		t.Errorf("second round opened %d new upstream connections, want 0", got-clients)
	}
}
