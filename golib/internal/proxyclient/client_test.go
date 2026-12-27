package proxyclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/legogit007/tv-router/golib/internal/dnsmatch"
	"github.com/legogit007/tv-router/golib/internal/proxylink"
	"github.com/legogit007/tv-router/golib/internal/proxytest"
)

const (
	webDest  = "203.0.113.5:80"
	echoDest = "203.0.113.7:7"
	holeDest = "203.0.113.9:9"
)

// logLines collects what a client logs.
type logLines struct {
	mu sync.Mutex
	l  []string
}

func (l *logLines) logf(f string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.l = append(l.l, fmt.Sprintf(f, a...))
}

func (l *logLines) count(s string) (n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, x := range l.l {
		if strings.Contains(x, s) {
			n++
		}
	}
	return n
}

// fast shortens the client's waits for a test.
func fast(t *testing.T) {
	old := Times
	Times.SilentAfter, Times.CheckEvery, Times.CheckWait = 100*time.Millisecond, 150*time.Millisecond, 500*time.Millisecond
	Times.UDPTry = 200 * time.Millisecond
	t.Cleanup(func() { Times = old })
}

// dialled records the addresses the package opens sockets to.
func dialled(t *testing.T) func() []string {
	old := DialHost
	var mu sync.Mutex
	var to []string
	DialHost = func(ctx context.Context, network, address string) (net.Conn, error) {
		mu.Lock()
		to = append(to, network+" "+address)
		mu.Unlock()
		return old(ctx, network, address)
	}
	t.Cleanup(func() { DialHost = old })
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(to)
	}
}

func newClient(t testing.TB, link string, lines *logLines) *Client {
	t.Helper()
	l, err := proxylink.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	if lines == nil {
		lines = &logLines{}
	}
	c, err := New(l, netip.MustParseAddrPort(l.Server()), lines.logf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func short(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// eachKindAtOnce is eachKind with the servers side by side, for slow tests.
func eachKindAtOnce(t *testing.T, f func(t *testing.T, n *proxytest.Net, s *proxytest.Server)) {
	eachKind(t, func(t *testing.T, n *proxytest.Net, s *proxytest.Server) {
		t.Parallel()
		f(t, n, s)
	})
}

// eachKind runs f with a server of every kind and cipher.
func eachKind(t *testing.T, f func(t *testing.T, n *proxytest.Net, s *proxytest.Server)) {
	quickHysteria2(t)
	for _, o := range hysteria2Kinds {
		t.Run(strings.TrimSpace("hysteria2 "+o.Obfs), func(t *testing.T) {
			n := proxytest.NewNet(t, "203.0.113.50")
			f(t, n, proxytest.NewHysteria2(t, n, o).Server)
		})
	}
	t.Run("socks5", func(t *testing.T) {
		n := proxytest.NewNet(t, "203.0.113.50")
		f(t, n, proxytest.NewSOCKS5(t, n, "", "").Server)
	})
	t.Run("socks5 with a password", func(t *testing.T) {
		n := proxytest.NewNet(t, "203.0.113.50")
		f(t, n, proxytest.NewSOCKS5(t, n, "us er", "p@ss:w/rd").Server)
	})
	for _, m := range proxylink.Methods {
		t.Run(m, func(t *testing.T) {
			n := proxytest.NewNet(t, "203.0.113.50")
			f(t, n, proxytest.NewShadowsocks(t, n, m, false).Server)
		})
		if strings.HasPrefix(m, "2022-blake3-aes") {
			t.Run(m+" with two keys", func(t *testing.T) {
				n := proxytest.NewNet(t, "203.0.113.50")
				f(t, n, proxytest.NewShadowsocks(t, n, m, true).Server)
			})
		}
	}
}

func get(ctx context.Context, c *Client, url string) (string, error) {
	h := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: c.DialContext}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := h.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

func TestTCP(t *testing.T) {
	eachKind(t, func(t *testing.T, n *proxytest.Net, s *proxytest.Server) {
		to := dialled(t)
		c := newClient(t, s.Link, nil)
		for _, host := range []string{"203.0.113.5", "web.example"} {
			if got, err := get(short(t), c, "http://"+host+"/"); err != nil || got != "203.0.113.50" {
				t.Fatalf("%s: %q, %v", host, got, err)
			}
			if n.Count("tcp "+host+":80") != 1 {
				t.Errorf("the proxy was asked for %q", n.Asked())
			}
		}

		// Much data both ways at once, then the end of one way: the rest of
		// the answer still arrives.
		conn, err := c.DialContext(short(t), "tcp", echoDest)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		sent := make([]byte, 3<<20)
		_, _ = rand.Read(sent)
		go func() {
			_, _ = conn.Write(sent)
			_ = conn.(interface{ CloseWrite() error }).CloseWrite()
		}()
		got, err := io.ReadAll(conn)
		if strings.HasPrefix(s.Link, "hysteria2") && errors.Is(err, errEnded) {
			err = nil // it can't pass the end on, and this target waits for it
		}
		if err != nil || !bytes.Equal(got, sent) {
			t.Fatalf("%d of %d bytes came back, %v", len(got), len(sent), err)
		}
		age, rx, tx := c.Stats()
		if age < 0 || age > 5 || rx < int64(len(sent)) || tx < int64(len(sent)) {
			t.Errorf("stats %d %d %d", age, rx, tx)
		}
		for _, a := range to() {
			if !strings.HasSuffix(a, " "+s.Addr.String()) && strings.HasPrefix(a, "tcp ") {
				t.Errorf("dialled %s, not the proxy", a)
			}
		}
	})
}

// A client that says nothing first still reaches a server that speaks first.
func TestServerSpeaksFirst(t *testing.T) {
	eachKind(t, func(t *testing.T, n *proxytest.Net, s *proxytest.Server) {
		c := newClient(t, s.Link, nil)
		if _, err := c.DialContext(short(t), "tcp", webDest); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "the request", func() bool { return n.Count("tcp "+webDest) == 1 })
	})
}

func TestUDP(t *testing.T) {
	fast(t)
	eachKind(t, func(t *testing.T, n *proxytest.Net, s *proxytest.Server) {
		lines := &logLines{}
		c := newClient(t, s.Link, lines)
		waitFor(t, "UDP", c.UDP)
		if lines.count("carries UDP") != 1 {
			t.Errorf("log: %q", lines.l)
		}
		conn, err := c.DialContext(short(t), "udp", echoDest)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		b := make([]byte, 65535)
		sizes := []int{1, 1200, 0, 1472, 5000}
		if strings.HasPrefix(s.Link, "hysteria2") {
			sizes = []int{1, 1200, 1472, 4000} // it carries no empty datagrams and none over 4 KiB
		}
		for _, size := range sizes {
			msg := make([]byte, size)
			_, _ = rand.Read(msg)
			if _, err := conn.Write(msg); err != nil {
				t.Fatal(err)
			}
			got, err := conn.Read(b)
			if err != nil || !bytes.Equal(b[:got], msg) {
				t.Fatalf("size %d: %d bytes back, %v", size, got, err)
			}
		}
		if !slices.Contains(n.Asked(), "udp "+echoDest) {
			t.Errorf("asked: %q", n.Asked())
		}
		// A read with nothing to read times out and the flow goes on.
		_ = conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		var ne net.Error
		if _, err := conn.Read(b); !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("read: %v", err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		_, _ = conn.Write([]byte("again"))
		if got, err := conn.Read(b); err != nil || string(b[:got]) != "again" {
			t.Fatalf("%q, %v", b[:got], err)
		}
	})
}

// Datagrams that aren't the flow's own are skipped and don't end it.
func TestUDPFromElsewhereIsSkipped(t *testing.T) {
	fast(t)
	other := netip.MustParseAddrPort("203.0.113.99:7")
	own := netip.MustParseAddrPort(echoDest)
	udpHead := func(frag byte, a netip.AddrPort) []byte { return proxytest.AppendAddr([]byte{0, 0, frag}, a) }
	n := proxytest.NewNet(t, "")
	socks := proxytest.NewSOCKS5(t, n, "", "")
	socks.Mangle.Set(func(b []byte) [][]byte {
		return [][]byte{
			{}, {0}, {0, 0, 0}, {0, 0, 0, 1, 2}, {0, 0, 0, 9, 9, 9}, {0, 0, 0, 3, 200, 'a'},
			append(udpHead(0, other), "wrong source"...),
			append(udpHead(1, own), "a fragment"...),
			append([]byte{0, 0, 0, 3, 1, 'a', 0, 7}, "a name"...),
			b,
		}
	})
	ss := proxytest.NewShadowsocks(t, n, "aes-128-gcm", false)
	skip := func(b []byte) [][]byte {
		return [][]byte{{}, {1, 2}, {9, 9, 9}, append(proxytest.AppendAddr(nil, other), "wrong source"...), b}
	}
	ss.Mangle.Set(skip)
	ss22 := proxytest.NewShadowsocks(t, n, "2022-blake3-aes-128-gcm", false)
	ss22.Mangle.Set(skip)
	for _, s := range []*proxytest.Server{socks.Server, ss.Server, ss22.Server} {
		c := newClient(t, s.Link, nil)
		waitFor(t, "UDP", c.UDP)
		conn, err := c.DialContext(short(t), "udp", echoDest)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		b := make([]byte, 2000) // smaller than the largest datagram
		for _, msg := range []string{"one", "two"} {
			_, _ = conn.Write([]byte(msg))
			if got, err := conn.Read(b); err != nil || string(b[:got]) != msg {
				t.Fatalf("%s: %q, %v", s.Link[:5], b[:got], err)
			}
		}
		_ = conn.Close()
	}
}

// A server that breaks the 2022 packet format ends that flow at most.
func TestHostile2022Packets(t *testing.T) {
	fast(t)
	for _, method := range []string{"2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"} {
		for name, forge := range map[string]func(*uint64, []byte) []byte{
			"padding past the end": func(_ *uint64, b []byte) []byte { b[17], b[18] = 0xff, 0xff; return b },
			"session 0":            func(s *uint64, b []byte) []byte { *s = 0; return b },
			"cut short":            func(_ *uint64, b []byte) []byte { return b[:12] },
			"empty":                func(*uint64, []byte) []byte { return nil },
			"another session":      func(_ *uint64, b []byte) []byte { b[9] ^= 1; return b },
			"an old packet":        func(_ *uint64, b []byte) []byte { b[4] ^= 1; return b },
		} {
			if name == "session 0" && strings.HasSuffix(method, "poly1305") {
				continue // this cipher has no key per session, so 0 is as good as any
			}
			t.Run(method+" "+name, func(t *testing.T) {
				n := proxytest.NewNet(t, "ok")
				s := proxytest.NewShadowsocks(t, n, method, false)
				s.Forge.Set(forge)
				c := newClient(t, s.Link, nil)
				conn, err := c.DialContext(short(t), "udp", echoDest)
				if err != nil {
					t.Fatal(err)
				}
				_ = conn.SetDeadline(time.Now().Add(200 * time.Millisecond))
				_, _ = conn.Write([]byte("x"))
				if n, err := conn.Read(make([]byte, 65535)); err == nil {
					t.Errorf("took %d bytes", n)
				}
				if got, err := get(short(t), c, "http://"+webDest+"/"); err != nil || got != "ok" {
					t.Fatalf("TCP afterwards: %q, %v", got, err)
				}
			})
		}
	}
}

// The relay is always the proxy's own address, whatever the server says.
func TestSOCKS5RelayAddress(t *testing.T) {
	fast(t)
	to := dialled(t)
	n := proxytest.NewNet(t, "")
	for _, set := range []func(*proxytest.SOCKS5){
		func(s *proxytest.SOCKS5) { s.Relay.Set(netip.MustParseAddr("0.0.0.0")) },
		func(s *proxytest.SOCKS5) { s.Relay.Set(netip.MustParseAddr("192.168.7.7")) },
		func(s *proxytest.SOCKS5) { s.Relay.Set(netip.MustParseAddr("2001:db8::7")) },
		func(s *proxytest.SOCKS5) { s.Name.Set("relay.example") },
	} {
		s := proxytest.NewSOCKS5(t, n, "", "")
		set(s)
		c := newClient(t, s.Link, nil)
		waitFor(t, "UDP", c.UDP)
	}
	for _, a := range to() {
		if !strings.Contains(a, " 127.0.0.1:") {
			t.Errorf("dialled %s", a)
		}
	}
}

// Closing the control connection ends the flow.
func TestSOCKS5ControlEndsFlow(t *testing.T) {
	fast(t)
	n := proxytest.NewNet(t, "")
	s := proxytest.NewSOCKS5(t, n, "", "")
	c := newClient(t, s.Link, nil)
	conn, err := c.DialContext(short(t), "udp", echoDest)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	time.AfterFunc(50*time.Millisecond, s.Kill)
	var ne net.Error
	if _, err := conn.Read(make([]byte, 100)); err == nil || errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("read: %v", err)
	}
}

func TestNoUDP(t *testing.T) {
	fast(t)
	eachKindAtOnce(t, func(t *testing.T, n *proxytest.Net, s *proxytest.Server) {
		s.NoUDP.Store(true)
		lines := &logLines{}
		c := newClient(t, s.Link, lines)
		waitFor(t, "the check", func() bool { return lines.count("doesn't carry UDP") == 1 })
		if c.UDP() {
			t.Error("UDP reported")
		}
		waitFor(t, "a sign that it relays TCP", func() bool { age, _, _ := c.Stats(); return age >= 0 })
		// It learns when that changes, after a network change or by itself.
		s.NoUDP.Store(false)
		c.Reset()
		waitFor(t, "UDP after a reset", c.UDP)
		s.NoUDP.Store(true)
		c.udpChecked.Store(c.now() - int64(Times.UDPEvery+time.Second))
		waitFor(t, "UDP gone", func() bool { return !c.UDP() })
		if lines.count("carries UDP") != 1 || lines.count("doesn't carry UDP") != 2 {
			t.Errorf("log: %q", lines.l)
		}
	})
}

// A closed UDP port refuses at once, before anything shows whether the proxy
// is there. TCP then tells, so a live proxy's UDP is known to be off until the
// next regular check, and a dead one's isn't judged.
func TestUDPPortClosed(t *testing.T) {
	fast(t)
	start := func(t *testing.T) (*proxytest.Shadowsocks, *logLines) {
		return proxytest.NewShadowsocks(t, proxytest.NewNet(t, ""), "aes-128-gcm", false), &logLines{}
	}
	const no = "doesn't carry UDP"
	settled := func(t *testing.T, c *Client) {
		t.Helper()
		if age := c.now() - c.udpChecked.Load(); c.UDP() || age > int64(time.Minute) {
			t.Errorf("UDP %v, and the next check is due %v early", c.UDP(), time.Duration(age))
		}
	}
	due := func(c *Client) { c.udpChecked.Store(c.now() - int64(Times.UDPEvery+time.Second)); c.UDP() }
	t.Run("from the start", func(t *testing.T) {
		s, lines := start(t)
		s.CloseUDP()
		c := newClient(t, s.Link, lines)
		waitFor(t, "the check", func() bool { return lines.count(no) == 1 })
		settled(t, c)
	})
	t.Run("later", func(t *testing.T) {
		s, lines := start(t)
		c := newClient(t, s.Link, lines)
		waitFor(t, "UDP", c.UDP)
		s.CloseUDP()
		due(c)
		waitFor(t, "the check", func() bool { return lines.count(no) == 1 })
		settled(t, c)
	})
	t.Run("with the proxy", func(t *testing.T) {
		s, lines := start(t)
		c := newClient(t, s.Link, lines)
		waitFor(t, "UDP", c.UDP)
		s.Stop()
		due(c)
		waitFor(t, "the check", func() bool { return c.now()-c.udpChecked.Load() > int64(time.Minute) })
		if lines.count(no) != 0 {
			t.Errorf("log: %q", lines.l)
		}
	})
}

// steppedBack is a time whose clock reads d earlier while the time since
// another moment is unchanged, as after the TV's clock is corrected.
func steppedBack(t *testing.T, at time.Time, d time.Duration) time.Time {
	t.Helper()
	back := at
	*(*uint64)(unsafe.Pointer(&back)) -= uint64(d/time.Second) << 30 // #nosec G103 -- the package has no other way to do it
	if back.Sub(at) != 0 || at.Unix()-back.Unix() != int64(d/time.Second) {
		t.Fatal("time.Time is laid out in another way now")
	}
	return back
}

// Correcting the TV's clock doesn't make an old answer look new, or stop the
// checks.
func TestClockMovesBack(t *testing.T) {
	fast(t)
	old := clock
	var moved atomic.Bool
	clock = func() time.Time {
		now := time.Now()
		if moved.Load() {
			now = steppedBack(t, now, time.Hour)
		}
		return now
	}
	t.Cleanup(func() { clock = old })
	n := proxytest.NewNet(t, "ok")
	s := proxytest.NewSOCKS5(t, n, "", "")
	c := newClient(t, s.Link, nil)
	waitFor(t, "UDP", c.UDP)
	if _, err := get(short(t), c, "http://"+webDest+"/"); err != nil {
		t.Fatal(err)
	}
	s.Mute.Store(true)
	moved.Store(true)
	before := s.Accepted()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, _ = c.DialContext(ctx, "tcp", webDest)
	waitFor(t, "checks", func() bool { return s.Accepted() >= before+3 })
	waitFor(t, "the answer to age", func() bool { age, _, _ := c.Stats(); return age >= 1 })
}

// ask sends one query on conn and returns the answer.
func ask(t *testing.T, conn net.Conn, q []byte) []byte {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(q); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 65535)
	n, err := conn.Read(b)
	if err != nil {
		t.Fatal(err)
	}
	return b[:n]
}

// DNS goes over TCP also when the proxy carries UDP, on connections that are
// used again.
func TestDNS(t *testing.T) {
	eachKind(t, func(t *testing.T, n *proxytest.Net, s *proxytest.Server) {
		c := newClient(t, s.Link, nil)
		for i := range 5 {
			conn, err := c.DialContext(short(t), "udp", "8.8.8.8:53")
			if err != nil {
				t.Fatal(err)
			}
			q := proxytest.Query(uint16(100+i), "a.example", 1)
			if a := ask(t, conn, q); !bytes.Equal(a, proxytest.AnswerA(q, netip.MustParseAddr("203.0.113.80"))) {
				t.Fatalf("answer %x", a)
			}
			_ = conn.Close()
		}
		if got := n.Count("tcp 8.8.8.8:53"); got != 1 {
			t.Errorf("%d connections for 5 queries", got)
		}
		if n.Count("udp 8.8.8.8:53") != 0 {
			t.Error("a query went out by UDP")
		}
	})
}

// A lookup the proxy doesn't carry is lost. It never goes to the DNS server
// directly, which listens here to notice.
func TestDNSOnlyThroughTheProxy(t *testing.T) {
	eachKind(t, func(t *testing.T, _ *proxytest.Net, s *proxytest.Server) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		u, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		defer wg.Wait()
		defer func() { _, _ = ln.Close(), u.Close() }()
		wg.Go(func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				t.Error("asked directly over TCP")
				_ = c.Close()
			}
		})
		wg.Go(func() {
			for {
				if _, _, err := u.ReadFromUDPAddrPort(make([]byte, 1500)); err != nil {
					return
				}
				t.Error("asked directly over UDP")
			}
		})
		c := newClient(t, s.Link, nil)
		lose := func() {
			for _, to := range []net.Addr{ln.Addr(), u.LocalAddr()} {
				conn := c.newDNSConn(netip.MustParseAddrPort(to.String()))
				_, _ = conn.Write(proxytest.Query(1, "a.example", 1))
				_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
				if n, err := conn.Read(make([]byte, 512)); err == nil {
					t.Errorf("%d bytes back", n)
				}
				_ = conn.Close()
			}
		}
		lose() // the proxy refuses the port
		s.Stop()
		lose()
	})
}

// Queries at the same time each get their own answer, on one flow.
func TestDNSAtTheSameTime(t *testing.T) {
	n := proxytest.NewNet(t, "")
	c := newClient(t, proxytest.NewSOCKS5(t, n, "", "").Link, nil)
	conn, err := c.DialContext(short(t), "udp", "1.1.1.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	const queries = 20
	want := map[string]bool{}
	for i := range queries {
		q := proxytest.Query(uint16(i), fmt.Sprintf("h%d.example", i), 1)
		want[string(proxytest.AnswerA(q, netip.MustParseAddr("203.0.113.80")))] = true
		if _, err := conn.Write(q); err != nil {
			t.Fatal(err)
		}
	}
	b := make([]byte, 65535)
	for range queries {
		n, err := conn.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		if !want[string(b[:n])] {
			t.Fatalf("answer %x", b[:n])
		}
		delete(want, string(b[:n]))
	}
	if got := len(c.idleDNS()); got > maxIdleDNS {
		t.Errorf("%d connections kept", got)
	}
}

// A kept connection the resolver closed, or that went dead, costs a retry and
// not the answer.
func TestDNSOnDeadConnection(t *testing.T) {
	old := Times
	Times.DNSReused = 100 * time.Millisecond
	t.Cleanup(func() { Times = old })
	n := proxytest.NewNet(t, "")
	c := newClient(t, proxytest.NewSOCKS5(t, n, "", "").Link, nil)
	conn, err := c.DialContext(short(t), "udp", "1.1.1.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	n.DNSPerConn.Store(1)
	for i := range 3 {
		ask(t, conn, proxytest.Query(uint16(i), "a.example", 1))
	}
	n.DNSPerConn.Store(0)
	ask(t, conn, proxytest.Query(7, "a.example", 1))

	// Dead without a sign: the reused connection gets a short wait.
	kept := c.idleDNS()
	if len(kept) != 1 {
		t.Fatalf("%d connections kept", len(kept))
	}
	n.StallDNS.Store(true)
	if _, err := kept[0].Write([]byte{0, 0}); err != nil { // an empty query, so the stall is certain
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	before := n.Count("tcp 1.1.1.1:53")
	go func() { time.Sleep(50 * time.Millisecond); n.StallDNS.Store(false) }()
	ask(t, conn, proxytest.Query(8, "a.example", 1))
	if n.Count("tcp 1.1.1.1:53") != before+1 {
		t.Error("no fresh connection")
	}
}

// Kept connections close after a while.
func TestDNSIdleCloses(t *testing.T) {
	old := Times
	Times.DNSIdle = 50 * time.Millisecond
	t.Cleanup(func() { Times = old })
	n := proxytest.NewNet(t, "")
	s := proxytest.NewSOCKS5(t, n, "", "")
	s.NoUDP.Store(true)
	c := newClient(t, s.Link, nil)
	conn, err := c.DialContext(short(t), "udp", "1.1.1.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	ask(t, conn, proxytest.Query(1, "a.example", 1))
	waitFor(t, "the connection to close", func() bool { return len(c.idleDNS()) == 0 && s.Conns() == 0 })
}

// An answer too large for the app's buffer comes back marked as cut short, so
// the app asks again over TCP.
func TestDNSTooLargeForUDP(t *testing.T) {
	n := proxytest.NewNet(t, "")
	n.DNS.Set(func(q []byte) []byte {
		if proxytest.QueryName(q) != "a.example" {
			return proxytest.AnswerA(q, netip.MustParseAddr("203.0.113.80")) // the client's own check
		}
		return append(proxytest.AnswerA(q[:12+11+4], netip.MustParseAddr("203.0.113.80")), make([]byte, 900)...)
	})
	c := newClient(t, proxytest.NewSOCKS5(t, n, "", "").Link, nil)
	conn, err := c.DialContext(short(t), "udp", "1.1.1.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	q := proxytest.Query(9, "a.example", 1)
	a := ask(t, conn, q)
	if len(a) != len(q) || a[2]&0x02 == 0 || a[2]&0x80 == 0 || !bytes.Equal(a[4:12], []byte{0, 1, 0, 0, 0, 0, 0, 0}) || !bytes.Equal(a[12:], q[12:]) || a[1] != 9 {
		t.Fatalf("answer %x", a)
	}
	// With EDNS the app says how much it takes.
	q[11] = 1
	q = append(q, 0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0) // OPT, 1232 bytes
	if a := ask(t, conn, q); len(a) < 900 || a[2]&0x02 != 0 {
		t.Fatalf("%d bytes, flags %x", len(a), a[2])
	}
}

func TestUDPSize(t *testing.T) {
	q := proxytest.Query(1, "a.example", 1)
	with := func(add ...byte) []byte { q := bytes.Clone(q); q[11] = 1; return append(q, add...) }
	for _, c := range []struct {
		q    []byte
		want int
	}{
		{q, 512}, {nil, 512}, {q[:5], 512}, {q[:14], 512},
		{with(0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0), 4096},
		{with(0, 0, 41, 0, 1, 0, 0, 0, 0, 0, 0), 512}, // less than everyone takes
		{with(0, 0, 41, 16, 0, 0, 0), 512},            // cut short
		{with(0, 0, 1, 16, 0, 0, 0, 0, 0, 0, 0), 512}, // another record
		{with(0xc0, 12, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0), 4096},
	} {
		if got := udpSize(c.q); got != c.want {
			t.Errorf("%x: %d, want %d", c.q, got, c.want)
		}
	}
}

func TestWrongPassword(t *testing.T) {
	fast(t)
	n := proxytest.NewNet(t, "")
	socks := proxytest.NewSOCKS5(t, n, "someuser", "rightpass")
	socks.Link = "socks5://someuser:wrongpass@" + socks.Addr.String()
	noAuth := proxytest.NewSOCKS5(t, n, "someuser", "rightpass")
	noAuth.Link = "socks5://" + noAuth.Addr.String()
	classic := proxytest.NewShadowsocks(t, n, "aes-256-gcm", false)
	classic.Link = "ss://aes-256-gcm:wrongpass@" + classic.Addr.String()
	other := proxytest.NewShadowsocks(t, n, "2022-blake3-aes-128-gcm", false)
	other.Link = "ss://2022-blake3-aes-128-gcm:AQIDBAUGBwgJCgsMDQ4PEA%3D%3D@" + other.Addr.String()
	skewed := proxytest.NewShadowsocks(t, n, "2022-blake3-aes-128-gcm", false)
	skewed.Skew.Set(time.Hour)
	for link, hint := range map[string]string{
		socks.Link:   "check its username and password",
		noAuth.Link:  "check its username and password",
		classic.Link: "check its password and cipher",
		other.Link:   "check its password, its cipher and the TV's clock",
		skewed.Link:  "check its password, its cipher and the TV's clock",
	} {
		lines := &logLines{}
		c := newClient(t, link, lines)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		got, err := get(ctx, c, "http://"+webDest+"/")
		cancel()
		if err == nil {
			t.Fatalf("got %q", got)
		}
		_, _, before := c.Stats()
		if before == 0 {
			t.Error("nothing counted as sent")
		}
		if age, _, _ := c.Stats(); age != -1 {
			t.Errorf("%s: counted as an answer", link[:10])
		}
		if c.Hint() != hint {
			t.Errorf("hint %q, want %q", c.Hint(), hint)
		}
		for _, s := range []string{"someuser", "wrongpass", "rightpass", "AQID", "127.0.0.1"} {
			if strings.Contains(err.Error(), s) || lines.count(s) > 0 {
				t.Errorf("%q or the log %q has %q", err, lines.l, s)
			}
		}
	}
}

// A working proxy gives no hint.
func TestNoHint(t *testing.T) {
	n := proxytest.NewNet(t, "ok")
	for _, link := range []string{proxytest.NewSOCKS5(t, n, "u", "p").Link, proxytest.NewShadowsocks(t, n, "aes-128-gcm", false).Link, proxytest.NewHysteria2(t, n, proxytest.Hysteria2Options{}).Link} {
		c := newClient(t, link, nil)
		if _, err := get(short(t), c, "http://"+webDest+"/"); err != nil {
			t.Fatal(err)
		}
		if h := c.Hint(); h != "" {
			t.Errorf("hint %q", h)
		}
	}
}

func TestDialErrors(t *testing.T) {
	n := proxytest.NewNet(t, "")
	s := proxytest.NewSOCKS5(t, n, "", "")
	c := newClient(t, s.Link, nil)
	_, err := c.DialContext(short(t), "tcp", "203.0.113.5:81") // nothing there
	if err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("a refused destination: %v", err)
	}
	for _, bad := range [][2]string{
		{"tcp", "nonsense"}, {"tcp", ":80"}, {"tcp", "a.example:0"}, {"tcp", "a.example:x"}, {"tcp", strings.Repeat("a", 256) + ":80"},
		{"udp", "a.example:80"}, {"unix", "/x"},
	} {
		if _, err := c.DialContext(short(t), bad[0], bad[1]); err == nil {
			t.Errorf("dialled %q", bad)
		}
	}
	for code, want := range map[byte]string{1: "failure", 2: "not allowed", 3: "unreachable", 4: "unreachable", 5: "refused", 6: "timed out", 7: "not supported", 8: "not supported", 99: "refused the request"} {
		s.Raw.Set(append([]byte{5, code, 0}, proxytest.AppendAddr(nil, netip.MustParseAddrPort("0.0.0.0:0"))...))
		if _, err := c.DialContext(short(t), "tcp", webDest); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("code %d: %v", code, err)
		}
	}
	s.Stop()
	_, err = c.DialContext(short(t), "tcp", webDest)
	if !errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(err.Error(), "127.0.0.1") {
		t.Errorf("a stopped proxy: %v", err)
	}
}

func TestCause(t *testing.T) {
	addr := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 5}
	err := error(&net.OpError{Op: "dial", Net: "tcp", Addr: addr, Err: &net.OpError{Op: "read", Net: "tcp", Addr: addr, Err: syscall.ECONNRESET}})
	if got := Cause(fmt.Errorf("x: %w", err)); !errors.Is(got, syscall.ECONNRESET) || strings.Contains(got.Error(), "192.0.2.1") {
		t.Errorf("%v", got)
	}
	if got := Cause(&net.DNSError{Err: "no such host", Name: "proxy.example", Server: "192.0.2.1"}); got.Error() != "no such host" {
		t.Errorf("%v", got)
	}
	if !errors.Is(Cause(io.EOF), io.EOF) || Cause(nil) != nil {
		t.Error("changed another error")
	}
}

// A proxy that takes connections and says nothing doesn't outlast the
// caller's patience.
func TestCancel(t *testing.T) {
	fast(t)
	n := proxytest.NewNet(t, "")
	s := proxytest.NewSOCKS5(t, n, "", "")
	s.Mute.Store(true)
	c := newClient(t, s.Link, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	began := time.Now()
	if _, err := c.DialContext(ctx, "tcp", webDest); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("deadline: %v", err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	if _, err := c.DialContext(ctx, "udp", echoDest); !errors.Is(err, context.Canceled) {
		t.Errorf("cancel: %v", err)
	}
	if d := time.Since(began); d > 5*time.Second {
		t.Errorf("took %v", d)
	}
	waitFor(t, "the connections to close", func() bool { return s.Conns() <= 1 }) // a check of its own may run
}

// Something sent with no answer makes the client ask once more by itself, so
// a dead destination doesn't make a live proxy look dead.
func TestCheckOnSilence(t *testing.T) {
	fast(t)
	eachKindAtOnce(t, func(t *testing.T, n *proxytest.Net, s *proxytest.Server) {
		s.NoUDP.Store(true)
		lines := &logLines{}
		c := newClient(t, s.Link, lines)
		waitFor(t, "the start's checks", func() bool { return lines.count("doesn't carry UDP") == 1 })
		// A check counts as answered twice, by the proxy and by the resolver
		// behind it, so the last one has to be over.
		waitFor(t, "quiet", func() bool { return c.waiting.Load() == 0 && s.Conns() == 0 })
		c.lastAnswer.Store(c.now() - int64(time.Hour))
		before := n.Count("tcp 1.1.1.1:53")
		// Port 81 answers nothing: SOCKS5 refuses, Shadowsocks closes.
		if conn, err := c.DialContext(short(t), "tcp", "203.0.113.5:81"); err == nil {
			_, _ = conn.Write([]byte("hello"))
			_ = conn.Close()
		}
		waitFor(t, "an answer", func() bool { age, _, _ := c.Stats(); return age >= 0 && age < 60 })
		if n.Count("tcp 1.1.1.1:53") != before+1 {
			t.Errorf("asked: %q", n.Asked())
		}
	})
}

// Ask finds out whether an idle proxy still answers: once if it does.
func TestAsk(t *testing.T) {
	fast(t)
	eachKindAtOnce(t, func(t *testing.T, n *proxytest.Net, s *proxytest.Server) {
		s.NoUDP.Store(true)
		lines := &logLines{}
		c := newClient(t, s.Link, lines)
		waitFor(t, "the start's checks", func() bool { return lines.count("doesn't carry UDP") == 1 })
		waitFor(t, "quiet", func() bool { return c.waiting.Load() == 0 && s.Conns() == 0 })
		c.lastAnswer.Store(c.now() - int64(time.Hour))
		before := n.Count("tcp 1.1.1.1:53")
		c.Ask()
		waitFor(t, "an answer", func() bool { age, _, _ := c.Stats(); return age >= 0 && age < 60 })
		time.Sleep(3 * Times.CheckEvery)
		if got := n.Count("tcp 1.1.1.1:53"); got != before+1 {
			t.Errorf("asked %d times", got-before)
		}
	})
}

// A dead proxy: bytes keep counting as sent, no answer appears, and checks
// stop once the apps stop sending.
func TestDeadProxy(t *testing.T) {
	fast(t)
	Times.CheckFor = 400 * time.Millisecond
	Times.Connect, Times.ConnectAgain = 100*time.Millisecond, 10*time.Millisecond
	eachKindAtOnce(t, func(t *testing.T, _ *proxytest.Net, s *proxytest.Server) {
		s.Mute.Store(true)
		lines := &logLines{}
		c := newClient(t, s.Link, lines)
		waitFor(t, "a few checks", func() bool { return s.Accepted() >= 2 })
		if age, _, tx := c.Stats(); age != -1 || tx == 0 {
			t.Errorf("age %d, sent %d", age, tx)
		}
		waitFor(t, "the checks to end", func() bool {
			n := s.Accepted()
			time.Sleep(4 * Times.CheckEvery)
			return s.Accepted() == n
		})
		if lines.count("UDP") != 0 {
			t.Errorf("a silent proxy's UDP was judged: %q", lines.l)
		}
	})
}

// Offline, nothing counts as sent: the proxy isn't to blame. A proxy that
// refuses, doesn't answer, or can't be reached from the network there is, is.
func TestNoNetworkIsNotSilence(t *testing.T) {
	fast(t)
	oldDial, oldOnline := DialHost, Online
	t.Cleanup(func() { DialHost, Online = oldDial, oldOnline })
	for _, x := range []struct {
		err             error
		online, offline bool // counted as sent?
	}{
		{syscall.ENETUNREACH, true, false}, {syscall.ENETDOWN, true, false}, {syscall.EADDRNOTAVAIL, true, false},
		{syscall.EHOSTUNREACH, true, true}, {syscall.ECONNREFUSED, true, true}, {syscall.ETIMEDOUT, true, true}, {context.DeadlineExceeded, true, true},
		{context.Canceled, false, false},
	} {
		for _, online := range []bool{true, false} {
			Online = func() bool { return online }
			DialHost = func(context.Context, string, string) (net.Conn, error) {
				return nil, &net.OpError{Op: "dial", Err: x.err}
			}
			for _, link := range []string{"socks5://192.0.2.1:1080", "hysteria2://192.0.2.1:1080"} {
				l, _ := proxylink.Parse(link)
				c, err := New(l, netip.MustParseAddrPort("192.0.2.1:1080"), func(string, ...any) {})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := c.DialContext(short(t), "tcp", webDest); !errors.Is(err, x.err) {
					t.Errorf("%s: %v: got %v", l, x.err, err)
				}
				want := x.offline
				if online {
					want = x.online
				}
				if _, _, tx := c.Stats(); (tx > 0) != want {
					t.Errorf("%s: %v, online %v: %d bytes sent", l, x.err, online, tx)
				}
				c.Close()
			}
		}
	}
}

// Once a proxy on the TV itself has stopped, the system can give a socket to it
// the proxy's own port. That socket hears itself, which isn't the proxy.
func TestSocketThatHearsItselfIsNotTheProxy(t *testing.T) {
	fast(t)
	s := proxytest.NewShadowsocks(t, proxytest.NewNet(t, "203.0.113.50"), "chacha20-ietf-poly1305", false)
	c := newClient(t, s.Link, nil)
	waitFor(t, "UDP", c.UDP)
	s.Stop()
	old := DialHost
	t.Cleanup(func() { DialHost = old })
	DialHost = func(_ context.Context, _, address string) (net.Conn, error) {
		a := net.UDPAddrFromAddrPort(netip.MustParseAddrPort(address))
		return net.DialUDP("udp", a, a)
	}
	conn, err := c.DialContext(short(t), "udp", echoDest)
	if errors.Is(err, syscall.ECONNREFUSED) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_, _ = conn.Write([]byte("hello"))
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	b := make([]byte, 100)
	n, err := conn.Read(b)
	t.Errorf("read %q, %v", b[:n], err)
}

// Reset ends every connection; new ones work.
func TestReset(t *testing.T) {
	eachKind(t, func(t *testing.T, _ *proxytest.Net, s *proxytest.Server) {
		c := newClient(t, s.Link, nil)
		waitFor(t, "UDP", c.UDP)
		tcp, err := c.DialContext(short(t), "tcp", echoDest)
		if err != nil {
			t.Fatal(err)
		}
		udp, err := c.DialContext(short(t), "udp", echoDest)
		if err != nil {
			t.Fatal(err)
		}
		dns, err := c.DialContext(short(t), "udp", "1.1.1.1:53")
		if err != nil {
			t.Fatal(err)
		}
		ask(t, dns, proxytest.Query(1, "a.example", 1))
		c.Reset()
		for _, conn := range []net.Conn{tcp, udp} {
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			var ne net.Error
			if _, err := conn.Read(make([]byte, 10)); err == nil || errors.As(err, &ne) && ne.Timeout() {
				t.Errorf("still open: %v", err)
			}
		}
		if len(c.idleDNS()) != 0 {
			t.Error("DNS connections kept")
		}
		ask(t, dns, proxytest.Query(2, "a.example", 1)) // reconnects
		if _, err := get(short(t), c, "http://"+webDest+"/"); err != nil {
			t.Fatal(err)
		}
	})
}

// A dial that finishes after a reset may be on the network that went away:
// it is closed, not used.
func TestDialOutlivedByReset(t *testing.T) {
	n := proxytest.NewNet(t, "ok")
	s := proxytest.NewSOCKS5(t, n, "", "")
	s.NoUDP.Store(true)
	old := DialHost
	t.Cleanup(func() { DialHost = old })
	var hold atomic.Bool
	started, release := make(chan struct{}), make(chan struct{})
	DialHost = func(_ context.Context, network, address string) (net.Conn, error) {
		if hold.CompareAndSwap(true, false) {
			close(started)
			<-release
		}
		return old(context.Background(), network, address) // finishes whatever was cancelled
	}
	lines := &logLines{}
	c := newClient(t, s.Link, lines)
	waitFor(t, "the start's check", func() bool { return lines.count("doesn't carry UDP") == 1 })
	hold.Store(true)
	done := make(chan error)
	go func() {
		conn, err := c.DialContext(short(t), "tcp", echoDest)
		if err == nil {
			_ = conn.Close()
		}
		done <- err
	}()
	<-started
	c.Reset()
	close(release)
	if err := <-done; !errors.Is(err, errReset) {
		t.Errorf("err = %v", err)
	}
	waitFor(t, "the connection to close", func() bool { return s.Conns() == 0 })
	if n.Count("tcp "+echoDest) != 0 {
		t.Error("it was used")
	}
	if _, err := get(short(t), c, "http://"+webDest+"/"); err != nil {
		t.Error(err)
	}
}

func TestSetServer(t *testing.T) {
	fast(t)
	n := proxytest.NewNet(t, "ok")
	s := proxytest.NewSOCKS5(t, n, "", "")
	c := newClient(t, "socks5://127.0.0.1:1", nil)
	if _, err := get(short(t), c, "http://"+webDest+"/"); err == nil {
		t.Fatal("nothing listens there")
	}
	c.SetServer(s.Addr)
	if c.Server() != s.Addr {
		t.Errorf("Server() = %v", c.Server())
	}
	if got, err := get(short(t), c, "http://"+webDest+"/"); err != nil || got != "ok" {
		t.Fatalf("%q, %v", got, err)
	}
	waitFor(t, "UDP on the new server", c.UDP)
}

// Close ends connections and dials in progress, and refuses new ones.
func TestClose(t *testing.T) {
	n := proxytest.NewNet(t, "")
	s := proxytest.NewSOCKS5(t, n, "", "")
	c := newClient(t, s.Link, nil)
	conn, err := c.DialContext(short(t), "tcp", echoDest)
	if err != nil {
		t.Fatal(err)
	}
	s.Mute.Store(true)
	done := make(chan error)
	go func() {
		_, err := c.DialContext(short(t), "tcp", echoDest)
		done <- err
	}()
	waitFor(t, "the second connection", func() bool { return s.Conns() >= 2 })
	c.Close()
	c.Close()
	if err := <-done; err == nil {
		t.Error("a dial outlived Close")
	}
	if _, err := conn.Write([]byte("x")); err == nil {
		t.Error("a connection outlived Close")
	}
	for _, network := range []string{"tcp", "udp"} {
		if _, err := c.DialContext(short(t), network, echoDest); err == nil {
			t.Error(network, "dialled after Close")
		}
	}
	if conn, err := c.DialContext(short(t), "udp", "1.1.1.1:53"); err == nil {
		_, _ = conn.Write(proxytest.Query(1, "a.example", 1))
		_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if _, err := conn.Read(make([]byte, 100)); err == nil {
			t.Error("DNS after Close")
		}
	}
	c.Reset()
	c.SetServer(s.Addr)
	if c.UDP() {
		t.Error("UDP after Close")
	}
}

// Sealed buffers are used again for other connections, so what they held must
// be gone: the server fails if padding holds anything.
func TestBuffersAreCleaned(t *testing.T) {
	b := getBuffer(1000)
	copy(b, "something private")
	putBuffer(b)
	for range 100 {
		b := getBuffer(1000)
		if len(bytes.Trim(b, "\x00")) != 0 {
			t.Fatal("a used buffer came back with data in it")
		}
		putBuffer(b)
	}
}

// pipeConn is a connection that reads what a server sent and drops writes.
type pipeConn struct {
	net.Conn // nil: only what is below is used
	r        io.Reader
	packets  bool
}

func (p *pipeConn) Read(b []byte) (int, error) {
	if p.packets {
		var size [2]byte
		if _, err := io.ReadFull(p.r, size[:]); err != nil {
			return 0, io.EOF
		}
		n := min(int(binary.BigEndian.Uint16(size[:])), len(b))
		n, _ = io.ReadFull(p.r, b[:n])
		return n, nil
	}
	return p.r.Read(b)
}
func (p *pipeConn) Write(b []byte) (int, error)      { return len(b), nil }
func (p *pipeConn) Close() error                     { return nil }
func (p *pipeConn) LocalAddr() net.Addr              { return &net.UDPAddr{Port: 2} }
func (p *pipeConn) RemoteAddr() net.Addr             { return &net.UDPAddr{Port: 1} }
func (p *pipeConn) SetDeadline(time.Time) error      { return nil }
func (p *pipeConn) SetReadDeadline(time.Time) error  { return nil }
func (p *pipeConn) SetWriteDeadline(time.Time) error { return nil }

// FuzzProxyAnswers feeds a client whatever a hostile server might send, as a
// stream and as datagrams. Nothing may panic, and no datagram that isn't from
// the flow's destination may come through.
func FuzzProxyAnswers(f *testing.F) {
	any4 := []byte{1, 0, 0, 0, 0, 0, 0}
	f.Add(byte(0), append([]byte{5, 0, 5, 0, 0}, any4...), []byte{0, 13, 0, 0, 0, 1, 203, 0, 113, 7, 0, 7, 'h', 'i', '!'})
	f.Add(byte(1), []byte{5, 2, 1, 0, 5, 0, 0, 3, 3, 'a', '.', 'b', 1, 1}, []byte{0, 5, 0, 0, 0, 3, 200})
	f.Add(byte(1), []byte{5, 0xff}, []byte{0, 0})
	for i := range proxylink.Methods {
		f.Add(byte(2+i), make([]byte, 120), append([]byte{0, 100}, make([]byte, 100)...))
	}
	q := proxytest.Query(7, "a.example", 1)
	f.Add(byte(0), q, proxytest.AnswerA(q, netip.MustParseAddr("203.0.113.80")))
	links := []string{"socks5://192.0.2.1:1", "socks5://u:p@192.0.2.1:1"}
	for _, m := range proxylink.Methods {
		pass := "p"
		switch {
		case strings.Contains(m, "2022-blake3-aes-128"):
			pass = "AQIDBAUGBwgJCgsMDQ4PEA=="
		case strings.HasPrefix(m, "2022"):
			pass = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
		}
		links = append(links, "ss://"+m+":"+url.QueryEscape(pass)+"@192.0.2.1:1")
	}
	old := DialHost
	f.Cleanup(func() { DialHost = old })
	f.Fuzz(func(t *testing.T, which byte, streamed, packets []byte) {
		DialHost = func(_ context.Context, network, _ string) (net.Conn, error) {
			if network == "udp" {
				return &pipeConn{r: bytes.NewReader(packets), packets: true}, nil
			}
			return &pipeConn{r: bytes.NewReader(streamed)}, nil
		}
		l, err := proxylink.Parse(links[int(which)%len(links)])
		if err != nil {
			t.Fatal(err)
		}
		c, err := New(l, netip.MustParseAddrPort("192.0.2.1:1"), func(string, ...any) {})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if conn, err := c.DialContext(ctx, "tcp", webDest); err == nil {
			_, _ = io.Copy(io.Discard, conn)
			_ = conn.Close()
		}
		if conn, err := c.DialContext(ctx, "udp", echoDest); err == nil {
			b := make([]byte, 65535)
			for {
				if _, err := conn.Read(b); err != nil {
					break
				}
			}
			_ = conn.Close()
		}
		if conn, err := c.DialContext(ctx, "udp", "1.1.1.1:53"); err == nil {
			_, _ = conn.Write([]byte{0, 0, 1, 0})
			_ = conn.Close()
		}
		if dnsmatch.IsAnswer(streamed, packets) { // whatever the app and the server send
			fitUDP(streamed, packets)
		}
	})
}
