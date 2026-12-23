package proxyclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/legogit007/tv-router/golib/internal/proxytest"
)

var hysteria2Kinds = []proxytest.Hysteria2Options{
	{Pass: "us er:p@ss:w/rd"},
	{Pass: "p", Obfs: "salamander", ObfsPassword: "ob&fs"},
	{Obfs: "gecko", ObfsPassword: "ob&fs"},
}

// quickHysteria2 shortens the waits only Hysteria 2 has.
func quickHysteria2(t *testing.T) {
	old := Times
	Times.Connect, Times.HalfClosed = min(Times.Connect, time.Second), time.Second
	t.Cleanup(func() { Times = old })
}

func hysteria2(t *testing.T, o proxytest.Hysteria2Options) (*proxytest.Net, *proxytest.Hysteria2) {
	n := proxytest.NewNet(t, "ok")
	return n, proxytest.NewHysteria2(t, n, o)
}

func works(t *testing.T, c *Client) {
	t.Helper()
	if got, err := get(short(t), c, "http://"+webDest+"/"); err != nil || got != "ok" {
		t.Fatalf("%q, %v", got, err)
	}
}

// The password goes only to a server whose certificate passed.
func TestHysteria2Certificates(t *testing.T) {
	fast(t)
	quickHysteria2(t)
	soon, past := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)
	good, other := proxytest.Certificate(t, "proxy.example", soon), proxytest.Certificate(t, "proxy.example", soon)
	old, ip := proxytest.Certificate(t, "proxy.example", past), proxytest.Certificate(t, "127.0.0.1", soon)
	trust := x509.NewCertPool()
	for _, c := range []tls.Certificate{good, old, ip} {
		x, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		trust.AddCert(x)
	}
	oldRoots := roots
	roots = trust
	t.Cleanup(func() { roots = oldRoots })
	pin := func(c tls.Certificate) string { return "&pinSHA256=" + proxytest.Pin(c) }
	const certHint, pinHint = "check the link's server name, or its certificate pin, and the TV's clock", "check the link's certificate pin"
	for name, x := range map[string]struct {
		cert   tls.Certificate
		params string
		hint   string // "" if it connects
	}{
		"trusted":                          {good, "sni=proxy.example", ""},
		"trusted, for an address":          {ip, "", ""},
		"trusted and the right pin":        {good, "sni=proxy.example" + pin(good), ""},
		"trusted and a wrong pin":          {good, "sni=proxy.example" + pin(other), pinHint},
		"another name":                     {good, "sni=other.example", certHint},
		"no name in the link":              {good, "", certHint},
		"expired":                          {old, "sni=proxy.example", certHint},
		"not trusted":                      {other, "sni=proxy.example", certHint},
		"not trusted, with its pin":        {other, "sni=proxy.example" + pin(other), certHint},
		"pin alone":                        {other, "insecure=1" + pin(other), ""},
		"pin alone, expired, another name": {old, "insecure=1&sni=x.example" + pin(old), ""},
		"pin alone, wrong":                 {good, "insecure=1&sni=proxy.example" + pin(other), pinHint},
	} {
		t.Run(name, func(t *testing.T) {
			_, s := hysteria2(t, proxytest.Hysteria2Options{Pass: "rightpass", Cert: &x.cert})
			lines := &logLines{}
			c := newClient(t, "hysteria2://rightpass@"+s.Addr.String()+"/?"+x.params, lines)
			if x.hint == "" {
				works(t, c)
				if c.Hint() != "" {
					t.Errorf("hint %q", c.Hint())
				}
				return
			}
			_, err := get(short(t), c, "http://"+webDest+"/")
			if err == nil {
				t.Fatal("connected")
			}
			if c.Hint() != x.hint {
				t.Errorf("hint %q", c.Hint())
			}
			if s.SignIns.Load() != 0 {
				t.Error("the password was sent")
			}
			for _, secret := range []string{"rightpass", ".example/", "proxy.", "x509", "127.0.0.1", proxytest.Pin(other)[:6]} {
				if strings.Contains(strings.ReplaceAll(err.Error(), webDest, ""), secret) || lines.count(secret) > 0 {
					t.Errorf("%q or the log %q has %q", err, lines.l, secret)
				}
			}
		})
	}
}

// Many apps at once don't make many sign-ins, and nothing of the link shows.
func TestHysteria2WrongPassword(t *testing.T) {
	fast(t)
	_, s := hysteria2(t, proxytest.Hysteria2Options{Pass: "rightpass"})
	lines := &logLines{}
	c := newClient(t, strings.Replace(s.Link, "rightpass", "wrongpass", 1), lines)
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			_, err := c.DialContext(short(t), "tcp", webDest)
			if !errors.Is(err, errSignIn) {
				t.Errorf("err = %v", err)
			}
		})
	}
	wg.Wait()
	if n := s.SignIns.Load(); n == 0 || n > 3 {
		t.Errorf("%d sign-ins", n)
	}
	if age, _, tx := c.Stats(); age != -1 || tx == 0 {
		t.Errorf("age %d, sent %d", age, tx)
	}
	if h := c.Hint(); h != "check its password" {
		t.Errorf("hint %q", h)
	}
	if lines.count("") != 0 {
		t.Errorf("log: %q", lines.l)
	}
}

func TestHysteria2WrongObfuscation(t *testing.T) {
	fast(t)
	quickHysteria2(t)
	for _, obfs := range []string{"salamander", "gecko"} {
		_, s := hysteria2(t, proxytest.Hysteria2Options{Obfs: obfs, ObfsPassword: "rightpass"})
		c := newClient(t, strings.Replace(s.Link, "rightpass", "wrongpass", 1), nil)
		_, err := c.DialContext(short(t), "tcp", webDest)
		if !errors.Is(err, errNoAnswer) || strings.Contains(err.Error(), "pass") {
			t.Errorf("%s: %v", obfs, err)
		}
		if h := c.Hint(); h != "check its obfuscation password" {
			t.Errorf("%s: hint %q", obfs, h)
		}
	}
}

// A server that takes the connection and never answers the sign-in.
func TestHysteria2StalledSignIn(t *testing.T) {
	fast(t)
	quickHysteria2(t)
	_, s := hysteria2(t, proxytest.Hysteria2Options{})
	s.Stall.Store(true)
	c := newClient(t, s.Link, nil)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	began := time.Now()
	if _, err := c.DialContext(ctx, "tcp", webDest); !errors.Is(err, context.Canceled) {
		t.Errorf("cancel: %v", err)
	}
	if d := time.Since(began); d > 500*time.Millisecond {
		t.Errorf("cancel took %v", d)
	}
	if _, err := c.DialContext(short(t), "tcp", webDest); !errors.Is(err, errNoAnswer) {
		t.Errorf("err = %v", err)
	}
	if d := time.Since(began); d > 5*time.Second {
		t.Errorf("gave up after %v", d)
	}

}

// Close and Reset end an attempt in progress.
func TestHysteria2EndWhileConnecting(t *testing.T) {
	_, s := hysteria2(t, proxytest.Hysteria2Options{})
	s.Stall.Store(true)
	for name, end := range map[string]func(*Client){"close": (*Client).Close, "reset": (*Client).Reset} {
		c := newClient(t, s.Link, nil)
		before := s.SignIns.Load()
		done := make(chan error, 1)
		go func() {
			_, err := c.DialContext(short(t), "tcp", webDest)
			done <- err
		}()
		waitFor(t, "the sign-in", func() bool { return s.SignIns.Load() > before })
		began := time.Now()
		end(c)
		if err := <-done; err == nil || time.Since(began) > 3*time.Second {
			t.Errorf("%s: %v after %v", name, err, time.Since(began))
		}
	}
}

// All of a country's connections share one, also when they start together.
func TestHysteria2OneConnection(t *testing.T) {
	to := dialled(t)
	n, s := hysteria2(t, proxytest.Hysteria2Options{})
	c := newClient(t, s.Link, nil)
	var wg sync.WaitGroup
	for range 30 {
		wg.Go(func() { works(t, c) })
	}
	wg.Wait()
	waitFor(t, "UDP", c.UDP)
	if s.Accepted() != 1 || s.SignIns.Load() != 1 || n.Count("tcp "+webDest) != 30 {
		t.Errorf("%d connections, %d sign-ins, asked %q", s.Accepted(), s.SignIns.Load(), n.Asked())
	}
	if got := to(); !slices.Equal(got, []string{"udp " + s.Addr.String()}) {
		t.Errorf("dialled %q", got)
	}
}

func TestHysteria2Ports(t *testing.T) {
	_, s := hysteria2(t, proxytest.Hysteria2Options{})
	old := DialHost
	t.Cleanup(func() { DialHost = old })
	var mu sync.Mutex
	used := map[string]int{}
	DialHost = func(ctx context.Context, network, address string) (net.Conn, error) {
		mu.Lock()
		used[address]++
		mu.Unlock()
		return old(ctx, network, s.Addr.String())
	}
	c := newClient(t, strings.Replace(s.Link, s.Addr.String(), "127.0.0.1:5,7000-7001", 1), nil)
	for range 40 {
		works(t, c)
		c.Reset()
	}
	mu.Lock()
	defer mu.Unlock()
	for a := range used {
		if !slices.Contains([]string{"127.0.0.1:5", "127.0.0.1:7000", "127.0.0.1:7001"}, a) {
			t.Errorf("dialled %s", a)
		}
	}
	if len(used) != 3 {
		t.Errorf("dialled %v", used)
	}
}

// A destination the server can't reach fails alone, without the server's
// words, and doesn't count as an answer.
func TestHysteria2Refused(t *testing.T) {
	_, s := hysteria2(t, proxytest.Hysteria2Options{DisableUDP: true})
	lines := &logLines{}
	c := newClient(t, s.Link, lines)
	conn, err := c.DialContext(short(t), "tcp", echoDest)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	waitFor(t, "the start's check", func() bool { return lines.count("doesn't carry UDP") == 1 })
	c.lastAnswer.Store(0)
	_, err = c.DialContext(short(t), "tcp", "203.0.113.5:81")
	if !errors.Is(err, errRefused) || strings.Contains(err.Error(), "message") || strings.Contains(err.Error(), "203") {
		t.Errorf("err = %v", err)
	}
	if _, err := c.DialContext(short(t), "udp", echoDest); !errors.Is(err, errRefused) {
		t.Errorf("UDP: %v", err)
	}
	if age, _, _ := c.Stats(); age != -1 {
		t.Error("a refusal counted as an answer")
	}
	echoes(t, conn, "still here")
	if s.Accepted() != 1 {
		t.Errorf("%d connections", s.Accepted())
	}
}

func echoes(t *testing.T, conn net.Conn, msg string) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, b); err != nil || string(b) != msg {
		t.Fatalf("%q, %v", b, err)
	}
}

// One connection too many fails; those there are go on.
func TestHysteria2StreamLimit(t *testing.T) {
	_, s := hysteria2(t, proxytest.Hysteria2Options{MaxStreams: 8, DisableUDP: true})
	lines := &logLines{}
	c := newClient(t, s.Link, lines)
	waitFor(t, "the start's check", func() bool { return lines.count("doesn't carry UDP") == 1 })
	var conns []net.Conn
	var err error
	for range 20 {
		var conn net.Conn
		if conn, err = c.DialContext(short(t), "tcp", echoDest); err != nil {
			break
		}
		conns = append(conns, conn)
	}
	if !errors.Is(err, errBusy) || len(conns) < 5 {
		t.Fatalf("%d connections, then %v", len(conns), err)
	}
	for _, conn := range conns {
		echoes(t, conn, "hello")
		_ = conn.Close()
	}
	waitFor(t, "room", func() bool {
		conn, err := c.DialContext(short(t), "tcp", echoDest)
		if err == nil {
			_ = conn.Close()
		}
		return err == nil
	})
	if s.Accepted() != 1 {
		t.Errorf("%d connections", s.Accepted())
	}
}

// The server ends a connection when either side does, so the end of the
// app's side isn't passed on: the rest of the answer would be lost.
func TestHysteria2HalfClose(t *testing.T) {
	old := Times
	Times.HalfClosed = 300 * time.Millisecond
	t.Cleanup(func() { Times = old })
	n, s := hysteria2(t, proxytest.Hysteria2Options{})
	c := newClient(t, s.Link, nil)
	conn, err := c.DialContext(short(t), "tcp", webDest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, "GET /down?bytes=3000000 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(conn); err != nil || len(b) < 3000000 {
		t.Errorf("%d bytes, %v", len(b), err)
	}
	_ = conn.Close()

	// A target that waits for that end gets it after a while without data. The
	// app gets an error: the answer may not have been whole.
	conn, err = c.DialContext(short(t), "tcp", echoDest)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	echoes(t, conn, "hello")
	_ = conn.(interface{ CloseWrite() error }).CloseWrite()
	if _, err := conn.Write([]byte("x")); err == nil {
		t.Error("wrote after the end")
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	began := time.Now()
	if b, err := io.ReadAll(conn); !errors.Is(err, errEnded) || len(b) != 0 || time.Since(began) < 200*time.Millisecond {
		t.Errorf("%q, %v after %v", b, err, time.Since(began))
	}
	waitFor(t, "the server to close it", func() bool { return s.Conns() == 0 })
	if n.Count("tcp "+echoDest) != 1 {
		t.Errorf("asked %q", n.Asked())
	}
}

// Close ends a write that waits: for the target to read, or in an outage.
func TestHysteria2CloseWhileWriting(t *testing.T) {
	_, s := hysteria2(t, proxytest.Hysteria2Options{})
	c := newClient(t, s.Link, nil)
	waitFor(t, "UDP", c.UDP)
	for _, to := range []string{"tcp " + holeDest, "udp " + echoDest} {
		network, address, _ := strings.Cut(to, " ")
		conn, err := c.DialContext(short(t), network, address)
		if err != nil {
			t.Fatal(err)
		}
		s.Mute.Store(network == "udp")
		done := make(chan struct{})
		var n atomic.Int64
		go func() {
			defer close(done)
			for b := make([]byte, 1000); ; n.Add(1) {
				if _, err := conn.Write(b); err != nil {
					return
				}
			}
		}()
		for last := int64(-1); n.Load() != last; time.Sleep(300 * time.Millisecond) {
			last = n.Load()
		}
		_ = conn.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Errorf("%s: still writing", network)
		}
	}
}

// Downloads an app has paused, as video players do, leave room for the rest.
func TestHysteria2Paused(t *testing.T) {
	fast(t)
	_, s := hysteria2(t, proxytest.Hysteria2Options{})
	c := newClient(t, s.Link, nil)
	waitFor(t, "UDP", c.UDP)
	var paused []net.Conn
	for range 12 {
		conn, err := c.DialContext(short(t), "tcp", webDest)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		if _, err := io.WriteString(conn, "GET /down?bytes=20000000 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		paused = append(paused, conn)
	}
	time.Sleep(time.Second)
	works(t, c)
	if got, err := get(short(t), c, "http://"+webDest+"/down?bytes=10000000"); err != nil || len(got) != 10000000 {
		t.Errorf("a download beside them: %d bytes, %v", len(got), err)
	}
	u, err := c.DialContext(short(t), "udp", echoDest)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = u.Close() }()
	echoes(t, u, "hello")
	d := c.newDNSConn(checkServer)
	defer func() { _ = d.Close() }()
	ask(t, d, proxytest.Query(1, "a.example", 1))
	for _, conn := range paused {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		if n, err := io.Copy(io.Discard, conn); err != nil || n < 20000000 {
			t.Errorf("a paused one had %d bytes, %v", n, err)
		}
	}
	if s.Accepted() != 1 {
		t.Errorf("%d connections", s.Accepted())
	}
}

// A check that gets no answer drops the connection only if the server no
// longer knows it: the check's own destination may be what doesn't answer.
func TestHysteria2SilenceIsNotLoss(t *testing.T) {
	fast(t)
	for name, full := range map[string]bool{"check server unreachable": false, "no more streams": true} {
		t.Run(name, func(t *testing.T) {
			_, s := hysteria2(t, proxytest.Hysteria2Options{MaxStreams: 8, DisableUDP: true})
			lines := &logLines{}
			c := newClient(t, s.Link, lines)
			waitFor(t, "the start's check", func() bool { return lines.count("doesn't carry UDP") == 1 })
			conn, err := c.DialContext(short(t), "tcp", echoDest)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			echoes(t, conn, "before")
			if full {
				for err == nil {
					_, err = c.DialContext(short(t), "tcp", echoDest)
				}
				if !errors.Is(err, errBusy) {
					t.Fatal(err)
				}
			} else {
				s.Hang.Set(checkServer.String())
			}
			for range 4 {
				c.check()
			}
			echoes(t, conn, "after")
			if s.Accepted() != 1 {
				t.Errorf("%d connections", s.Accepted())
			}
		})
	}
}

// Asking whether the server knows the connection says nothing about whether
// it relays, and isn't the apps' traffic.
func TestHysteria2AliveIsNotAnAnswer(t *testing.T) {
	n, s := hysteria2(t, proxytest.Hysteria2Options{})
	c := newClient(t, s.Link, nil)
	waitFor(t, "UDP", c.UDP)
	c.lastAnswer.Store(0)
	_, rx, tx := c.Stats()
	asked, h := len(n.Asked()), c.hysteria2Conn()
	h.ask()
	if age, rx2, tx2 := c.Stats(); age != -1 || rx2 != rx || tx2 != tx || len(n.Asked()) != asked {
		t.Errorf("answer %d s ago, received %d then %d, sent %d then %d, asked %q", age, rx, rx2, tx, tx2, n.Asked()[asked:])
	}
	if c.hysteria2Conn() != h {
		t.Error("dropped")
	}
}

// tooBig is a socket that reports late that a packet was too big for the way.
type tooBig struct {
	*net.UDPConn
	errs *atomic.Int64
}

func (s tooBig) Read(p []byte) (int, error) {
	if s.errs.Add(-1) >= 0 {
		return 0, &net.OpError{Op: "read", Err: os.NewSyscallError("read", syscall.EMSGSIZE)}
	}
	return s.UDPConn.Read(p)
}

func TestHysteria2PacketTooBig(t *testing.T) {
	old := DialHost
	t.Cleanup(func() { DialHost = old })
	var errs atomic.Int64
	DialHost = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := old(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return tooBig{conn.(*net.UDPConn), &errs}, nil
	}
	_, s := hysteria2(t, proxytest.Hysteria2Options{})
	c := newClient(t, s.Link, nil)
	conn, err := c.DialContext(short(t), "tcp", echoDest)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	for range 3 {
		errs.Store(1)
		echoes(t, conn, "hello")
	}
	errs.Store(1 << 40)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	waitFor(t, "the socket to be given up", func() bool {
		_, _ = conn.Write([]byte("x"))
		return c.hysteria2Conn() == nil
	})
	if left := errs.Load(); left < 1<<40-1000 {
		t.Errorf("read %d times", 1<<40-left)
	}
}

// A read that timed out leaves the connection as it was.
func TestHysteria2Deadlines(t *testing.T) {
	_, s := hysteria2(t, proxytest.Hysteria2Options{})
	c := newClient(t, s.Link, nil)
	conn, err := c.DialContext(short(t), "tcp", echoDest)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if _, err := conn.Read(make([]byte, 1)); !isTimeout(err) {
		t.Errorf("err = %v", err)
	}
	echoes(t, conn, "after a timeout")
	_ = conn.Close()
	if _, err := conn.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Errorf("after Close: %v", err)
	}
}

func TestHysteria2UDPFromElsewhere(t *testing.T) {
	fast(t)
	_, s := hysteria2(t, proxytest.Hysteria2Options{})
	other := netip.MustParseAddrPort("203.0.113.99:7")
	name := append([]byte{3, 1, 'a', 0, 7}, "a name"...)
	s.Mangle.Set(func(b []byte) [][]byte {
		return [][]byte{append(proxytest.AppendAddr(nil, other), "wrong source"...), name, b}
	})
	c := newClient(t, s.Link, nil)
	waitFor(t, "UDP", c.UDP)
	conn, err := c.DialContext(short(t), "udp", echoDest)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	for _, msg := range []string{"one", "two"} {
		_, _ = conn.Write([]byte(msg))
		b := make([]byte, 100)
		if got, err := conn.Read(b); err != nil || string(b[:got]) != msg {
			t.Fatalf("%q, %v", b[:got], err)
		}
	}
	// What a small buffer can't hold is lost, not read next.
	_, _ = conn.Write([]byte("long"))
	b := make([]byte, 2)
	if got, err := conn.Read(b); err != nil || string(b[:got]) != "lo" {
		t.Fatalf("%q, %v", b[:got], err)
	}
	_, _ = conn.Write([]byte("ab"))
	if got, err := conn.Read(b); err != nil || string(b[:got]) != "ab" {
		t.Fatalf("%q, %v", b[:got], err)
	}
}

// A server that restarted on the same port is reached again soon, whether it
// answers what it no longer knows or says nothing at first.
func TestHysteria2Restart(t *testing.T) {
	fast(t)
	quickHysteria2(t)
	for name, silent := range map[string]bool{"at once": false, "after a silence": true} {
		t.Run(name, func(t *testing.T) {
			_, s := hysteria2(t, proxytest.Hysteria2Options{})
			c := newClient(t, s.Link, nil)
			works(t, c)
			conn, err := c.DialContext(short(t), "tcp", echoDest)
			if err != nil {
				t.Fatal(err)
			}
			s.Stop()
			s.Mute.Store(silent)
			s.Restart(t)
			if silent {
				ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
				_, _ = get(ctx, c, "http://"+webDest+"/")
				cancel()
				waitFor(t, "the old connection to be dropped", func() bool { return c.hysteria2Conn() == nil })
				s.Mute.Store(false)
			}
			began := time.Now()
			waitFor(t, "the server again", func() bool {
				ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
				defer cancel()
				got, err := get(ctx, c, "http://"+webDest+"/")
				return err == nil && got == "ok"
			})
			if d := time.Since(began); d > 5*time.Second {
				t.Errorf("took %v", d)
			}
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			if _, err := conn.Read(make([]byte, 1)); err == nil || isTimeout(err) {
				t.Errorf("a connection of the old server: %v", err)
			}
		})
	}
}

// Keep-alives and acknowledgements aren't what apps sent: a country no app
// uses must not look like one with no answers.
func TestHysteria2IdleSendsNothing(t *testing.T) {
	fast(t)
	oldAlive := keepAlive
	keepAlive = 2 * time.Second // the shortest there is
	t.Cleanup(func() { keepAlive = oldAlive })
	n, s := hysteria2(t, proxytest.Hysteria2Options{})
	c := newClient(t, s.Link, nil)
	waitFor(t, "UDP", c.UDP)
	works(t, c)
	waitFor(t, "quiet", func() bool { return c.waiting.Load() == 0 })
	_, _, tx := c.Stats()
	time.Sleep(keepAlive / 2) // what follows the start
	asked, packets := len(n.Asked()), s.Packets.Load()
	waitFor(t, "a keep-alive", func() bool { return s.Packets.Load() > packets })
	if _, _, now := c.Stats(); now != tx || c.waiting.Load() != 0 || len(n.Asked()) != asked {
		t.Errorf("sent %d, then %d; asked %q", tx, now, n.Asked()[asked:])
	}
}

// Nothing is left running after Close.
func TestHysteria2LeavesNothing(t *testing.T) {
	fast(t)
	quickHysteria2(t)
	n := proxytest.NewNet(t, "ok")
	var servers []*proxytest.Hysteria2
	for _, o := range append(hysteria2Kinds, proxytest.Hysteria2Options{Pass: "stalled"}, proxytest.Hysteria2Options{Pass: "wrong"}) {
		servers = append(servers, proxytest.NewHysteria2(t, n, o))
	}
	servers[3].Stall.Store(true)
	servers[4].Link = strings.Replace(servers[4].Link, "wrong", "right", 1)
	inClient := func() string {
		var s strings.Builder
		b := make([]byte, 4<<20)
		for g := range strings.SplitSeq(string(b[:runtime.Stack(b, true)]), "\n\n") {
			if strings.Contains(g, "hysteria/core/v2/client") || strings.Contains(g, "proxyclient.(*Client)") || strings.Contains(g, "gcLoop") && !strings.Contains(g, "proxytest") {
				s.WriteString(g + "\n\n")
			}
		}
		return s.String()
	}
	before := strings.Count(inClient(), "gcLoop")
	for _, s := range servers {
		c := newClient(t, s.Link, nil)
		if conn, err := c.DialContext(short(t), "tcp", echoDest); err == nil {
			echoes(t, conn, "x")
		}
		if conn, err := c.DialContext(short(t), "udp", echoDest); err == nil {
			_, _ = conn.Write([]byte("x"))
		}
		c.Reset()
		_, _ = c.DialContext(short(t), "tcp", echoDest)
		c.Close()
		if len(c.conns) != 0 {
			t.Errorf("%d sockets left", len(c.conns))
		}
	}
	waitFor(t, "the client's goroutines to end", func() bool {
		s := inClient()
		return strings.Count(s, "gcLoop") <= before && !strings.Contains(s, "proxyclient.(*Client)") && !strings.Contains(s, "core/v2/client.")
	})
}

// A dial that finishes after a reset is closed, not used.
func TestHysteria2DialOutlivedByReset(t *testing.T) {
	_, s := hysteria2(t, proxytest.Hysteria2Options{})
	old := DialHost
	t.Cleanup(func() { DialHost = old })
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	DialHost = func(_ context.Context, network, address string) (net.Conn, error) {
		once.Do(func() { close(started); <-release })
		return old(context.Background(), network, address)
	}
	c := newClient(t, s.Link, nil)
	<-started
	done := make(chan error)
	go func() {
		_, err := c.DialContext(short(t), "tcp", echoDest)
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	c.Reset()
	if err := <-done; !errors.Is(err, errReset) {
		t.Errorf("err = %v", err)
	}
	close(release)
	works(t, c)
}

// A stopped server refuses packets, which shows at once.
func TestHysteria2Stopped(t *testing.T) {
	quickHysteria2(t)
	_, s := hysteria2(t, proxytest.Hysteria2Options{Pass: "somepass"})
	s.Stop()
	c := newClient(t, s.Link, nil)
	_, err := c.DialContext(short(t), "tcp", webDest)
	if !errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(err.Error(), "127.0.0.1") {
		t.Errorf("err = %v", err)
	}
	if c.Hint() != "" {
		t.Errorf("hint %q", c.Hint())
	}
}

// Whatever the library says about a lost connection, the app gets fixed text.
func TestHysteria2Errors(t *testing.T) {
	for _, err := range []error{
		errors.New("server words"), fmt.Errorf("server words: %w", net.ErrClosed), &net.OpError{Op: "read", Err: errors.New("server words")},
	} {
		if got := lostError(err); got == nil || strings.Contains(got.Error(), "server words") {
			t.Errorf("%v: %v", err, got)
		}
	}
	if lostError(nil) != nil || !errors.Is(lostError(io.EOF), io.EOF) || !isTimeout(lostError(os.ErrDeadlineExceeded)) {
		t.Error("changed another error")
	}
}
