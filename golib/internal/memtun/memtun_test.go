package memtun

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"

	"github.com/legogit007/tv-router/golib/internal/leakcheck"
	"github.com/legogit007/tv-router/golib/internal/wgconf"
)

func TestMain(m *testing.M) { leakcheck.Main(m) }

var (
	client  = netip.MustParseAddr("10.0.0.2")
	client6 = netip.MustParseAddr("fd00::2")
	server  = netip.MustParseAddr("10.0.0.1")
	server6 = netip.MustParseAddr("fd00::1")
)

// pass hands packets from one TUN to the other until one closes.
func pass(from, to tun.Device) {
	b, n := [][]byte{make([]byte, 2000)}, []int{0}
	for {
		if _, err := from.Read(b, n, 0); err != nil {
			return
		}
		if _, err := to.Write([][]byte{b[0][:n[0]]}, 0); err != nil {
			return
		}
	}
}

// lab joins a TUN with the given addresses and DNS servers to a server that
// echoes TCP on port 80 and answers DNS with its own addresses.
func lab(t *testing.T, addrs, dns []netip.Addr) *TUN {
	t.Helper()
	c, err := New(addrs, dns, 1420)
	if err != nil {
		t.Fatal(err)
	}
	dev, err := New([]netip.Addr{server, server6}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := gonet.ListenTCP(dev.st, tcpip.FullAddress{NIC: 1, Port: 80}, ipv6.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	names, err := gonet.DialUDP(dev.st, &tcpip.FullAddress{NIC: 1, Port: 53}, nil, ipv6.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	go pass(c, dev)
	go pass(dev, c)
	t.Cleanup(func() {
		_ = ln.Close()
		_ = names.Close()
		_ = c.Close()
		_ = dev.Close()
	})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(conn, conn); _ = conn.Close() }()
		}
	}()
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := names.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = names.WriteTo(answer(b[:n]), from)
		}
	}()
	return c
}

// answer gives the server's address of the kind q asks for; names that start
// with "no" don't exist.
func answer(q []byte) []byte {
	end := 12
	for q[end] != 0 {
		end += int(q[end]) + 1
	}
	end += 5
	a := append([]byte(nil), q[:end]...)
	a[2], a[3] = 0x81, 0x80
	copy(a[4:12], []byte{0, 1, 0, 0, 0, 0, 0, 0})
	if string(q[13:15]) == "no" {
		a[3] |= 3
		return a
	}
	ip := server.AsSlice()
	if binary.BigEndian.Uint16(q[end-4:]) == 28 {
		ip = server6.AsSlice()
	}
	a[7] = 1
	a = append(a, 0xc0, 12)
	a = append(a, q[end-4:end]...)
	a = append(a, 0, 0, 0, 60, 0, byte(len(ip)))
	return append(a, ip...)
}

func echo(t *testing.T, c *TUN, address string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := c.DialContext(ctx, "tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 5)
	if _, err := io.ReadFull(conn, b); err != nil || string(b) != "hello" {
		t.Fatalf("%q, %v", b, err)
	}
	return conn.RemoteAddr().String()
}

func TestDial(t *testing.T) {
	both := []netip.Addr{client, client6}
	silent := netip.MustParseAddr("10.0.0.9")
	for name, c := range map[string]struct {
		addrs, dns []netip.Addr
		to, want   string
	}{
		"an IPv4 address":              {both, nil, "10.0.0.1:80", "10.0.0.1:80"},
		"an IPv6 address":              {both, nil, "[fd00::1]:80", "[fd00::1]:80"},
		"a name, IPv6 first":           {both, []netip.Addr{server}, "a.example:80", "[fd00::1]:80"},
		"a name in an IPv4 tunnel":     {[]netip.Addr{client}, []netip.Addr{server}, "a.example:80", "10.0.0.1:80"},
		"a name in an IPv6 tunnel":     {[]netip.Addr{client6}, []netip.Addr{server6}, "a.example:80", "[fd00::1]:80"},
		"a name, first DNS server off": {[]netip.Addr{client}, []netip.Addr{silent, server}, "a.example:80", "10.0.0.1:80"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := echo(t, lab(t, c.addrs, c.dns), c.to); got != c.want {
				t.Errorf("connected to %s, want %s", got, c.want)
			}
		})
	}
}

func TestDialFails(t *testing.T) {
	c := lab(t, []netip.Addr{client}, []netip.Addr{server})
	bare := lab(t, []netip.Addr{client}, nil)
	for name, f := range map[string]func(context.Context) (net.Conn, error){
		"unknown name":    func(ctx context.Context) (net.Conn, error) { return c.DialContext(ctx, "tcp", "no.example:80") },
		"no DNS server":   func(ctx context.Context) (net.Conn, error) { return bare.DialContext(ctx, "tcp", "a.example:80") },
		"nothing listens": func(ctx context.Context) (net.Conn, error) { return c.DialContext(ctx, "tcp", "10.0.0.1:81") },
		"no IPv6":         func(ctx context.Context) (net.Conn, error) { return c.DialContext(ctx, "tcp", "[fd00::1]:80") },
		"UDP":             func(ctx context.Context) (net.Conn, error) { return c.DialContext(ctx, "udp", "10.0.0.1:80") },
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		if conn, err := f(ctx); err == nil || conn != nil {
			t.Errorf("%s: %v, %v", name, conn, err)
		}
		if ctx.Err() != nil {
			t.Errorf("%s: only the timeout ended it", name)
		}
		cancel()
	}
}

// With nobody reading, the stack's sender waits for room; Close must still end
// it and every connection.
func TestCloseWithAFullQueue(t *testing.T) {
	c, err := New([]netip.Addr{client}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	for range queued + 50 {
		go func() {
			_, _ = c.DialContext(context.Background(), "tcp", "10.0.0.1:80")
			ended <- struct{}{}
		}()
	}
	for len(c.link.out) < queued {
		time.Sleep(time.Millisecond)
	}
	closeSoon(t, c)
	closeSoon(t, c)
	for range queued + 50 {
		select {
		case <-ended:
		case <-time.After(10 * time.Second):
			t.Fatal("a connection outlived Close")
		}
	}
}

// closeSoon fails if Close takes long: a check's key stays in use until then.
func closeSoon(t *testing.T, c *TUN) {
	t.Helper()
	closed := make(chan struct{})
	go func() { defer close(closed); _ = c.Close() }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close waits for a connection")
	}
}

// Dials that start while the stack closes are ended too, though their own
// context goes on: net/http doesn't pass a request's cancellation to them.
func TestCloseEndsDialsThatJustStarted(t *testing.T) {
	var dials sync.WaitGroup
	for range 3000 {
		c, err := New([]netip.Addr{client}, []netip.Addr{server}, 1420)
		if err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		for i := range 8 {
			dials.Go(func() {
				<-start
				time.Sleep(time.Duration(i) * 5 * time.Microsecond)
				_, _ = c.DialContext(context.Background(), "tcp", []string{"10.0.0.1:80", "a.example:80"}[i%2])
			})
		}
		close(start)
		closeSoon(t, c)
	}
	ended := make(chan struct{})
	go func() { defer close(ended); dials.Wait() }()
	select {
	case <-ended:
	case <-time.After(3 * time.Second):
		t.Fatal("a dial or a lookup outlived Close")
	}
}

// A check must reach just what apps reach.
func TestOnlyWhatTheConfigReaches(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cfg := &wgconf.Config{MTU: 1420, Addresses: []netip.Addr{client, client6}, Peers: []wgconf.Peer{{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}}}}
	c, err := ForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	for _, to := range []string{"10.0.1.1:80", "[fd00::1]:80"} {
		if _, err := c.DialContext(ctx, "tcp", to); err == nil || ctx.Err() != nil {
			t.Fatalf("%s: %v, want an error at once", to, err)
		}
	}
	if c.v6 || !c.v4 {
		t.Errorf("IPv4 %v, IPv6 %v", c.v4, c.v6)
	}
	short, stop := context.WithTimeout(ctx, 200*time.Millisecond)
	defer stop()
	if _, err := c.DialContext(short, "tcp", "10.0.0.1:80"); short.Err() == nil {
		t.Errorf("an address in AllowedIPs: %v at once", err)
	}
}
