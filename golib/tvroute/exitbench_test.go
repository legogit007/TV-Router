package tvroute

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/legogit007/tv-router/golib/internal/testnet"
)

// benchExit is a router whose app leaves through the direct exit, to a server
// on this machine. The app's TCP/IP stack is part of what is measured.
func benchExit(b *testing.B) (*testnet.Net, *directNet) {
	b.Helper()
	r := NewRouter(nil, ownerAll(10001))
	b.Cleanup(r.Stop)
	opts := defaultDirectOpts()
	opts.allow = func(netip.Addr) bool { return true }
	opts.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		_, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		var d net.Dialer
		return d.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
	}
	if err := r.setDirect([]netip.Addr{netip.MustParseAddr("127.0.0.1")}, false, opts); err != nil {
		b.Fatal(err)
	}
	if err := r.SetUidMap("10001=" + DirectExit); err != nil {
		b.Fatal(err)
	}
	dev, apps, err := testnet.CreateNetTUN([]netip.Addr{hostV4}, []netip.Addr{dnsV4}, 1420)
	if err != nil {
		b.Fatal(err)
	}
	if err := r.startWithDevice(dev); err != nil {
		b.Fatal(err)
	}
	return apps, r.tuns[DirectExit].direct
}

// siteAt is a public address with the port of a server on this machine.
func siteAt(b *testing.B, a net.Addr) string {
	b.Helper()
	_, port, err := net.SplitHostPort(a.String())
	if err != nil {
		b.Fatal(err)
	}
	return net.JoinHostPort("203.0.113.5", port)
}

// A download through the exit that proxy countries and filtered apps on the
// normal connection use.
func BenchmarkExitDownload(b *testing.B) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		buf := make([]byte, 64<<10)
		for err == nil {
			_, err = c.Write(buf)
		}
		_ = c.Close()
	}()
	apps, _ := benchExit(b)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := apps.DialContext(ctx, "tcp4", siteAt(b, ln.Addr()))
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	buf := make([]byte, 64<<10)
	b.SetBytes(int64(len(buf)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := io.ReadFull(c, buf); err != nil {
			b.Fatal(err)
		}
	}
}

// One small UDP exchange on a socket of its own, as each DNS lookup is.
func BenchmarkExitUDPExchange(b *testing.B) {
	srv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := srv.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = srv.WriteTo(buf[:n], from)
		}
	}()
	apps, exit := benchExit(b)
	to := siteAt(b, srv.LocalAddr())
	msg, buf := make([]byte, 60), make([]byte, 2048)
	b.ReportAllocs()
	for b.Loop() {
		c, err := apps.Dial("udp4", to)
		if err != nil {
			b.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err = c.Write(msg); err == nil {
			_, err = c.Read(buf)
		}
		_ = c.Close()
		if err != nil {
			b.Fatal(err)
		}
		// Ends the flow as its idle time would, which this can't wait for:
		// the exit only takes so many at once.
		exit.mu.Lock()
		for c := range exit.conns {
			_ = c.Close()
		}
		exit.mu.Unlock()
	}
}
