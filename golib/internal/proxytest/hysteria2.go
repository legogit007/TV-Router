package proxytest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/hysteria/extras/v2/obfs"
)

// Hysteria2Options are a Hysteria 2 server's settings.
type Hysteria2Options struct {
	Pass         string
	Obfs         string // "salamander", "gecko" or "" for none
	ObfsPassword string
	DisableUDP   bool // it says so when a client signs in
	MaxStreams   int64
	Cert         *tls.Certificate // nil for one that no one trusts
}

// Hysteria2 is a Hysteria 2 server.
type Hysteria2 struct {
	*Server
	// SignIns counts the clients that tried to sign in, whatever the outcome.
	SignIns atomic.Int64
	// Stall keeps sign-ins unanswered until the server stops.
	Stall atomic.Bool
	// Packets counts what clients sent.
	Packets atomic.Int64
	// Hang is a TCP destination that never answers the server.
	Hang Setting[string]

	opts Hysteria2Options
	cert tls.Certificate

	mu      sync.Mutex
	run     server.Server // nil once stopped
	stopped chan struct{}
	clients map[netip.AddrPort]bool
}

// NewHysteria2 starts a Hysteria 2 server in front of n. Its link has a
// certificate pin, and turns the other certificate checks off.
func NewHysteria2(t testing.TB, n *Net, o Hysteria2Options) *Hysteria2 {
	t.Helper()
	h := &Hysteria2{Server: &Server{net: n}, opts: o, clients: map[netip.AddrPort]bool{}}
	if o.Cert != nil {
		h.cert = *o.Cert
	} else {
		h.cert = Certificate(t, "127.0.0.1", time.Now().Add(time.Hour))
	}
	h.stop = h.end
	h.Addr = netip.MustParseAddrPort("127.0.0.1:0")
	if err := h.listen(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Stop)
	q := url.Values{"insecure": {"1"}, "pinSHA256": {Pin(h.cert)}}
	if o.Obfs != "" {
		q.Set("obfs", o.Obfs)
		q.Set("obfs-password", o.ObfsPassword)
	}
	h.Link = "hysteria2://" + url.PathEscape(o.Pass) + "@" + h.Addr.String() + "/?" + q.Encode() + "#a%20server"
	return h
}

// Certificate makes a certificate for name, a DNS name or an IP address. It
// is signed by itself.
func Certificate(t testing.TB, name string, expires time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: expires,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}
	if ip := net.ParseIP(name); ip != nil {
		c.IPAddresses = []net.IP{ip}
	} else {
		c.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// Pin is what a link's pinSHA256 says for c.
func Pin(c tls.Certificate) string {
	sum := sha256.Sum256(c.Certificate[0])
	return hex.EncodeToString(sum[:])
}

func (h *Hysteria2) listen() error {
	u, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(h.Addr))
	if err != nil {
		return err
	}
	h.Addr = netip.MustParseAddrPort(u.LocalAddr().String())
	_ = u.SetReadBuffer(4 << 20)
	var conn net.PacketConn = &front{u: u, h: h}
	switch h.opts.Obfs {
	case "salamander":
		conn, err = obfs.WrapPacketConnSalamander(conn, []byte(h.opts.ObfsPassword))
	case "gecko":
		conn, err = obfs.WrapPacketConnGecko(conn, obfs.GeckoOptions{Password: []byte(h.opts.ObfsPassword)})
	}
	if err != nil {
		_ = u.Close()
		return err
	}
	stopped := make(chan struct{})
	run, err := server.NewServer(&server.Config{
		TLSConfig:     server.TLSConfig{Certificates: []tls.Certificate{h.cert}},
		QUICConfig:    server.QUICConfig{MaxIncomingStreams: h.opts.MaxStreams},
		Conn:          conn,
		Outbound:      outbound{h, stopped},
		DisableUDP:    h.opts.DisableUDP,
		Authenticator: signIn{h, stopped},
	})
	if err != nil {
		return err
	}
	h.wg.Go(func() { _ = run.Serve() })
	h.mu.Lock()
	h.run, h.stopped, h.udp = run, stopped, u
	h.mu.Unlock()
	return nil
}

// end stops the server. Its clients aren't told: the official program doesn't
// do that either.
func (h *Hysteria2) end() {
	h.mu.Lock()
	run := h.run
	h.run = nil
	h.mu.Unlock()
	if run == nil {
		return
	}
	close(h.stopped)
	_ = run.Close()
	h.conns.closeNow()
	h.wg.Wait()
}

// Restart starts a stopped server again on the same port.
func (h *Hysteria2) Restart(t testing.TB) {
	t.Helper()
	if err := h.listen(); err != nil {
		t.Fatal(err)
	}
}

// signIn checks passwords.
type signIn struct {
	h       *Hysteria2
	stopped chan struct{}
}

func (s signIn) Authenticate(_ net.Addr, auth string, _ uint64) (bool, string) {
	s.h.SignIns.Add(1)
	if s.h.Stall.Load() {
		<-s.stopped
	}
	return auth == s.h.opts.Pass, "client"
}

// front is the server's socket. It isn't a *net.UDPConn, so every packet
// passes here.
type front struct {
	u *net.UDPConn
	h *Hysteria2
}

func (f *front) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, from, err := f.u.ReadFromUDPAddrPort(b)
		if err != nil {
			return n, nil, err
		}
		f.h.Packets.Add(1)
		f.h.mu.Lock()
		if !f.h.clients[from] {
			f.h.clients[from] = true
			f.h.seen.Add(1)
		}
		f.h.mu.Unlock()
		if !f.h.Mute.Load() {
			return n, net.UDPAddrFromAddrPort(from), nil
		}
	}
}

func (f *front) WriteTo(b []byte, to net.Addr) (int, error) {
	if f.h.Mute.Load() {
		return len(b), nil
	}
	return f.u.WriteTo(b, to)
}

// With these three the library takes it for a UDP socket.

func (f *front) SyscallConn() (syscall.RawConn, error) { return f.u.SyscallConn() }
func (f *front) SetReadBuffer(n int) error             { return f.u.SetReadBuffer(n) }
func (f *front) SetWriteBuffer(n int) error            { return f.u.SetWriteBuffer(n) }

func (f *front) Close() error                       { return f.u.Close() }
func (f *front) LocalAddr() net.Addr                { return f.u.LocalAddr() }
func (f *front) SetDeadline(t time.Time) error      { return f.u.SetDeadline(t) }
func (f *front) SetReadDeadline(t time.Time) error  { return f.u.SetReadDeadline(t) }
func (f *front) SetWriteDeadline(t time.Time) error { return f.u.SetWriteDeadline(t) }

// outbound is how the server reaches the made-up internet.
type outbound struct {
	h       *Hysteria2
	stopped chan struct{}
}

func (o outbound) TCP(_ *server.RequestInfo, dest string) (net.Conn, error) {
	if dest == o.h.Hang.get() {
		<-o.stopped
	}
	c, err := o.h.net.dial("tcp", dest)
	if err != nil {
		return nil, errors.New("a message from the server about " + dest)
	}
	o.h.conns.add(c)
	return &counted{c, o.h}, nil
}

// counted is a connection in the server's list.
type counted struct {
	net.Conn
	h *Hysteria2
}

func (c *counted) Close() error {
	c.h.conns.remove(c.Conn)
	return nil
}

func (o outbound) UDP(_ *server.RequestInfo, dest string) (server.UDPConn, error) {
	if err := o.CheckUDP(nil, dest); err != nil {
		return nil, err
	}
	c, err := o.h.net.dial("udp", dest)
	if err != nil {
		return nil, err
	}
	return &flow{Conn: c, h: o.h, dest: dest}, nil
}

func (o outbound) CheckUDP(*server.RequestInfo, string) error {
	if o.h.NoUDP.Load() {
		return errors.New("no UDP")
	}
	return nil
}

// flow is a UDP session to one destination.
type flow struct {
	net.Conn
	h    *Hysteria2
	dest string
	more [][]byte // answers to send before the next one is read, address first
}

func (f *flow) ReadFrom(b []byte) (int, string, error) {
	for len(f.more) == 0 {
		n, err := f.Read(b)
		if err != nil {
			return 0, "", err
		}
		if f.h.Mangle.get() == nil {
			return n, f.dest, nil
		}
		to, _ := netip.ParseAddrPort(f.dest)
		f.more = f.h.mangle(append(AppendAddr(nil, to), b[:n]...))
	}
	r := bytes.NewReader(f.more[0])
	f.more = f.more[1:]
	from, err := readAddr(r)
	if err != nil {
		return 0, "", err
	}
	n, _ := r.Read(b)
	return n, from, nil
}

func (f *flow) WriteTo(b []byte, _ string) (int, error) {
	if f.h.NoUDP.Load() {
		return 0, errors.New("no UDP")
	}
	return f.Write(b)
}
