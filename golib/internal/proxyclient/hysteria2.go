package proxyclient

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/apernet/hysteria/core/v2/client"
	coreerrs "github.com/apernet/hysteria/core/v2/errors"
	"github.com/apernet/hysteria/extras/v2/obfs"

	"github.com/legogit007/tv-router/golib/internal/proxylink"
)

// Hysteria 2. One QUIC connection to the server carries everything: a stream
// for each TCP connection, a session for each UDP flow. It is made when the
// client starts, to ask about UDP, and again when needed after it is lost.
//
// What is counted as sent and received is the apps' data, not QUIC's packets:
// keep-alives on an idle connection would look like bytes with no answer.

const (
	// What the server may send before the app reads it, for each stream and for
	// all together. A download the app has paused keeps its share, so the
	// second is many times the first: else a few would stop everything.
	streamWindow = 2 << 20
	connWindow   = 32 << 20

	hysteria2Datagram = 4096 // the library sends none over this, headers included
	tooBigInARow      = 10
)

var (
	// roots sign servers' certificates: nil for the system's. A variable so
	// tests can have their own.
	roots *x509.CertPool
	// keepAlive is the time between keep-alives, 0 for the library's 10 s. A
	// variable so tests can run quickly.
	keepAlive time.Duration
)

// connectError is why there is no connection to a Hysteria 2 server.
type connectError struct{ text, hint string }

func (e *connectError) Error() string { return e.text }

var (
	errSignIn   = &connectError{"the proxy refused the password", "check its password"}
	errCert     = &connectError{"the proxy's certificate isn't trusted", "check the link's server name, or its certificate pin, and the TV's clock"}
	errPin      = &connectError{"the proxy's certificate doesn't match the link's pin", "check the link's certificate pin"}
	errNoAnswer = &connectError{"no answer from the proxy", ""}
	errConnect  = &connectError{"the proxy didn't accept the connection", "check the link's server name"}

	errBusy  = errors.New("the proxy allows no more connections at the same time")
	errEnded = errors.New("the connection to the proxy ended")
	errNoUDP = fmt.Errorf("%w: no UDP", ErrRefused)
)

// hysteria2Dial is an attempt to connect. What follows done is set when it
// closes, except lost.
type hysteria2Dial struct {
	done chan struct{}
	conn *hysteria2Conn
	err  error
	at   int64 // by now
}

// usable reports whether the attempt still stands: it is in progress, its
// connection is there, or it has only just failed. c.mu is held.
func (d *hysteria2Dial) usable(c *Client) bool {
	select {
	case <-d.done:
	default:
		return true
	}
	if d.err != nil {
		return c.since(d.at) < Times.ConnectAgain
	}
	return !d.conn.lost
}

// hysteria2Conn is one QUIC connection, signed in.
type hysteria2Conn struct {
	c      *Client
	client client.Client
	udp    bool
	lost   bool // under c.mu
	once   sync.Once
}

// end closes the connection and all it carries. The next dial makes another.
func (h *hysteria2Conn) end() {
	h.c.mu.Lock()
	h.lost = true
	h.c.mu.Unlock()
	h.once.Do(func() { _ = h.client.Close() })
}

// contain is sock.contain for the Hysteria library.
func (h *hysteria2Conn) contain(err *error) {
	if p := recover(); p != nil {
		h.end()
		*err = errEnded
	}
}

// ask asks the server whether it still knows the connection, and drops the
// connection if no answer comes. A server that restarted says nothing, or
// sends resets that can't be read, and the library alone would take 30 s to
// notice. A request without a destination is refused at once, before the
// server uses its own network, so this says nothing about whether it relays.
func (h *hysteria2Conn) ask() {
	var err error
	defer h.contain(&err)
	ctx, cancel := context.WithTimeout(h.c.ctx, Times.CheckWait)
	defer cancel()
	conn, err := h.client.TCP("")
	if err != nil {
		return // no room for one more, or lost: the next dial notices
	}
	defer func() { _ = conn.Close() }()
	err = within(ctx, conn, func() error {
		_, err := conn.Read(nil)
		return err
	})
	var refused coreerrs.DialError
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		h.end()
	case errors.As(err, &refused):
		h.c.heard()
	}
}

// hysteria2Conn is the connection in use, or nil.
func (c *Client) hysteria2Conn() *hysteria2Conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ep.hysteria2Conn()
}

// hysteria2Conn is the epoch's connection, or nil; c.mu is held.
func (ep *epoch) hysteria2Conn() *hysteria2Conn {
	if d := ep.dial; d != nil && d.conn != nil && !d.conn.lost {
		return d.conn
	}
	return nil
}

// hysteria2 returns the connection, after making it if there is none.
func (c *Client) hysteria2(ctx context.Context, own bool) (*hysteria2Conn, error) {
	c.mu.Lock()
	ep, d, closed, start := c.ep, c.ep.dial, c.closed, false
	if !closed && (d == nil || !d.usable(c)) {
		d, start = &hysteria2Dial{done: make(chan struct{})}, true
		ep.dial = d
	}
	c.mu.Unlock()
	if closed || start && !c.spawn(func() { c.connect(ep, d, own) }) {
		return nil, errClosed
	}
	select {
	case <-d.done:
	case <-ep.ctx.Done():
		return nil, errReset
	case <-ctx.Done():
		c.failed(ctx.Err(), own)
		return nil, ctx.Err()
	}
	if d.err != nil {
		c.failed(d.err, own)
		return nil, d.err
	}
	return d.conn, nil
}

// connect makes d. It isn't bound to the dial that asked for it, as others
// wait for it too.
func (c *Client) connect(ep *epoch, d *hysteria2Dial, own bool) {
	h, err := c.signIn(ep)
	c.mu.Lock()
	if err == nil && (c.closed || c.ep != ep) {
		err = errReset
	}
	d.err, d.at = err, c.now()
	if err == nil {
		d.conn = h
	}
	c.mu.Unlock()
	switch {
	case err == nil:
		c.connectErr.Store(nil)
		c.heard()
		// Whether the proxy relays shows only when something is asked.
		c.sent(synBytes, own)
	case h != nil:
		h.end()
	case ep.ctx.Err() == nil:
		var why *connectError
		if errors.As(err, &why) {
			c.connectErr.Store(why)
		}
	}
	close(d.done)
}

func (c *Client) signIn(ep *epoch) (h *hysteria2Conn, err error) {
	ctx, cancel := context.WithTimeout(ep.ctx, Times.Connect)
	defer cancel()
	port := uint16(0)
	if c.link.Ports != "" {
		port = c.link.AnyPort()
	}
	raw, err := c.open(ctx, "udp", port, true)
	if err != nil {
		return nil, err
	}
	defer func() {
		if recover() != nil {
			h, err = nil, errConnect
		}
		if err != nil {
			_ = raw.Close()
		}
	}()
	// The library takes no context: without its socket it gives up.
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	h = &hysteria2Conn{c: c}
	var badPin atomic.Bool
	conf := &client.Config{
		ConnFactory: &hysteria2Socket{raw, c.link},
		ServerAddr:  raw.RemoteAddr(),
		Auth:        c.link.Password,
		TLSConfig:   client.TLSConfig{ServerName: c.link.SNI, InsecureSkipVerify: c.link.PinOnly, RootCAs: roots},
		QUICConfig: client.QUICConfig{
			InitialStreamReceiveWindow: streamWindow, MaxStreamReceiveWindow: streamWindow,
			InitialConnectionReceiveWindow: connWindow, MaxConnectionReceiveWindow: connWindow,
			KeepAlivePeriod: keepAlive,
			// Imitating Chrome sets the windows to Chrome's.
			DisableChromeParrot: true,
		},
		// Else a dial couldn't be given up. Its answer is waited for all the same.
		FastOpen: true,
	}
	if c.link.Pin != "" {
		conf.TLSConfig.VerifyPeerCertificate = func(certs [][]byte, _ [][]*x509.Certificate) error {
			if len(certs) > 0 {
				if sum := sha256.Sum256(certs[0]); string(sum[:]) == c.link.Pin {
					return nil
				}
			}
			badPin.Store(true)
			return errPin
		}
	}
	var info *client.HandshakeInfo
	h.client, info, err = client.NewClient(conf)
	if !stop() && err == nil {
		_ = h.client.Close()
		err = ctx.Err()
	}
	switch {
	case err == nil:
	case ep.ctx.Err() != nil:
		return nil, errReset
	case badPin.Load():
		return nil, errPin
	default:
		return nil, connectFailure(err, ctx.Err() != nil)
	}
	h.udp = info.UDPEnabled
	if h.udp {
		h.watch()
	}
	return h, nil
}

// connectFailure is why connecting failed, without the library's words: they
// hold names and what the server said.
func connectFailure(err error, timedOut bool) error {
	var (
		auth  coreerrs.AuthError
		errno syscall.Errno
	)
	switch {
	case errors.As(err, &auth):
		return errSignIn
	case strings.Contains(err.Error(), "failed to verify certificate"): // the library keeps the text only
		return errCert
	case errors.As(err, &errno):
		return errno
	case timedOut, isTimeout(err):
		return errNoAnswer
	}
	return errConnect
}

// watch notices when the connection is lost: a UDP session of its own ends
// with it.
func (h *hysteria2Conn) watch() {
	u, err := h.client.UDP()
	if err != nil {
		return
	}
	h.c.spawn(func() {
		defer h.end()
		for {
			if _, _, err := u.Receive(); err != nil {
				return
			}
		}
	})
}

// lostError is a connection's error without the library's words.
func lostError(err error) error {
	var errno syscall.Errno
	switch {
	case err == nil:
		return nil
	case errors.Is(err, io.EOF):
		return io.EOF
	case errors.Is(err, os.ErrDeadlineExceeded):
		return os.ErrDeadlineExceeded
	case errors.As(err, &errno):
		return errno
	}
	return errEnded
}

// hysteria2TCP connects to address and waits until the server has, too.
func (c *Client) hysteria2TCP(ctx context.Context, address string, own bool) (conn net.Conn, err error) {
	for again := true; ; again = false {
		h, err := c.hysteria2(ctx, own)
		if err != nil {
			return nil, err
		}
		conn, err := h.tcp(ctx, address, own)
		var closed coreerrs.ClosedError
		if errors.As(err, &closed) {
			h.end() // it was lost while no one used it
			if again {
				continue
			}
			err = errEnded
		}
		if err != nil {
			return nil, err
		}
		return conn, nil
	}
}

func (h *hysteria2Conn) tcp(ctx context.Context, address string, own bool) (conn net.Conn, err error) {
	defer h.contain(&err)
	raw, err := h.client.TCP(address)
	if err != nil {
		var closed coreerrs.ClosedError
		if errors.As(err, &closed) {
			return nil, closed
		}
		return nil, errBusy
	}
	h.c.sent(len(address), own)
	err = within(ctx, raw, func() error {
		_, err := raw.Read(nil) // the server's answer, and none of the data
		return err
	})
	if err == nil {
		h.c.answered()
		return &hysteria2Stream{Conn: raw, h: h, own: own}, nil
	}
	_ = raw.Close()
	var refused coreerrs.DialError
	switch {
	case errors.As(err, &refused):
		h.c.heard()
		return nil, ErrRefused
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return nil, err
	case errors.Is(err, io.EOF):
		return nil, errEnded
	}
	return nil, lostError(err)
}

// hysteria2Stream is a TCP connection through the proxy.
type hysteria2Stream struct {
	net.Conn
	h   *hysteria2Conn
	own bool

	mu       sync.Mutex
	half     bool      // the app's side has ended
	deadline time.Time // for reads, as the caller set it
}

func (s *hysteria2Stream) Read(p []byte) (n int, err error) {
	if len(p) == 0 {
		return 0, nil
	}
	defer s.h.contain(&err)
	s.wait()
	n, err = s.Conn.Read(p)
	if n > 0 {
		s.h.c.rx.Add(int64(n))
		s.h.c.answered()
	}
	err = lostError(err)
	if isTimeout(err) && s.over() {
		_ = s.Close()
		err = errEnded // not io.EOF: the answer may be cut short
	}
	return n, err
}

// wait limits how long the next read, or the one in progress, waits for data
// once the app's side has ended.
func (s *hysteria2Stream) wait() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.half {
		return
	}
	end := time.Now().Add(Times.HalfClosed)
	if !s.deadline.IsZero() && s.deadline.Before(end) {
		end = s.deadline
	}
	_ = s.Conn.SetReadDeadline(end)
}

// over reports whether a read that timed out did so by wait's limit.
func (s *hysteria2Stream) over() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.half && (s.deadline.IsZero() || time.Now().Before(s.deadline))
}

func (s *hysteria2Stream) Write(p []byte) (n int, err error) {
	defer s.h.contain(&err)
	s.mu.Lock()
	half := s.half
	s.mu.Unlock()
	if half {
		return 0, net.ErrClosed
	}
	n, err = s.Conn.Write(p)
	if n > 0 {
		s.h.c.sent(n, s.own)
	}
	return n, lostError(err)
}

// CloseWrite tells the server nothing: it ends a connection as soon as either
// side does, and the rest of the answer would be lost. The connection stays
// open until the answer ends, or no more of it comes.
func (s *hysteria2Stream) CloseWrite() error {
	s.mu.Lock()
	s.half = true
	s.mu.Unlock()
	s.wait()
	return nil
}

// Close also ends a Write that waits for the server, which the library's
// Close doesn't.
func (s *hysteria2Stream) Close() error {
	_ = s.SetWriteDeadline(time.Unix(1, 0))
	return s.Conn.Close()
}

func (s *hysteria2Stream) SetDeadline(t time.Time) error {
	_ = s.SetReadDeadline(t)
	return s.SetWriteDeadline(t)
}

func (s *hysteria2Stream) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deadline = t
	return s.Conn.SetReadDeadline(t)
}

func (c *Client) hysteria2UDP(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	for again := true; ; again = false {
		h, err := c.hysteria2(ctx, false)
		if err != nil {
			return nil, err
		}
		if !h.udp {
			return nil, errNoUDP
		}
		u, err := h.client.UDP()
		if err != nil {
			h.end()
			if again {
				continue
			}
			return nil, errEnded
		}
		near, far := net.Pipe()
		s := &hysteria2Packets{Conn: near, far: far, h: h, udp: u, to: to}
		if !c.spawn(s.receive) || !c.spawn(s.send) {
			_ = s.Close()
			return nil, errClosed
		}
		return s, nil
	}
}

// hysteria2Packets is one UDP flow.
type hysteria2Packets struct {
	net.Conn // the near end of a pipe: the library has no deadlines
	far      net.Conn
	h        *hysteria2Conn
	udp      client.HyUDPConn
	to       netip.AddrPort
}

// receive passes on the datagrams from the flow's destination.
func (s *hysteria2Packets) receive() {
	defer func() { _ = s.udp.Close(); _ = s.far.Close() }()
	for {
		b, from, err := s.udp.Receive()
		if err != nil {
			return
		}
		s.h.c.rx.Add(int64(len(b)))
		s.h.c.answered()
		a, err := netip.ParseAddrPort(from)
		if err != nil || netip.AddrPortFrom(a.Addr().Unmap(), a.Port()) != s.to || len(b) == 0 || len(b) > maxDatagram {
			continue
		}
		if _, err := s.far.Write(b); err != nil {
			return
		}
	}
}

func (s *hysteria2Packets) Read(p []byte) (int, error) {
	b := p
	if len(b) < maxDatagram {
		b = make([]byte, maxDatagram) // the pipe would give the rest to the next read
	}
	n, err := s.Conn.Read(b)
	return copy(p, b[:n]), err
}

// Write has p sent. The protocol has no empty datagrams and none over 4 KiB:
// they are lost.
func (s *hysteria2Packets) Write(p []byte) (n int, err error) {
	if len(p) == 0 || len(p) > hysteria2Datagram {
		return len(p), nil
	}
	if n, err = s.Conn.Write(p); err != nil {
		return n, lostError(err)
	}
	s.h.c.sent(n, false)
	return n, nil
}

// send passes on what the app sends. It isn't Write that does it, as the
// library waits when much is queued, and closing the flow doesn't end that.
func (s *hysteria2Packets) send() {
	var err error
	defer s.h.contain(&err)
	defer func() { _ = s.far.Close() }()
	b := make([]byte, hysteria2Datagram)
	for {
		n, err := s.far.Read(b)
		if err != nil {
			return
		}
		if err := s.udp.Send(b[:n], s.to.String()); err != nil {
			return
		}
	}
}

func (s *hysteria2Packets) Close() error {
	_ = s.udp.Close()
	return s.Conn.Close()
}

// hysteria2Socket gives the library a socket that reaches the proxy server
// only, whatever address it is told.
type hysteria2Socket struct {
	*sock
	link *proxylink.Link
}

// New returns the socket, with the link's obfuscation.
func (s *hysteria2Socket) New(net.Addr) (net.PacketConn, error) {
	switch s.link.Obfs {
	case "salamander":
		return obfs.WrapPacketConnSalamander(s, []byte(s.link.ObfsPassword))
	case "gecko":
		return obfs.WrapPacketConnGecko(s, obfs.GeckoOptions{Password: []byte(s.link.ObfsPassword)})
	}
	return s, nil
}

func (s *hysteria2Socket) ReadFrom(p []byte) (int, net.Addr, error) {
	for tries := 1; ; tries++ {
		n, err := s.Conn.Read(p)
		// A packet that was too big for the way, which the library sends to learn
		// the size that fits. The socket tells here, after it was sent.
		if errors.Is(err, syscall.EMSGSIZE) && tries < tooBigInARow {
			continue
		}
		return n, s.RemoteAddr(), err
	}
}

func (s *hysteria2Socket) WriteTo(p []byte, _ net.Addr) (int, error) { return s.Conn.Write(p) }

// The library sizes the socket's buffers, and forbids that its packets are
// split on the way.

func (s *hysteria2Socket) SyscallConn() (syscall.RawConn, error) {
	if c, ok := s.Conn.(syscall.Conn); ok {
		return c.SyscallConn()
	}
	return nil, errors.ErrUnsupported
}

func (s *hysteria2Socket) SetReadBuffer(n int) error {
	if c, ok := s.Conn.(interface{ SetReadBuffer(int) error }); ok {
		return c.SetReadBuffer(n)
	}
	return errors.ErrUnsupported
}

func (s *hysteria2Socket) SetWriteBuffer(n int) error {
	if c, ok := s.Conn.(interface{ SetWriteBuffer(int) error }); ok {
		return c.SetWriteBuffer(n)
	}
	return errors.ErrUnsupported
}
