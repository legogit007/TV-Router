package proxyclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"time"
)

// DNS over TCP. An app's UDP query goes to its resolver on a TCP connection
// through the proxy, and the answer comes back as a datagram.

const (
	maxDNS     = 64 // queries at the same time; more are dropped, as a full resolver would
	maxIdleDNS = 4
	dnsHeader  = 12
	minUDPSize = 512 // what every DNS client takes
)

// idleConn is a TCP connection to a resolver with no query on it.
type idleConn struct {
	net.Conn
	to    netip.AddrPort
	timer *time.Timer
}

// newDNSConn returns a connection that takes one query per Write and gives
// one answer per Read.
func (c *Client) newDNSConn(to netip.AddrPort) net.Conn {
	near, far := net.Pipe()
	ctx, cancel := context.WithCancel(c.ctx)
	context.AfterFunc(ctx, func() { _ = far.Close() })
	return &dnsConn{near, far, c, to, ctx, cancel}
}

type dnsConn struct {
	net.Conn // the near end of a pipe: it keeps answers whole and has deadlines
	far      net.Conn
	c        *Client
	to       netip.AddrPort
	ctx      context.Context
	cancel   context.CancelFunc
}

func (d *dnsConn) Close() error {
	d.cancel()
	return d.Conn.Close()
}

func (d *dnsConn) Write(q []byte) (int, error) {
	if d.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	if len(q) < dnsHeader || len(q) > maxDatagram {
		return len(q), nil // not a query
	}
	select {
	case d.c.dnsSlots <- struct{}{}:
	default:
		return len(q), nil
	}
	query := append([]byte(nil), q...)
	if !d.c.spawn(func() {
		defer func() { <-d.c.dnsSlots }()
		a, err := d.c.exchange(d.ctx, d.to, query)
		if err == nil {
			_, _ = d.far.Write(fitUDP(query, a))
		}
	}) {
		<-d.c.dnsSlots
		return 0, errClosed
	}
	return len(q), nil
}

// exchange gets one answer, on a kept connection if there is one.
func (c *Client) exchange(ctx context.Context, to netip.AddrPort, q []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, Times.DNSWait)
	defer cancel()
	c.asking(to)
	if conn := c.takeIdle(to); conn != nil {
		rctx, rcancel := context.WithTimeout(ctx, Times.DNSReused)
		a, err := roundTrip(rctx, conn, q)
		rcancel()
		if err == nil {
			c.told(to)
			c.keepIdle(to, conn)
			return a, nil
		}
		_ = conn.Close() // it may have died while idle: ask again on a new one
	}
	conn, err := c.dialTCP(ctx, to.String(), false)
	if err != nil {
		return nil, err
	}
	a, err := roundTrip(ctx, conn, q)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	c.told(to)
	c.keepIdle(to, conn)
	return a, nil
}

func (c *Client) takeIdle(to netip.AddrPort) net.Conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := len(c.idle) - 1; i >= 0; i-- { // the one used last is the likeliest to work
		if k := c.idle[i]; k.to == to {
			c.idle = append(c.idle[:i], c.idle[i+1:]...)
			k.timer.Stop()
			return k.Conn
		}
	}
	return nil
}

func (c *Client) keepIdle(to netip.AddrPort, conn net.Conn) {
	c.mu.Lock()
	keep := !c.closed && len(c.idle) < maxIdleDNS
	if keep { // not closed by a reset meanwhile
		switch s := conn.(type) {
		case *stream:
			_, keep = c.conns[s.sock]
		case *hysteria2Stream:
			keep = c.ep.hysteria2Conn() == s.h
		}
	}
	if keep {
		k := &idleConn{Conn: conn, to: to}
		k.timer = time.AfterFunc(Times.DNSIdle, func() { c.dropIdle(k) })
		c.idle = append(c.idle, k)
	}
	c.mu.Unlock()
	if !keep {
		_ = conn.Close()
	}
}

func (c *Client) dropIdle(k *idleConn) {
	c.mu.Lock()
	for i := range c.idle {
		if c.idle[i] == k {
			c.idle = append(c.idle[:i], c.idle[i+1:]...)
			c.mu.Unlock()
			_ = k.Close()
			return
		}
	}
	c.mu.Unlock() // in use again
}

// roundTrip sends q on conn and reads its answer: each message has its
// length in front.
func roundTrip(ctx context.Context, conn net.Conn, q []byte) (a []byte, err error) {
	err = within(ctx, conn, func() error {
		if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
			return err
		}
		var size [2]byte
		if err := readFull(conn, size[:]); err != nil {
			return err
		}
		a = make([]byte, binary.BigEndian.Uint16(size[:]))
		if err := readFull(conn, a); err != nil {
			return err
		}
		if !isAnswer(q, a) {
			return errors.New("not an answer to the query")
		}
		return nil
	})
	return a, err
}

// isAnswer reports whether a is a response to q: it has q's ID and repeats q's
// question, which only some answers may leave out.
func isAnswer(q, a []byte) bool {
	if len(q) < dnsHeader || len(a) < dnsHeader || a[0] != q[0] || a[1] != q[1] || a[2]&0x80 == 0 {
		return false
	}
	asked, got := binary.BigEndian.Uint16(q[4:]), binary.BigEndian.Uint16(a[4:])
	end := skipQuestion(q)
	switch {
	case asked != 0 && end == dnsHeader:
		return true // several questions, or one that can't be read: the app's to judge
	case asked == 0 || got == 0:
		// Some servers leave the question out of an error, of an answer cut
		// short, and of any answer to something other than a lookup.
		return got == 0 && (asked == 0 || a[3]&0xf != 0 || a[2]&0x02 != 0 || q[2]&0x78 != 0)
	}
	name := end - 4 // the type and class follow
	return skipQuestion(a) == end && equalNames(q[dnsHeader:name], a[dnsHeader:name]) && bytes.Equal(q[name:end], a[name:end])
}

// equalNames compares names of the same length. Some apps mix capitals into a
// name and some servers don't keep them, so case doesn't count: that of ASCII
// letters, as DNS knows no other.
func equalNames(a, b []byte) bool {
	for i := range a {
		if lower(a[i]) != lower(b[i]) {
			return false
		}
	}
	return true
}

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		c += 'a' - 'A'
	}
	return c
}

// fitUDP returns a, or if it is larger than the app takes by UDP, an empty
// answer marked as cut short. The app then asks over TCP.
func fitUDP(q, a []byte) []byte {
	if len(a) <= udpSize(q) {
		return a
	}
	end := skipQuestion(q)
	cut := append([]byte(nil), q[:end]...)
	cut[2], cut[3] = a[2]|0x02, a[3]
	questions := byte(0)
	if end > dnsHeader {
		questions = 1
	}
	copy(cut[4:], []byte{0, questions, 0, 0, 0, 0, 0, 0})
	return cut
}

// skipQuestion returns where q's one question ends, or the header's end when
// it has none that can be read.
func skipQuestion(q []byte) int {
	if len(q) < dnsHeader || binary.BigEndian.Uint16(q[4:]) != 1 {
		return min(dnsHeader, len(q))
	}
	if i := skipName(q, dnsHeader); i > 0 && i+4 <= len(q) {
		return i + 4
	}
	return dnsHeader
}

// skipName returns the offset after the name at i, or 0.
func skipName(b []byte, i int) int {
	for i < len(b) {
		switch n := int(b[i]); {
		case n == 0:
			return i + 1
		case n >= 0xc0:
			return i + 2 // a pointer ends the name
		case n >= 0x40:
			return 0
		default:
			i += 1 + n
		}
	}
	return 0
}

// udpSize is the largest answer the app that sent q takes by UDP: what its
// EDNS record says, or 512 bytes.
func udpSize(q []byte) int {
	i := skipQuestion(q)
	if i <= dnsHeader || binary.BigEndian.Uint32(q[6:]) != 0 { // records that no query has
		return minUDPSize
	}
	for range binary.BigEndian.Uint16(q[10:]) {
		i = skipName(q, i)
		if i == 0 || i+10 > len(q) {
			break
		}
		if binary.BigEndian.Uint16(q[i:]) == 41 {
			return max(minUDPSize, int(binary.BigEndian.Uint16(q[i+2:])))
		}
		i += 10 + int(binary.BigEndian.Uint16(q[i+8:]))
	}
	return minUDPSize
}

// checkQuery asks for the root's name servers, which every resolver knows.
// Its ID can't be predicted, so that an answer is hard to make up for someone
// who doesn't see the query.
func checkQuery() []byte {
	q := []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1}
	_, _ = rand.Read(q[:2]) // never fails
	return q
}
