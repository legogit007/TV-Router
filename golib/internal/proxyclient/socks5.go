package proxyclient

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"

	M "github.com/sagernet/sing/common/metadata"
)

const (
	cmdConnect   = 1
	cmdAssociate = 3

	addrIPv4 = 1
	addrName = 3
	addrIPv6 = 4
)

var (
	// ErrRefused: the proxy answered, but won't or can't do what was asked.
	ErrRefused = errors.New("the proxy refused the request")

	errAuth     = errors.New("the proxy refused the username or password")
	errNotSOCKS = errors.New("the proxy isn't a SOCKS5 server")
)

// replyReasons are the reasons a server gives, by code.
var replyReasons = map[byte]string{
	1: "general failure",
	2: "not allowed",
	3: "network unreachable",
	4: "host unreachable",
	5: "connection refused",
	6: "timed out",
	7: "command not supported",
	8: "address type not supported",
}

// socks5 signs in and makes one request. It returns the port the server gave
// and leaves whatever follows the reply unread.
func (c *Client) socks5(raw *sock, cmd byte, to M.Socksaddr) (port uint16, err error) {
	hello := []byte{5, 1, 0}
	if c.link.Username != "" {
		hello = []byte{5, 2, 0, 2}
	}
	if _, err := raw.Write(hello); err != nil {
		return 0, err
	}
	var b [2]byte
	if err := readFull(raw, b[:]); err != nil {
		return 0, err
	}
	if b[0] != 5 {
		return 0, errNotSOCKS
	}
	switch {
	case b[1] == 0:
	case b[1] == 2 && c.link.Username != "":
		req := append([]byte{1, byte(len(c.link.Username))}, c.link.Username...)
		req = append(append(req, byte(len(c.link.Password))), c.link.Password...)
		if _, err := raw.Write(req); err != nil {
			return 0, err
		}
		if err := readFull(raw, b[:]); err != nil {
			return 0, err
		}
		if b[1] != 0 {
			c.authFailed.Store(true)
			return 0, errAuth
		}
	default:
		c.authFailed.Store(true)
		return 0, errAuth
	}
	c.heard()
	if _, err := raw.Write(appendAddr([]byte{5, cmd, 0}, to)); err != nil {
		return 0, err
	}
	var head [4]byte
	if err := readFull(raw, head[:]); err != nil {
		return 0, err
	}
	if head[0] != 5 {
		return 0, errNotSOCKS
	}
	if head[1] != 0 {
		if why := replyReasons[head[1]]; why != "" {
			return 0, fmt.Errorf("%w: %s", ErrRefused, why)
		}
		return 0, ErrRefused
	}
	size := 0
	switch head[3] {
	case addrIPv4:
		size = 4
	case addrIPv6:
		size = 16
	case addrName:
		if err := readFull(raw, b[:1]); err != nil {
			return 0, err
		}
		size = int(b[0])
	default:
		return 0, errNotSOCKS
	}
	rest := make([]byte, size+2)
	if err := readFull(raw, rest); err != nil {
		return 0, err
	}
	c.authFailed.Store(false)
	c.answered()
	return binary.BigEndian.Uint16(rest[size:]), nil
}

func appendAddr(b []byte, a M.Socksaddr) []byte {
	switch ip := a.Addr.Unmap(); {
	case ip.Is4():
		b = append(append(b, addrIPv4), ip.AsSlice()...)
	case ip.Is6():
		b = append(append(b, addrIPv6), ip.AsSlice()...)
	default:
		b = append(append(b, addrName, byte(len(a.Fqdn))), a.Fqdn...)
	}
	return binary.BigEndian.AppendUint16(b, a.Port)
}

// socks5UDP asks for a UDP relay for one flow. The relay lasts as long as the
// connection it was asked for on.
func (c *Client) socks5UDP(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	control, err := c.open(ctx, "tcp", 0, false)
	if err != nil {
		return nil, err
	}
	var port uint16
	err = within(ctx, control, func() (err error) {
		port, err = c.socks5(control, cmdAssociate, M.Socksaddr{Addr: netip.IPv4Unspecified()})
		return err
	})
	if err == nil && port == 0 {
		err = fmt.Errorf("%w: no UDP port", ErrRefused)
	}
	if err != nil {
		_ = control.Close()
		return nil, err
	}
	// Only the port is used: servers often give an address that is wrong
	// outside their own network, and no other host may be sent to.
	raw, err := c.open(ctx, "udp", port, false)
	if err != nil {
		_ = control.Close()
		return nil, err
	}
	s := &socks5Packets{raw, control, to}
	if !c.spawn(func() {
		_, _ = io.Copy(io.Discard, control)
		_ = s.Close()
	}) {
		_ = s.Close()
		return nil, errClosed
	}
	return s, nil
}

// socks5Packets is one UDP flow.
type socks5Packets struct {
	*sock
	control *sock
	to      netip.AddrPort
}

func (s *socks5Packets) Close() error {
	_ = s.control.Close()
	return s.sock.Close()
}

// Read returns the next datagram from the flow's destination. Fragments and
// datagrams from elsewhere are skipped.
func (s *socks5Packets) Read(p []byte) (int, error) {
	b := p
	if len(b) < maxDatagram {
		b = make([]byte, maxDatagram)
	}
	for {
		n, err := s.sock.Read(b)
		if err != nil {
			return 0, err
		}
		if from, data, ok := splitDatagram(b[:n]); ok {
			s.c.answered()
			if from == s.to {
				return copy(p, data), nil
			}
		}
	}
}

// splitDatagram takes the header off a whole datagram from an IP address.
func splitDatagram(b []byte) (from netip.AddrPort, data []byte, ok bool) {
	if len(b) < 4 || b[2] != 0 {
		return from, nil, false
	}
	size := 0
	switch b[3] {
	case addrIPv4:
		size = 4
	case addrIPv6:
		size = 16
	default:
		return from, nil, false
	}
	b = b[4:]
	if len(b) < size+2 {
		return from, nil, false
	}
	a, _ := netip.AddrFromSlice(b[:size])
	return netip.AddrPortFrom(a.Unmap(), binary.BigEndian.Uint16(b[size:])), b[size+2:], true
}

func (s *socks5Packets) Write(p []byte) (int, error) {
	b := appendAddr([]byte{0, 0, 0}, M.SocksaddrFromNetIP(s.to))
	if _, err := s.sock.Write(append(b, p...)); err != nil {
		return 0, err
	}
	return len(p), nil
}
