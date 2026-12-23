package proxyclient

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/sagernet/sing-shadowsocks2/cipher"
	"github.com/sagernet/sing-shadowsocks2/shadowaead"
	"github.com/sagernet/sing-shadowsocks2/shadowaead_2022"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/legogit007/tv-router/golib/internal/proxylink"
)

// cleanBuffers clears a buffer before it is used again. The library pads its
// packets with whatever a reused buffer holds, which could be another app's
// data, sent through another country's proxy.
type cleanBuffers struct{ buf.Allocator }

func (a cleanBuffers) Put(b []byte) error {
	clear(b[:cap(b)])
	return a.Allocator.Put(b)
}

func init() { buf.DefaultAllocator = cleanBuffers{buf.DefaultAllocator} }

func newMethod(l *proxylink.Link) (m cipher.Method, err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("this cipher can't be used")
		}
	}()
	if keys := l.Keys(); keys != nil {
		return shadowaead_2022.NewMethod(context.Background(), l.Method, cipher.MethodOptions{KeyList: keys})
	}
	return shadowaead.NewMethod(context.Background(), l.Method, cipher.MethodOptions{Password: l.Password})
}

// shadowsocksTCP sends the request for to at once: a server that speaks first
// is then reached even if the app waits for it.
func (c *Client) shadowsocksTCP(raw *sock, to M.Socksaddr) (conn net.Conn, err error) {
	defer raw.contain(&err)
	in, err := c.method.DialConn(raw, to)
	if err != nil {
		return nil, Cause(err)
	}
	return &stream{sock: raw, in: in}, nil
}

func (c *Client) shadowsocksUDP(ctx context.Context, to netip.AddrPort) (conn net.Conn, err error) {
	raw, err := c.open(ctx, "udp", 0, false)
	if err != nil {
		return nil, err
	}
	defer raw.contain(&err)
	return &shadowsocksPackets{raw, c.method.DialPacketConn(raw), to}, nil
}

// shadowsocksPackets is one UDP flow.
type shadowsocksPackets struct {
	*sock
	in N.NetPacketConn
	to netip.AddrPort
}

// Read returns the next datagram from the flow's destination. Others, and
// packets that can't be opened, are skipped.
func (s *shadowsocksPackets) Read(p []byte) (int, error) {
	b := p
	if len(b) < maxDatagram {
		b = make([]byte, maxDatagram) // a packet is opened in place, so it must fit whole
	}
	for {
		n, from, err := s.readOne(b)
		if s.readErr != nil {
			return 0, s.readErr
		}
		if err != nil {
			if errors.Is(err, errPanicked) {
				return 0, err
			}
			continue
		}
		s.c.answered()
		if from == s.to {
			return copy(p, b[:n]), nil
		}
	}
}

var errPanicked = errors.New("the proxy sent something unusable")

func (s *shadowsocksPackets) readOne(b []byte) (n int, from netip.AddrPort, err error) {
	defer func() {
		if recover() != nil {
			_ = s.Close()
			n, err = 0, errPanicked
		}
	}()
	n, addr, err := s.in.ReadFrom(b)
	if err != nil {
		return 0, from, err
	}
	if u, ok := addr.(*net.UDPAddr); ok {
		from = u.AddrPort()
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
	}
	return n, from, nil
}

func (s *shadowsocksPackets) Write(p []byte) (n int, err error) {
	defer s.contain(&err)
	n, err = s.in.WriteTo(p, M.SocksaddrFromNetIP(s.to))
	return n, Cause(err)
}
