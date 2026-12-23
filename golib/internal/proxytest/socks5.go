package proxytest

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"sync"
	"testing"
)

// SOCKS5 is a SOCKS5 server.
type SOCKS5 struct {
	*Server
	User, Pass string // both empty for no sign-in
	// Relay, if valid, is the address the server gives for its UDP relay, with
	// the real port. Name does the same with a host name.
	Relay Setting[netip.Addr]
	Name  Setting[string]
	// Raw, if set, is sent instead of the answer to a request.
	Raw Setting[[]byte]
}

// NewSOCKS5 starts a SOCKS5 server in front of n.
func NewSOCKS5(t testing.TB, n *Net, user, pass string) *SOCKS5 {
	t.Helper()
	s := &SOCKS5{Server: &Server{net: n}, User: user, Pass: pass}
	s.start(t, s.serve)
	auth := ""
	if user != "" {
		auth = url.UserPassword(user, pass).String() + "@"
	}
	s.Link = fmt.Sprintf("socks5://%s%s#a%%20server", auth, s.Addr)
	return s
}

func (s *SOCKS5) serve(c net.Conn) {
	if !s.signIn(c) {
		return
	}
	head := make([]byte, 3)
	if _, err := io.ReadFull(c, head); err != nil || head[0] != 5 {
		return
	}
	dest, err := readAddr(c)
	if err != nil {
		return
	}
	if raw := s.Raw.get(); raw != nil {
		_, _ = c.Write(raw)
		return
	}
	any4 := AppendAddr(nil, netip.MustParseAddrPort("0.0.0.0:0"))
	reply := func(code byte, addr []byte) { _, _ = c.Write(append([]byte{5, code, 0}, addr...)) }
	switch head[1] {
	case 1:
		out, err := s.net.dial("tcp", dest)
		if err != nil {
			reply(5, any4)
			return
		}
		reply(0, any4)
		s.join(c.(*net.TCPConn), out)
	case 3:
		if s.NoUDP.Load() {
			reply(7, any4)
			return
		}
		s.associate(c, reply)
	default:
		reply(7, any4)
	}
}

func (s *SOCKS5) signIn(c net.Conn) bool {
	b := make([]byte, 256)
	if _, err := io.ReadFull(c, b[:2]); err != nil || b[0] != 5 {
		return false
	}
	methods := b[:b[1]]
	if _, err := io.ReadFull(c, methods); err != nil {
		return false
	}
	want := byte(0)
	if s.User != "" {
		want = 2
	}
	if !bytes.Contains(methods, []byte{want}) {
		_, _ = c.Write([]byte{5, 0xff})
		return false
	}
	if _, err := c.Write([]byte{5, want}); err != nil {
		return false
	}
	if want == 0 {
		return true
	}
	field := func() string {
		if _, err := io.ReadFull(c, b[:1]); err != nil {
			return ""
		}
		f := b[:b[0]]
		_, _ = io.ReadFull(c, f)
		return string(f)
	}
	if _, err := io.ReadFull(c, b[:1]); err != nil || b[0] != 1 {
		return false
	}
	if user, pass := field(), field(); user != s.User || pass != s.Pass {
		_, _ = c.Write([]byte{1, 1})
		return false
	}
	_, err := c.Write([]byte{1, 0})
	return err == nil
}

// associate relays UDP for one client while its connection stays open.
func (s *SOCKS5) associate(c net.Conn, reply func(byte, []byte)) {
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return
	}
	s.conns.add(u)
	defer s.conns.remove(u)
	at := netip.MustParseAddrPort(u.LocalAddr().String())
	switch name, relay := s.Name.get(), s.Relay.get(); {
	case name != "":
		b := append([]byte{3, byte(len(name))}, name...)
		reply(0, append(b, byte(at.Port()>>8), byte(at.Port())))
	case relay.IsValid():
		reply(0, AppendAddr(nil, netip.AddrPortFrom(relay, at.Port())))
	default:
		reply(0, AppendAddr(nil, at))
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Go(func() {
		out := map[string]net.Conn{}
		defer func() {
			for _, o := range out {
				_ = o.Close()
			}
		}()
		b := make([]byte, 65535)
		for {
			n, from, err := u.ReadFromUDPAddrPort(b)
			if err != nil {
				return
			}
			if s.Mute.Load() || n < 4 || b[2] != 0 {
				continue
			}
			r := bytes.NewReader(b[3:n])
			dest, err := readAddr(r)
			if err != nil {
				continue
			}
			o := out[dest]
			if o == nil {
				if o, err = s.net.dial("udp", dest); err != nil {
					continue
				}
				out[dest] = o
				wg.Go(func() {
					head := append([]byte{0, 0, 0}, AppendAddr(nil, netip.MustParseAddrPort(dest))...)
					b := make([]byte, 65535)
					for {
						n, err := o.Read(b)
						if err != nil {
							return
						}
						for _, p := range s.mangle(append(bytes.Clone(head), b[:n]...)) {
							_, _ = u.WriteToUDPAddrPort(p, from)
						}
					}
				})
			}
			payload, _ := io.ReadAll(r)
			_, _ = o.Write(payload)
		}
	})
	_, _ = io.Copy(io.Discard, c)
	_ = u.Close()
}
