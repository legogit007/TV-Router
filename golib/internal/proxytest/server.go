package proxytest

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// Setting can change while a server runs.
type Setting[T any] struct{ p atomic.Pointer[T] }

// Set changes it.
func (s *Setting[T]) Set(v T) { s.p.Store(&v) }

func (s *Setting[T]) get() (v T) {
	if p := s.p.Load(); p != nil {
		v = *p
	}
	return v
}

// Server is one proxy server.
type Server struct {
	Link string // for the client
	Addr netip.AddrPort
	// Mute keeps the server from answering anything, like one that went away.
	Mute atomic.Bool
	// NoUDP turns UDP off: SOCKS5 refuses it, the others say nothing.
	NoUDP atomic.Bool
	// Mangle, if set, returns the UDP answers to send for one: the plain
	// packet, address first. SOCKS5 packets start with the three bytes before it.
	Mangle Setting[func(b []byte) [][]byte]

	net   *Net
	ln    net.Listener
	udp   *net.UDPConn
	conns connSet
	wg    sync.WaitGroup
	seen  atomic.Int64
	stop  func() // Hysteria 2, which has no listener here
}

// LinkWithDNS is Link with a DNS server of its own.
func (s *Server) LinkWithDNS(dns string) string {
	link, name, _ := strings.Cut(s.Link, "#")
	sep := "?"
	if strings.Contains(link, "?") {
		sep = "&"
	}
	return link + sep + "dns=" + dns + "#" + name
}

// start listens on one port for TCP and UDP.
func (s *Server) start(t testing.TB, handle func(net.Conn)) {
	t.Helper()
	for try := 0; ; try++ {
		s.ln = listen(t)
		s.Addr = netip.MustParseAddrPort(s.ln.Addr().String())
		u, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(s.Addr))
		if err == nil {
			_ = u.SetReadBuffer(4 << 20)
			s.udp = u
			break
		}
		_ = s.ln.Close()
		if try == 20 {
			t.Fatal(err)
		}
	}
	acceptAll(&s.wg, s.ln, &s.conns, func(c net.Conn) {
		s.seen.Add(1)
		if s.Mute.Load() {
			_, _ = io.Copy(io.Discard, c)
			return
		}
		handle(c)
	})
	t.Cleanup(s.Stop)
}

// Conns is how many TCP connections the server has now. A Hysteria 2 server's
// are those to what it was asked to reach.
func (s *Server) Conns() int { return s.conns.count() }

// Accepted is how many TCP connections, or QUIC ones, the server ever had.
func (s *Server) Accepted() int { return int(s.seen.Load()) }

// Kill closes the server's connections. It takes new ones.
func (s *Server) Kill() { s.conns.closeNow() }

// Stop ends the server: its port then refuses connections.
func (s *Server) Stop() {
	if s.stop != nil {
		s.stop()
		return
	}
	_ = s.ln.Close()
	_ = s.udp.Close()
	s.conns.closeAll()
	s.wg.Wait()
}

func (s *Server) mangle(b []byte) [][]byte {
	if f := s.Mangle.get(); f != nil {
		return f(b)
	}
	return [][]byte{b}
}

// halfCloser is a TCP connection, or one inside an encrypted stream.
type halfCloser interface {
	io.ReadWriteCloser
	CloseWrite() error
}

// join copies both ways and passes each end of stream on.
func (s *Server) join(client halfCloser, target net.Conn) {
	s.conns.add(target)
	defer s.conns.remove(target)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, err := io.Copy(target, client)
		if err != nil {
			_ = target.Close()
			return
		}
		_ = target.(*net.TCPConn).CloseWrite()
	}()
	b := make([]byte, 32<<10)
	for {
		n, err := target.Read(b)
		if n > 0 && !s.Mute.Load() {
			if _, err := client.Write(b[:n]); err != nil {
				break
			}
		}
		if errors.Is(err, io.EOF) {
			_ = client.CloseWrite()
		}
		if err != nil {
			break
		}
	}
	<-done
	_ = client.Close()
}

var errAddr = errors.New("bad address")

// readAddr reads an address as SOCKS5 and Shadowsocks write it.
func readAddr(r io.Reader) (string, error) {
	b := make([]byte, 256)
	if _, err := io.ReadFull(r, b[:1]); err != nil {
		return "", err
	}
	size, name := 0, false
	switch b[0] {
	case 1:
		size = 4
	case 4:
		size = 16
	case 3:
		if _, err := io.ReadFull(r, b[:1]); err != nil {
			return "", err
		}
		size, name = int(b[0]), true
	default:
		return "", errAddr
	}
	if _, err := io.ReadFull(r, b[:size]); err != nil {
		return "", err
	}
	host := string(b[:size])
	if !name {
		a, _ := netip.AddrFromSlice(b[:size])
		host = a.String()
	}
	if _, err := io.ReadFull(r, b[:2]); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(b)))), nil
}

// AppendAddr writes an IP address and port the way both protocols do.
func AppendAddr(b []byte, a netip.AddrPort) []byte {
	if a.Addr().Is4() {
		b = append(b, 1)
	} else {
		b = append(b, 4)
	}
	b = append(b, a.Addr().AsSlice()...)
	return binary.BigEndian.AppendUint16(b, a.Port())
}
