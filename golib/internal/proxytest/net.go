// Package proxytest runs SOCKS5, Shadowsocks and Hysteria 2 servers for tests,
// and the made-up internet behind them. The first two are written from the
// protocols' wire formats and share no code with the client they test. The
// last is the official server.
package proxytest

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
)

// Net is the internet as a proxy sees it. Every address, or name, exists:
// port 80 serves HTTP, ports 7 echo, 53 answers DNS and TCP port 9 takes
// connections and never reads. Other ports refuse.
// It listens on this machine only, so nothing reaches the addresses asked for.
type Net struct {
	Exit string // what HTTP answers on any path but /down?bytes=N
	// DNS, if set, makes the answer to a query; nil for no answer.
	DNS Setting[func(q []byte) []byte]
	// DNSPerConn, if above 0, is how many queries a TCP connection to port 53
	// gets answered. It is then closed.
	DNSPerConn atomic.Int64
	// StallDNS keeps queries over TCP unanswered.
	StallDNS atomic.Bool
	// RefuseDNS closes port 53 of every address.
	RefuseDNS atomic.Bool

	mu      sync.Mutex
	asked   []string
	queries []string
	tcp     map[string]string // port -> listener
	echo    *net.UDPConn
	dns     *net.UDPConn
}

// NewNet starts the internet behind a proxy.
func NewNet(t testing.TB, exit string) *Net {
	t.Helper()
	n := &Net{Exit: exit, tcp: map[string]string{}}
	var wg sync.WaitGroup
	t.Cleanup(wg.Wait) // runs last, once everything below is closed
	conns := &connSet{}
	serve := func(port string, handle func(net.Conn)) {
		ln := listen(t)
		n.tcp[port] = ln.Addr().String()
		acceptAll(&wg, ln, conns, handle)
		t.Cleanup(func() { _ = ln.Close(); conns.closeAll() })
	}
	serve("7", func(c net.Conn) {
		_, _ = io.Copy(c, c)
		_ = c.(*net.TCPConn).CloseWrite()
		_, _ = io.Copy(io.Discard, c)
	})
	serve("53", n.serveDNS)
	quit := make(chan struct{})
	serve("9", func(net.Conn) { <-quit })
	t.Cleanup(func() { close(quit) })
	web := listen(t)
	n.tcp["80"] = web.Addr().String()
	srv := &http.Server{Handler: http.HandlerFunc(n.web)} // #nosec G112 -- a test's own client
	wg.Go(func() { _ = srv.Serve(web) })
	t.Cleanup(func() { _ = srv.Close() })

	n.echo, n.dns = listenUDP(t), listenUDP(t)
	wg.Go(func() { answerUDP(n.echo, func(b []byte) []byte { return b }) })
	wg.Go(func() { answerUDP(n.dns, func(b []byte) []byte { return n.answer("udp", b) }) })
	return n
}

func (n *Net) web(w http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, r.Body)
	if r.URL.Path == "/down" {
		size, _ := strconv.Atoi(r.URL.Query().Get("bytes"))
		w.Header().Set("Content-Length", strconv.Itoa(size))
		b := make([]byte, 64<<10)
		for size > 0 {
			k, err := w.Write(b[:min(size, len(b))]) // #nosec G705 -- zeros
			if err != nil {
				return
			}
			size -= k
		}
		return
	}
	_, _ = io.WriteString(w, n.Exit)
}

// Asked lists what the proxies were asked to reach, such as
// "tcp 203.0.113.5:80", in order.
func (n *Net) Asked() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.asked...)
}

// Count is how many times dest, such as "tcp 203.0.113.5:80", was asked for.
func (n *Net) Count(dest string) (c int) {
	for _, a := range n.Asked() {
		if a == dest {
			c++
		}
	}
	return c
}

// Queries lists the DNS queries answered, as "tcp name" or "udp name".
func (n *Net) Queries() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.queries...)
}

// dial connects a proxy to dest.
func (n *Net) dial(network, dest string) (net.Conn, error) {
	n.mu.Lock()
	n.asked = append(n.asked, network+" "+dest)
	n.mu.Unlock()
	_, port, err := net.SplitHostPort(dest)
	if err != nil {
		return nil, err
	}
	to := n.tcp[port]
	if network == "udp" {
		to = ""
		switch port {
		case "7":
			to = n.echo.LocalAddr().String()
		case "53":
			to = n.dns.LocalAddr().String()
		}
	}
	if to == "" || port == "53" && n.RefuseDNS.Load() {
		return nil, errors.New("refused")
	}
	return net.Dial(network, to)
}

func (n *Net) serveDNS(c net.Conn) {
	for i := int64(1); ; i++ {
		var size [2]byte
		if _, err := io.ReadFull(c, size[:]); err != nil {
			return
		}
		q := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		if n.StallDNS.Load() {
			continue
		}
		a := n.answer("tcp", q)
		if a == nil {
			return
		}
		if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(a))), a...)); err != nil {
			return
		}
		if limit := n.DNSPerConn.Load(); limit > 0 && i >= limit {
			return
		}
	}
}

func (n *Net) answer(network string, q []byte) []byte {
	if len(q) < 12 {
		return nil // no DNS header: a late packet for whoever had this port before
	}
	name := QueryName(q)
	n.mu.Lock()
	n.queries = append(n.queries, network+" "+name)
	n.mu.Unlock()
	if f := n.DNS.get(); f != nil {
		return f(q)
	}
	return AnswerA(q, netip.MustParseAddr("203.0.113.80"))
}

// Query builds a DNS query for name, of type 1 (A) or another.
func Query(id uint16, name string, qtype uint16) []byte {
	b := binary.BigEndian.AppendUint16(nil, id)
	b = append(b, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0)
	for len(name) > 0 {
		label := name
		for i := range name {
			if name[i] == '.' {
				label = name[:i]
				break
			}
		}
		b = append(append(b, byte(len(label))), label...)
		name = name[min(len(name), len(label)+1):]
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, qtype)
	return append(b, 0, 1)
}

// QueryName is the name q asks for, "." for the root.
func QueryName(q []byte) string {
	name := ""
	for i := 12; i < len(q) && q[i] != 0; i += 1 + int(q[i]) {
		if i+1+int(q[i]) > len(q) {
			return "?"
		}
		if name != "" {
			name += "."
		}
		name += string(q[i+1 : i+1+int(q[i])])
	}
	if name == "" {
		return "."
	}
	return name
}

// AnswerA answers q with one A record.
func AnswerA(q []byte, a netip.Addr) []byte {
	end := 12
	for end < len(q) && q[end] != 0 {
		end += 1 + int(q[end])
	}
	end = min(end+5, len(q))
	b := append([]byte(nil), q[:end]...)
	b[2], b[3] = 0x81, 0x80
	copy(b[4:], []byte{0, 1, 0, 1, 0, 0, 0, 0})
	b = append(b, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
	return append(b, a.AsSlice()...)
}

func listen(t testing.TB) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

func listenUDP(t testing.TB) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadBuffer(4 << 20) // a dropped packet only slows the test
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func answerUDP(c *net.UDPConn, answer func([]byte) []byte) {
	b := make([]byte, 65535)
	for {
		n, from, err := c.ReadFromUDPAddrPort(b)
		if err != nil {
			return
		}
		if a := answer(append([]byte{}, b[:n]...)); a != nil {
			_, _ = c.WriteToUDPAddrPort(a, from)
		}
	}
}

// connSet closes connections together.
type connSet struct {
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
}

func (s *connSet) add(c net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		_ = c.Close()
		return
	}
	if s.conns == nil {
		s.conns = map[net.Conn]struct{}{}
	}
	s.conns[c] = struct{}{}
}

func (s *connSet) remove(c net.Conn) {
	_ = c.Close()
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func (s *connSet) closeNow() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.conns {
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetLinger(0) // reset, as when a server dies
		}
		_ = c.Close()
	}
}

func (s *connSet) closeAll() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.closeNow()
}

func (s *connSet) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.conns)
}

func acceptAll(wg *sync.WaitGroup, ln net.Listener, conns *connSet, handle func(net.Conn)) {
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.add(c)
			wg.Go(func() {
				defer conns.remove(c)
				handle(c)
			})
		}
	})
}
