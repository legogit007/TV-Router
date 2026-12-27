package proxyclient

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/legogit007/tv-router/golib/internal/proxytest"
)

// Someone who knows the time, or has seen earlier checks, can't tell the ID of
// the next one.
func TestCheckIDsAreUnpredictable(t *testing.T) {
	const checks = 2000
	var last, ones, zeros uint16
	near := 0
	for i := range checks {
		id := binary.BigEndian.Uint16(checkQuery())
		if i > 0 && id-last < 256 {
			near++
		}
		last, ones, zeros = id, ones|id, zeros|^id
	}
	if near > 100 { // by chance about 8
		t.Errorf("%d of %d IDs come right after the one before", near, checks)
	}
	if ones != 0xffff || zeros != 0xffff {
		t.Errorf("bits never set %016b, never clear %016b", ^ones, ^zeros)
	}
}

// wrongName is an answer with q's ID to a question that wasn't asked.
func wrongName(q []byte) []byte {
	return proxytest.AnswerA(proxytest.Query(binary.BigEndian.Uint16(q), "other.example", 1), netip.MustParseAddr("203.0.113.66"))
}

// An app never gets the answer to another question. On a kept connection that
// gives one, the lookup starts again on a new one.
func TestDNSAnswerToAnotherQuestion(t *testing.T) {
	n := proxytest.NewNet(t, "")
	s := proxytest.NewSOCKS5(t, n, "", "")
	s.NoUDP.Store(true)
	c := newClient(t, s.Link, nil)
	conn, err := c.DialContext(short(t), "udp", "8.8.8.8:53")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	addr := netip.MustParseAddr("203.0.113.80")
	ask(t, conn, proxytest.Query(1, "a.example", 1))

	var wrong atomic.Int64
	n.DNS.Set(func(q []byte) []byte {
		if proxytest.QueryName(q) == "b.example" && wrong.Add(-1) >= 0 {
			return wrongName(q)
		}
		return proxytest.AnswerA(q, addr)
	})
	wrong.Store(1)
	q := proxytest.Query(2, "b.example", 1)
	if a := ask(t, conn, q); !bytes.Equal(a, proxytest.AnswerA(q, addr)) {
		t.Fatalf("answer %x", a)
	}
	if got := n.Count("tcp 8.8.8.8:53"); got != 2 {
		t.Errorf("%d connections", got)
	}

	wrong.Store(100)
	if _, err := conn.Write(q); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	b := make([]byte, 512)
	if n, err := conn.Read(b); !isTimeout(err) {
		t.Errorf("answer %x, %v", b[:n], err)
	}
	if len(c.idleDNS()) != 0 {
		t.Error("the connection was kept")
	}
}

// The UDP check goes on listening after a datagram that isn't its answer, and
// such datagrams alone show nothing.
func TestUDPCheckAnswerToAnotherQuestion(t *testing.T) {
	fast(t)
	// The answer has to come from the first try, with no other check meanwhile.
	Times.UDPTry, Times.SilentAfter = 5*time.Second, time.Minute
	n := proxytest.NewNet(t, "")
	s := proxytest.NewSOCKS5(t, n, "", "")
	const head = 10 // of a SOCKS5 datagram from an IPv4 address
	s.Mangle.Set(func(b []byte) [][]byte {
		return [][]byte{append(bytes.Clone(b[:head]), wrongName(b[head:])...), b}
	})
	c := newClient(t, s.Link, nil)
	waitFor(t, "UDP", c.UDP)
	if got := n.Queries(); len(got) != 1 {
		t.Errorf("asked %q", got)
	}

	Times.UDPTry = 50 * time.Millisecond
	n.DNS.Set(wrongName)
	c = newClient(t, proxytest.NewSOCKS5(t, n, "", "").Link, nil)
	waitFor(t, "the check", func() bool { return c.udpChecked.Load() != 0 })
	if c.UDP() {
		t.Error("taken for UDP")
	}
	if c.check() {
		t.Error("taken for an answer over TCP")
	}
}

// A DNS server that refuses shows all the same that the proxy relays.
func TestRefusalAnswersChecks(t *testing.T) {
	fast(t)
	for name, answer := range map[string]func(q []byte) []byte{
		"refused":                  func(q []byte) []byte { a := bytes.Clone(q); a[2], a[3] = 0x81, 5; return a },
		"failed":                   func(q []byte) []byte { a := bytes.Clone(q); a[2], a[3] = 0x81, 2; return a },
		"refused without question": func(q []byte) []byte { return []byte{q[0], q[1], 0x81, 5, 0, 0, 0, 0, 0, 0, 0, 0} },
	} {
		n := proxytest.NewNet(t, "")
		n.DNS.Set(answer)
		c := newClient(t, proxytest.NewSOCKS5(t, n, "", "").Link, nil)
		waitFor(t, name+": UDP", c.UDP)
		if !c.check() {
			t.Errorf("%s: no answer over TCP", name)
		}
	}
}
