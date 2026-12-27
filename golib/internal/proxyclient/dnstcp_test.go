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

func TestIsAnswer(t *testing.T) {
	addr := netip.MustParseAddr("203.0.113.80")
	q := proxytest.Query(0x1234, "wWw.a.example", 1)
	good := proxytest.AnswerA(q, addr)
	to := func(id uint16, name string, qtype uint16) []byte {
		return proxytest.AnswerA(proxytest.Query(id, name, qtype), addr)
	}
	with := func(b []byte, at int, v ...byte) []byte {
		b = bytes.Clone(b)
		copy(b[at:], v)
		return b
	}
	// bare is an answer that is a header only.
	bare := func(flags, rcode byte) []byte { return []byte{0x12, 0x34, 0x80 | flags, rcode, 0, 0, 0, 0, 0, 0, 0, 0} }
	class := len(q) - 1
	root := checkQuery()
	noQuestion := with(q[:dnsHeader], 4, 0, 0)
	two := with(append(bytes.Clone(q), q[dnsHeader:]...), 4, 0, 2)
	unreadable := q[:len(q)-6]
	update := with(q, 2, 5<<3)
	kelvin := proxytest.Query(0x1234, "\u212a.example", 1) // K in Unicode, not in DNS

	for name, c := range map[string]struct {
		q, a []byte
		want bool
	}{
		"the answer":              {q, good, true},
		"an answer to the check":  {root, proxytest.AnswerA(root, addr), true},
		"another ID":              {q, to(0x1235, "wWw.a.example", 1), false},
		"the query itself":        {q, q, false},
		"another name":            {q, to(0x1234, "www.b.example", 1), false},
		"a longer name":           {q, to(0x1234, "x.www.a.example", 1), false},
		"a shorter name":          {q, to(0x1234, "a.example", 1), false},
		"a dot inside a label":    {q, with(good, dnsHeader, 5, 'w', 'w', 'w', '.', 'a'), false},
		"another type":            {q, to(0x1234, "wWw.a.example", 28), false},
		"another class":           {q, with(good, class, 3), false},
		"a type of the same case": {proxytest.Query(1, "a.example", 0x41), to(1, "a.example", 0x61), false},
		"the check, other name":   {root, with(to(0, "a.example", 2), 0, root[0], root[1]), false},

		"small letters":       {q, to(0x1234, "www.a.example", 1), true},
		"capitals":            {q, to(0x1234, "WWW.A.EXAMPLE", 1), true},
		"only ASCII has case": {kelvin, to(0x1234, "\u212b.example", 1), false},
		"not letters": {
			proxytest.Query(0x1234, "a[.example", 1), to(0x1234, "a{.example", 1), false,
		},

		"refused":                       {q, with(good, 3, 5), true},
		"refused, another name":         {q, with(to(0x1234, "b.example", 1), 3, 5), false},
		"bad format without question":   {q, bare(0, 1), true},
		"failure without question":      {q, bare(0, 2), true},
		"unknown kind without question": {q, bare(0, 4), true},
		"refused without question":      {q, bare(0, 5), true},
		"cut short without question":    {q, bare(2, 0), true},
		"success without question":      {q, bare(0, 0), false},
		"success without, to an update": {update, bare(5<<3, 0), true},

		"nothing":                  {q, nil, false},
		"half a header":            {q, good[:dnsHeader-1], false},
		"question missing":         {q, good[:dnsHeader], false},
		"question cut in the name": {q, good[:dnsHeader+6], false},
		"question cut in the type": {q, good[:class-2], false},
		"two questions":            {q, with(two, 2, 0x81), false},
		"a name that points":       {q, with(good, dnsHeader, 0xc0, 12), false},
		"a label of no kind":       {q, with(good, dnsHeader, 0x40), false},

		"no question asked, none back": {noQuestion, bare(0, 0), true},
		"no question asked, one back":  {noQuestion, good, false},
		"no question asked, a cut one": {noQuestion, good[:dnsHeader+3], false},
		"two asked, refused":           {two, bare(0, 1), true},
		"two asked, two back":          {two, with(two, 2, 0x81), true},
		"unreadable asked, came back":  {unreadable, with(unreadable, 2, 0x81, 1), true},
		"unreadable asked, another ID": {unreadable, with(unreadable, 0, 9, 9, 0x81, 1), false},
		"no query":                     {q[:5], good, false},
	} {
		if got := isAnswer(c.q, c.a); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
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
