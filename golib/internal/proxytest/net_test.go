package proxytest

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

// A port can get a late packet meant for whoever had it before.
func TestDNSIgnoresWhatIsNoQuery(t *testing.T) {
	n := NewNet(t, "")
	c, err := net.Dial("udp", n.dns.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	q := Query(7, "example.com", 1)
	for _, b := range [][]byte{[]byte("x"), q} {
		if _, err := c.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	b := make([]byte, 512)
	size, err := c.Read(b)
	if want := AnswerA(q, netip.MustParseAddr("203.0.113.80")); err != nil || string(b[:size]) != string(want) {
		t.Errorf("answered %x, %v", b[:size], err)
	}
	if got := n.Queries(); len(got) != 1 {
		t.Errorf("counted %q", got)
	}
}
