package tvroute

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/legogit007/tv-router/golib/filter"
)

const (
	dnsA4 = "10.2.0.1"
	dnsB4 = "10.2.0.3"
	dnsA6 = "2001:db8:1::53"
)

// dnsLab is a router whose tunnel leads to DNS servers: say answers a lookup
// at a server, nil for silence. asked lists them as "server name".
type dnsLab struct {
	*Router
	tn *tunnel
	h  *hostCapture

	mu    sync.Mutex
	say   func(server string, q []byte) []byte
	asked []string
	other []pkt // what isn't a lookup
}

func newDNSLab(t *testing.T, conf string, servers ...string) *dnsLab {
	t.Helper()
	r, tn, h := fragLab(t, conf, 1420)
	l := &dnsLab{Router: r, tn: tn, h: h, say: func(_ string, q []byte) []byte { return dnsAnswer(q, 0) }}
	var addrs []netip.Addr
	for _, s := range servers {
		addrs = append(addrs, netip.MustParseAddr(s))
	}
	r.setDNS(tn, addrs)
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case b := <-tn.pipe.out:
				l.serve(slices.Clone(*b))
			case <-done:
				return
			}
		}
	})
	t.Cleanup(func() {
		tn.closeDNS()
		close(done)
		wg.Wait()
	})
	return l
}

func (l *dnsLab) serve(b []byte) {
	p, ok := parse(b)
	if !ok || l4Checksum(p) != binary.BigEndian.Uint16(b[p.l4ChecksumOffset():]) || p.src.String() != tunnelAddr(l.tn, p.v6) {
		panic("a bad packet went out")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if p.proto != protoUDP || p.dport != 53 || len(b) < p.l4+20 {
		l.other = append(l.other, p)
		return
	}
	q := b[p.l4+8:]
	name := "?"
	if qq, ok := filter.ParseQuery(q); ok {
		name = qq.Name
	}
	l.asked = append(l.asked, p.dst.String()+" "+name)
	if a := l.say(p.dst.String(), q); a != nil {
		go l.fromTunnel(l.tn, buildUDP(p.dst, p.src, 53, p.sport, a))
	}
}

func (l *dnsLab) servers() (s []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, a := range l.asked {
		s = append(s, strings.Fields(a)[0])
	}
	return s
}

func (l *dnsLab) sent(t *testing.T) pkt {
	t.Helper()
	for range 200 {
		l.mu.Lock()
		if n := len(l.other); n > 0 {
			p := l.other[0]
			l.other = l.other[1:]
			l.mu.Unlock()
			return p
		}
		l.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("nothing sent")
	return pkt{}
}

// dnsAnswer answers q with one address, or with a failure.
func dnsAnswer(q []byte, rcode byte) []byte {
	qq, ok := filter.ParseQuery(q)
	if !ok {
		return slices.Clone(q)
	}
	a := slices.Clone(q[:qq.End])
	a[2], a[3] = 0x81, 0x80|rcode
	if rcode == 0 {
		a[7] = 1
		a = append(a, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 7)
	}
	return a
}

// look sends a lookup and returns the answer's DNS message, nil after wait.
func (l *dnsLab) look(t *testing.T, sport uint16, name string, wait time.Duration) []byte {
	t.Helper()
	l.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, sport, 53, dnsQuery(name, filter.TypeA)))
	return l.answer(t, sport, wait)
}

func (l *dnsLab) answer(t *testing.T, sport uint16, wait time.Duration) []byte {
	t.Helper()
	for end := time.Now().Add(wait); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		got := l.h.take()
		if len(got) == 0 {
			continue
		}
		p, ok := parse(got[0])
		if !ok || len(got) != 1 || p.src != dnsV4 || p.dst != hostV4 || p.sport != 53 || p.dport != sport || l4Checksum(p) != binary.BigEndian.Uint16(p.b[p.l4+6:]) {
			t.Fatalf("%d answers, the first %x", len(got), got[0])
		}
		return p.b[p.l4+8:]
	}
	return nil
}

func TestDNSServerWithIPv6(t *testing.T) {
	t.Parallel()
	l := newDNSLab(t, "off", dnsA6)
	if a := l.look(t, 41000, "video.example.com", time.Second); a == nil || a[7] != 1 {
		t.Fatalf("answer %x", a)
	}
	if s := l.servers(); !slices.Equal(s, []string{dnsA6}) {
		t.Errorf("asked %v", s)
	}
}

func TestSilentDNSServerIsPassedOver(t *testing.T) {
	t.Parallel()
	l := newDNSLab(t, "off", dnsA4, dnsA6)
	l.say = func(server string, q []byte) []byte {
		if server == dnsA4 {
			return nil
		}
		return dnsAnswer(q, 0)
	}
	began := time.Now()
	if a := l.look(t, 41000, "a.example.com", 3*time.Second); a == nil {
		t.Fatal("no answer")
	}
	if d := time.Since(began); d < 900*time.Millisecond || d > 2*time.Second {
		t.Errorf("answered after %v, want about 1 s", d)
	}
	time.Sleep(dnsChecks*dnsNextAfter + 200*time.Millisecond) // it is found to be off
	if n := len(l.servers()); n > 5 {
		t.Errorf("%d questions sent", n)
	}
	if a := l.look(t, 41001, "b.example.com", 500*time.Millisecond); a == nil {
		t.Error("the next lookup waited for the silent server")
	}
	time.Sleep(50 * time.Millisecond)
	if n := len(l.h.take()); n != 0 {
		t.Errorf("%d answers too many", n)
	}
}

func TestFailingDNSServerIsPassedOverAtOnce(t *testing.T) {
	t.Parallel()
	l := newDNSLab(t, "off", dnsA4, dnsB4)
	l.say = func(server string, q []byte) []byte {
		if server == dnsA4 {
			return dnsAnswer(q, 5)
		}
		return dnsAnswer(q, 0)
	}
	if a := l.look(t, 41000, "a.example.com", 500*time.Millisecond); a == nil || a[3]&0xf != 0 {
		t.Fatalf("answer %x", a)
	}
	// If all fail, the app hears of it.
	l.say = func(_ string, q []byte) []byte { return dnsAnswer(q, 2) }
	if a := l.look(t, 41001, "b.example.com", 500*time.Millisecond); a == nil || a[3]&0xf != 2 {
		t.Fatalf("answer %x", a)
	}
}

// An app asks again when it hears nothing, with the same port and ID.
func TestRepeatedLookupIsSentAgain(t *testing.T) {
	t.Parallel()
	l := newDNSLab(t, "off", dnsA6)
	lost := true
	l.say = func(_ string, q []byte) []byte {
		if lost {
			lost = false
			return nil
		}
		return dnsAnswer(q, 0)
	}
	if a := l.look(t, 41000, "a.example.com", 200*time.Millisecond); a != nil {
		t.Fatal("answered")
	}
	if a := l.look(t, 41000, "a.example.com", time.Second); a == nil {
		t.Fatal("the repeat wasn't answered")
	}
}

func TestWrongDNSAnswersAreIgnored(t *testing.T) {
	t.Parallel()
	l := newDNSLab(t, "off", dnsA4, dnsB4)
	l.say = func(string, []byte) []byte { return nil }
	l.look(t, 41000, "a.example.com", 50*time.Millisecond)
	for _, a := range [][]byte{
		buildUDP(netip4(dnsA4), l.tn.addr4, 53, 41000, dnsAnswer(dnsQuery("b.example.com", filter.TypeA), 0)),     // another name
		buildUDP(netip4(dnsA4), l.tn.addr4, 53, 41001, dnsAnswer(dnsQuery("a.example.com", filter.TypeA), 0)),     // another port
		buildUDP(netip4(dnsB4), l.tn.addr4, 53, 41000, dnsAnswer(dnsQuery("a.example.com", filter.TypeA), 0)),     // not asked yet
		buildUDP(netip4("1.1.1.1"), l.tn.addr4, 53, 41000, dnsAnswer(dnsQuery("a.example.com", filter.TypeA), 0)), // no server of ours
	} {
		l.fromTunnel(l.tn, a)
	}
	if n := len(l.h.take()); n != 0 {
		t.Errorf("%d answers", n)
	}
}

// The filter works as with a single server.
func TestSeveralDNSServersAreFiltered(t *testing.T) {
	t.Parallel()
	l := newDNSLab(t, fullConf, dnsA4, dnsA6)
	if a := l.look(t, 41000, "x.ads.example.com", time.Second); a == nil || len(l.servers()) != 0 {
		t.Fatalf("answer %x, asked %v", a, l.servers())
	}
	l.say = func(_ string, q []byte) []byte { // an alias of a listed name
		a := dnsAnswer(q, 0)
		qq, _ := filter.ParseQuery(q)
		alias := []byte("\x07tracker\x07example\x00")
		return append(append(a[:qq.End], 0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, byte(len(alias))), alias...)
	}
	a := l.look(t, 41001, "cdn.example.com", time.Second)
	if resp, ok := filter.ParseResponse(a); !ok || len(resp.Addrs) != 1 || !resp.Addrs[0].IsUnspecified() {
		t.Errorf("answer %x", a)
	}
}

// Something else sent to port 53 goes through as it is.
func TestShortDNSPacketsPass(t *testing.T) {
	t.Parallel()
	l := newDNSLab(t, "off", dnsA6)
	l.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 41000, 53, []byte("x")))
	p := l.sent(t)
	if p.dst.String() != dnsA6 || p.sport != 41000 || string(p.b[p.l4+8:]) != "x" {
		t.Fatalf("sent %x", p.b)
	}
	l.fromTunnel(l.tn, buildUDP(p.dst, p.src, 53, 41000, []byte("y")))
	if a := l.answer(t, 41000, time.Second); string(a) != "y" {
		t.Errorf("answer %q", a)
	}
}

func TestDNSOverTCPWithIPv6Server(t *testing.T) {
	t.Parallel()
	l := newDNSLab(t, "off", dnsA6)
	l.fromApps(withMSS(t, false, HostIPv4, DNSIPv4, 41000, 53, tcpSYN, 1400))
	p := l.sent(t)
	if !p.v6 || p.dst.String() != dnsA6 || p.sport != 41000 || binary.BigEndian.Uint16(p.b[p.l4+26:]) != 1360 {
		t.Fatalf("sent %x", p.b)
	}
	l.fromTunnel(l.tn, withMSS(t, true, dnsA6, tunnelAddr(l.tn, true), 53, 41000, tcpSYN|tcpACK, 1400))
	got := l.h.take()
	if len(got) != 1 {
		t.Fatalf("%d packets to the app", len(got))
	}
	a, ok := parse(got[0])
	if !ok || a.src != dnsV4 || a.dst != hostV4 || l4Checksum(a) != binary.BigEndian.Uint16(a.b[a.l4+16:]) ||
		binary.BigEndian.Uint16(a.b[a.l4+26:]) != 1360 || onesSum(a.b[:20], 0) != 0xffff {
		t.Fatalf("to the app: %x", got[0])
	}
}

// The app's system repeats the packet that opens a connection when it hears
// nothing; that one goes to the next server.
func TestDNSOverTCPTriesTheNextServer(t *testing.T) {
	t.Parallel()
	l := newDNSLab(t, "off", dnsA4, dnsA6)
	syn := withMSS(t, false, HostIPv4, DNSIPv4, 41000, 53, tcpSYN, 1300)
	l.fromApps(slices.Clone(syn))
	if p := l.sent(t); p.dst.String() != dnsA4 {
		t.Fatalf("first to %v", p.dst)
	}
	// Refused: the app isn't told while there is another server.
	l.fromTunnel(l.tn, withMSS(t, false, dnsA4, tunnelAddr(l.tn, false), 53, 41000, tcpRST|tcpACK, 0))
	if n := len(l.h.take()); n != 0 {
		t.Fatal("the app was told")
	}
	l.fromApps(slices.Clone(syn))
	if p := l.sent(t); p.dst.String() != dnsA6 {
		t.Fatalf("then to %v", p.dst)
	}
	// Too late, from the first one.
	l.fromTunnel(l.tn, withMSS(t, false, dnsA4, tunnelAddr(l.tn, false), 53, 41000, tcpSYN|tcpACK, 1300))
	if n := len(l.h.take()); n != 0 {
		t.Fatal("a server that was given up got through")
	}
	l.fromTunnel(l.tn, withMSS(t, true, dnsA6, tunnelAddr(l.tn, true), 53, 41000, tcpSYN|tcpACK, 1300))
	if n := len(l.h.take()); n != 1 {
		t.Fatal("no answer")
	}
	// Open now, so it stays there.
	l.fromApps(slices.Clone(syn))
	if p := l.sent(t); p.dst.String() != dnsA6 {
		t.Fatalf("an open connection moved to %v", p.dst)
	}
	l.fromTunnel(l.tn, withMSS(t, true, dnsA6, tunnelAddr(l.tn, true), 53, 41000, tcpRST|tcpACK, 0))
	if n := len(l.h.take()); n != 1 {
		t.Fatal("the end of the connection didn't reach the app")
	}
}

// With no DNS server that the tunnel reaches, lookups fail at once.
func TestNoDNSServerIsRefused(t *testing.T) {
	r, tn, h := fragLab(t, "off", 1420)
	r.setDNS(tn, nil)
	r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 41000, 53, dnsQuery("a.example.com", filter.TypeA)))
	r.fromApps(withMSS(t, false, HostIPv4, DNSIPv4, 41000, 53, tcpSYN, 1300))
	got := h.take()
	if len(got) != 2 || got[0][9] != protoICMP || got[0][20] != icmpUnreachable || got[0][21] != icmpPortClosed || got[1][33]&tcpRST == 0 {
		t.Errorf("%d answers: %x", len(got), got)
	}
	if n := len(drain(tn)); n != 0 {
		t.Errorf("%d packets sent", n)
	}
}
