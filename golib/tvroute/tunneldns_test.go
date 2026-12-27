package tvroute

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/legogit007/tv-router/golib/filter"
	"golang.zx2c4.com/wireguard/tun"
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

// waits reports whether a question from port to the server is unanswered.
func (l *dnsLab) waits(port uint16, server int) bool {
	d := l.tn.names
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, ws := range d.asked {
		if k.port == port && slices.ContainsFunc(ws, func(w *dnsWaiter) bool { return w.server == server }) {
			return true
		}
	}
	return false
}

// begin sends a lookup, and returns when its answer may come.
func (l *dnsLab) begin(t *testing.T, port uint16, q []byte) {
	t.Helper()
	l.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, port, 53, q))
	waitFor(t, "the lookup", &lineLog{}, func() bool { return l.waits(port, 0) })
}

// The lookup goes on, and the server hasn't been heard from.
func TestWrongDNSAnswersAreIgnored(t *testing.T) {
	t.Parallel()
	l := newDNSLab(t, "off", dnsA4, dnsB4)
	l.say = func(string, []byte) []byte { return nil }
	q := dnsQuery("a.example.com", filter.TypeA)
	l.begin(t, 41000, q)
	wrong := map[string][]byte{
		"another port":       buildUDP(netip4(dnsA4), l.tn.addr4, 53, 41001, dnsAnswer(q, 0)),
		"no server of ours":  buildUDP(netip4("1.1.1.1"), l.tn.addr4, 53, 41000, dnsAnswer(q, 0)),
		"short, from others": buildUDP(netip4("1.1.1.1"), l.tn.addr4, 53, 41000, []byte("x")),
	}
	for name, a := range notAnswers(q) {
		wrong[name] = buildUDP(netip4(dnsA4), l.tn.addr4, 53, 41000, a)
	}
	ignored := func(name string, p []byte) {
		l.fromTunnel(l.tn, p)
		if got := l.h.take(); len(got) != 0 {
			t.Errorf("%s: the app got %x", name, got)
		}
		if !l.waits(41000, 0) {
			t.Errorf("%s: taken", name)
			l.begin(t, 41000, q)
		}
	}
	// First, as the second server is asked before long.
	ignored("not asked yet", buildUDP(netip4(dnsB4), l.tn.addr4, 53, 41000, dnsAnswer(q, 0)))
	for name, p := range wrong {
		ignored(name, p)
	}
	if l.tn.names.heardSince(0, time.Time{}) {
		t.Error("the server counts as heard")
	}
	l.fromTunnel(l.tn, buildUDP(netip4(dnsA4), l.tn.addr4, 53, 41000, dnsAnswer(q, 0)))
	if a := l.answer(t, 41000, longWait); !slices.Equal(a, dnsAnswer(q, 0)) {
		t.Errorf("then the answer: %x", a)
	}
}

// Whoever saw an app's lookup can't tell the ID of a check that repeats it.
func TestDNSCheckHasItsOwnID(t *testing.T) {
	t.Parallel()
	l := newDNSLab(t, "off", dnsA4, dnsB4)
	asked := make(chan []byte, 10)
	l.say = func(_ string, q []byte) []byte { asked <- slices.Clone(q); return nil }
	app := dnsQuery("a.example.com", filter.TypeA)
	d := l.tn.names
	d.answered(0, app, dnsAnswer(app, 0)) // so it is what the check asks
	d.suspect(0, 1, nil, time.Now())
	var ids []uint16
	for range dnsChecks {
		q := <-asked
		if !slices.Equal(q[2:], app[2:]) {
			t.Errorf("asked %x", q)
		}
		ids = append(ids, binary.BigEndian.Uint16(q))
	}
	if len(slices.Compact(slices.Clone(ids))) == 1 { // by chance once in 2^32
		t.Errorf("every check has the ID %#x", ids[0])
	}
	if known := *d.heard[0].known.Load(); !slices.Equal(known, dnsQuery("a.example.com", filter.TypeA)) {
		t.Errorf("the known question is now %x", known)
	}
}

// Nor do they keep a server that is off in its place.
func TestWrongAnswersDoNotShowThatADNSServerWorks(t *testing.T) {
	t.Parallel()
	l := newDNSLab(t, "off", dnsA4, dnsB4)
	l.say = func(server string, q []byte) []byte {
		if server == dnsA4 {
			return changed(dnsAnswer(q, 0), len(q)-1, 3) // another class
		}
		return dnsAnswer(q, 0)
	}
	if a := l.look(t, 41000, "a.example.com", longWait); a == nil || a[len(dnsQuery("a.example.com", 1))-1] != 1 {
		t.Fatalf("answer %x", a)
	}
	waitFor(t, "the first server to lose its place", &lineLog{}, func() bool { return l.tn.names.first() == 1 })
}

// Answers that come without the question, or not quite as it was asked.
func TestLooseDNSAnswersAreTaken(t *testing.T) {
	t.Parallel()
	q := dnsQuery("a.example.com", filter.TypeA)
	two, pointing := twoQuestions(), slices.Concat(q[:dnsHeader], []byte{1, 'a', 0xc0, 4, 0, 1, 0, 1})
	update, response := changed(q, 2, 5<<3), changed(q, 2, 0x81)
	type exchange struct{ q, a []byte }
	cases := map[string]exchange{
		"capitals":              {dnsQuery("A.exAMple.com", filter.TypeA), dnsAnswer(q, 0)},
		"update":                {update, []byte{q[0], q[1], 0x80 | 5<<3, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
		"two questions":         {two, changed(two, 2, 0x81)},
		"two questions refused": {two, filter.FormatError(two)},
		"a name that points":    {pointing, slices.Concat(changed(q[:dnsHeader], 2, 0x81), []byte{1, 'a', 0, 0, 1, 0, 1})},
		"no query":              {response, q},
	}
	for name, a := range bareAnswers(q) {
		cases[name] = exchange{q, a}
	}
	l := newDNSLab(t, "off", dnsA4, dnsB4)
	port := uint16(41000)
	for name, c := range cases {
		l.mu.Lock()
		l.say = func(string, []byte) []byte { return c.a }
		l.mu.Unlock()
		port++
		l.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, port, 53, c.q))
		if a := l.answer(t, port, longWait); !slices.Equal(a, c.a) {
			t.Errorf("%s: answer %x, want %x", name, a, c.a)
		}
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

// An app that sent something else gets what comes back, whatever it is, also
// while it waits for a lookup.
func TestShortDNSPacketsPassToWhoeverSentNoQuery(t *testing.T) {
	t.Parallel()
	l := newDNSLab(t, "off", dnsA4, dnsB4)
	l.say = func(string, []byte) []byte { return nil }
	q := dnsQuery("a.example.com", filter.TypeA)
	for i, m := range [][]byte{[]byte("x"), changed(q, 2, 0x80)} {
		port := uint16(41000 + i)
		l.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, port, 53, m))
		l.begin(t, port, q)
		l.fromTunnel(l.tn, buildUDP(netip4(dnsA4), l.tn.addr4, 53, port, []byte("y")))
		if a := l.answer(t, port, longWait); string(a) != "y" {
			t.Errorf("after %x: answer %q", m, a)
		}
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

func TestTwoQuestionsWithTheSameID(t *testing.T) {
	for _, servers := range [][]string{{dnsA4}, {dnsA4, dnsB4}} {
		l := newDNSLab(t, "off", servers...)
		l.say = func(_ string, q []byte) []byte { time.Sleep(20 * time.Millisecond); return dnsAnswer(q, 0) }
		for _, n := range []string{"a.example.com", "b.example.com"} {
			l.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 41000, 53, dnsQuery(n, filter.TypeA)))
		}
		time.Sleep(500 * time.Millisecond)
		got := l.h.take()
		if len(got) != 2 {
			t.Errorf("%d servers: %d answers to 2 questions", len(servers), len(got))
		}
	}
}

// Repeats before the next server's turn join the lookup that is under way.
func TestRepeatsDoNotKeepTheNextServerWaiting(t *testing.T) {
	l := newDNSLab(t, "off", dnsA4, dnsB4)
	l.say = func(s string, q []byte) []byte {
		if s == dnsA4 {
			return nil
		}
		return dnsAnswer(q, 0)
	}
	for range 7 {
		if a := l.look(t, 41000, "a.example.com", 900*time.Millisecond); a != nil {
			return
		}
	}
	t.Errorf("no answer in 6.3 s; asked %v", l.servers())
}

// A connection from before the tunnel was replaced: the new server resets it.
func TestDNSResetOfAnOlderConnectionReachesTheApp(t *testing.T) {
	for _, s := range [][]string{{dnsA6}, {dnsA4, dnsB4}} {
		l := newDNSLab(t, "off", s...)
		l.fromApps(buildPacket(t, false, protoTCP, HostIPv4, DNSIPv4, 41000, 53, []byte("data")))
		p := l.sent(t)
		l.fromTunnel(l.tn, withMSS(t, p.v6, p.dst.String(), p.src.String(), 53, 41000, tcpRST, 0))
		if n := len(l.h.take()); n != 1 {
			t.Errorf("%v: the app isn't told that its connection is gone", s)
		}
	}
}

func TestOneAppCannotTakeAllLookups(t *testing.T) {
	l := newDNSLab(t, "off", dnsA4, dnsB4)
	l.say = func(_ string, q []byte) []byte {
		if qq, _ := filter.ParseQuery(q); qq.Name == "other.example.com" {
			return dnsAnswer(q, 0)
		}
		return nil
	}
	for i := range tunnelLookups {
		q := dnsQuery(fmt.Sprintf("n%d.example.com", i), filter.TypeA)
		q[0], q[1] = byte(i>>8), byte(i)
		l.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 41000, 53, q))
	}
	if a := l.look(t, 41001, "other.example.com", 2*time.Second); a == nil {
		t.Error("the other app got no answer")
	}
}

func TestDNSAnswerIsNotForTheNextApp(t *testing.T) {
	l := newDNSLab(t, "off", dnsA4, dnsB4)
	l.say = func(string, []byte) []byte { return nil }
	l.look(t, 41000, "a.example.com", 20*time.Millisecond)
	k := flowKey{protoUDP, 41000, dnsV4, 53}
	l.Router.mu.Lock()
	old := l.flows[k]
	l.flows[k] = &flow{t: l.tn, uid: 10002, dnsRedir: true, dns: true, st: old.st}
	l.Router.mu.Unlock()
	l.fromTunnel(l.tn, buildUDP(netip4(dnsA4), l.tn.addr4, 53, 41000, dnsAnswer(dnsQuery("a.example.com", filter.TypeA), 0)))
	if a := l.answer(t, 41000, 200*time.Millisecond); a != nil {
		t.Error("got another app's answer")
	}
}

// A panic while an answer is delivered costs that answer, not the VPN.
func TestPanicInALookupIsContained(t *testing.T) {
	const child = "TVROUTE_PANIC_CHILD"
	if os.Getenv(child) != "" {
		l := newDNSLab(t, "off", dnsA4, dnsB4)
		l.host = panicHost{}
		l.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 41000, 53, dnsQuery("a.example.com", filter.TypeA)))
		time.Sleep(200 * time.Millisecond)
		return
	}
	c := exec.Command(os.Args[0], "-test.run=TestPanicInALookupIsContained$") // #nosec G204 -- this test
	c.Env = append(os.Environ(), child+"=1")
	if out, err := c.CombinedOutput(); err != nil {
		t.Errorf("the program ended: %v %.200s", err, out)
	}
}

type panicHost struct{ tun.Device }

func (panicHost) Write([][]byte, int) (int, error) { panic("host") }

func TestPanicInAskIsAFailure(t *testing.T) {
	var got int
	err := dnsTry[int]{
		ask: func(_ context.Context, i int) (int, error) {
			if i == 0 {
				panic("ask")
			}
			return 7, nil
		},
		worth: func(int) dnsWorth { return dnsSettles }, give: func(v int) { got = v }, drop: func(int) {}, silent: func(int, int) {},
	}.run(t.Context(), newDNSServers([]netip.Addr{netip4(dnsA4), netip4(dnsB4)}))
	if err != nil || got != 7 {
		t.Errorf("%d, %v", got, err)
	}
}

// AllowedIPs with private or NAT64 addresses alone: names there resolve, and
// only an answer that the tunnel can't reach is emptied.
func TestAAAAWithPartialIPv6(t *testing.T) {
	r, tn, h := fragLab(t, "off", 1420)
	tn.cfg.Peers[0].AllowedIPs = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("fd00::/8"), netip.MustParsePrefix("64:ff9b::/96")}
	for i, c := range []struct {
		addr string
		kept bool
	}{{"fd00::9", true}, {"64:ff9b::101:101", true}, {"2606:4700::1111", false}} {
		port := uint16(41000 + i)
		q := dnsQuery("nas.example.com", filter.TypeAAAA)
		r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, port, 53, q))
		if len(h.take()) != 0 || len(drain(tn)) != 1 {
			t.Fatalf("%s: the lookup wasn't sent on", c.addr)
		}
		a := slices.Clone(q)
		a[2], a[3], a[7] = 0x81, 0x80, 1
		a = append(a, 0xc0, 12, 0, filter.TypeAAAA, 0, 1, 0, 0, 0, 60, 0, 16)
		a = append(a, netip6(c.addr).AsSlice()...)
		r.fromTunnel(tn, buildPacket(t, false, protoUDP, "10.2.0.1", tunnelAddr(tn, false), 53, port, a))
		got := h.take()
		if len(got) != 1 {
			t.Fatalf("%s: %d answers", c.addr, len(got))
		}
		resp, ok := filter.ParseResponse(got[0][28:])
		if !ok || (len(resp.Addrs) == 1) != c.kept {
			t.Errorf("%s: %+v", c.addr, resp)
		}
	}
}

// reactHost is an app that asks again as soon as it has the answer.
type reactHost struct {
	*hostCapture
	n     atomic.Int32
	again func()
}

func (h *reactHost) Write(b [][]byte, off int) (int, error) {
	if h.n.Add(1) == 1 {
		h.again()
	}
	return len(b), nil
}

func TestRepeatRightAfterAnAnswerIsAnswered(t *testing.T) {
	for _, rcode := range []byte{0, 2} {
		l := newDNSLab(t, "off", dnsA4, dnsB4)
		l.say = func(_ string, q []byte) []byte { return dnsAnswer(q, rcode) }
		q := buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 41000, 53, dnsQuery("a.example.com", filter.TypeA))
		h := &reactHost{hostCapture: &hostCapture{}, again: func() { l.fromApps(slices.Clone(q)) }}
		l.host = h
		l.fromApps(slices.Clone(q))
		waitFor(t, "the second answer", &lineLog{}, func() bool { return h.n.Load() == 2 })
	}
}

func TestQuestionsWithOtherBytesDiffer(t *testing.T) {
	a, b := questionOf(dnsQuery("\xf0.example.com", filter.TypeA)), questionOf(dnsQuery("\xf1.example.com", filter.TypeA))
	if a == b {
		t.Errorf("two questions, one key %q", a)
	}
}
