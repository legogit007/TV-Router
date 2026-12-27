package tvroute

import (
	"bytes"
	"context"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/legogit007/tv-router/golib/filter"
)

const (
	rcodeOK       = 0
	rcodeServFail = 2
	rcodeNXDomain = 3
	rcodeRefused  = 5
)

// dnsStub answers every lookup with rcode, delay after it arrived.
func dnsStub(t *testing.T, rcode byte, delay time.Duration) string {
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := c.ReadFrom(b)
			if err != nil {
				return
			}
			a := append([]byte(nil), b[:n]...)
			a[2] |= 0x80
			a[3] = rcode
			time.AfterFunc(delay, func() { _, _ = c.WriteTo(a, from) })
		}
	}()
	return c.LocalAddr().String()
}

// dnsQuestion asks for the address of a name of one letter.
func dnsQuestion(id, letter byte) []byte {
	return []byte{0, id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, letter, 0, 0, 1, 0, 1}
}

// twoDNSDial returns a function that connects an app to the VPN's DNS address,
// through a direct exit whose network has two DNS servers.
func twoDNSDial(t *testing.T, first, second string) func() net.Conn {
	lab := &directLab{to: map[string]string{"udp 203.0.113.53:53": first, "udp 203.0.113.54:53": second}}
	r := NewRouter(nil, ownerAll(10001))
	t.Cleanup(r.Stop)
	if err := r.setDirect([]netip.Addr{netip4("203.0.113.53"), netip4("203.0.113.54")}, false, labOpts(lab)); err != nil {
		t.Fatal(err)
	}
	if err := r.SetUidMap("10001=" + DirectExit); err != nil {
		t.Fatal(err)
	}
	apps := startRouter(t, r)
	return func() net.Conn {
		t.Helper()
		c, err := apps.DialUDP(nil, &net.UDPAddr{IP: net.ParseIP(DNSIPv4), Port: 53})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
}

func twoDNSConn(t *testing.T, first, second string) net.Conn {
	c := twoDNSDial(t, first, second)()
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// twoDNSNames returns a function that looks a name of one letter up, each time
// from a new socket, and gives the answer's code and how long it took.
func twoDNSNames(t *testing.T, first, second string) func(letter byte) (byte, time.Duration) {
	dial := twoDNSDial(t, first, second)
	return func(letter byte) (byte, time.Duration) {
		t.Helper()
		c := dial()
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(9 * time.Second))
		began := time.Now()
		if _, err := c.Write(dnsQuestion(7, letter)); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 100)
		if n, err := c.Read(b); err != nil || n < 12 {
			t.Fatalf("%d bytes, %v", n, err)
		}
		return b[3] & 0xf, time.Since(began)
	}
}

func twoDNS(t *testing.T, first, second string) func() (byte, time.Duration) {
	look := twoDNSNames(t, first, second)
	return func() (byte, time.Duration) {
		t.Helper()
		return look('a')
	}
}

// The first server is only slow. A second one that refuses, fails or doesn't
// know the name must not speak for it, nor be asked first from then on.
func TestSlowFirstDNSServerIsStillHeard(t *testing.T) {
	for name, rcode := range map[string]byte{"refuses": rcodeRefused, "fails": rcodeServFail, "no such name": rcodeNXDomain} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			look := twoDNS(t, dnsStub(t, rcodeOK, 1500*time.Millisecond), dnsStub(t, rcode, 0))
			for i := range 2 {
				if got, _ := look(); got != rcodeOK {
					t.Errorf("lookup %d: code %d from the second server", i, got)
				}
			}
		})
	}
}

// The second server's good answer is used at once, but the first, which did
// answer in the end, keeps its place.
func TestSlowFirstDNSServerKeepsItsPlace(t *testing.T) {
	t.Parallel()
	look := twoDNS(t, dnsStub(t, rcodeOK, 1500*time.Millisecond), dnsStub(t, rcodeOK, 0))
	look()
	time.Sleep(time.Second) // the first has answered by now
	if _, took := look(); took < dnsNextAfter/2 {
		t.Errorf("answered after %v: the second server is asked first", took)
	}
}

// A first server that says it failed is passed over at once.
func TestFailingFirstDNSServerIsPassedOver(t *testing.T) {
	t.Parallel()
	look := twoDNS(t, dnsStub(t, rcodeServFail, 0), dnsStub(t, rcodeOK, 0))
	if got, took := look(); got != rcodeOK || took > dnsNextAfter {
		t.Errorf("code %d after %v", got, took)
	}
}

// With the first server off, a name the second doesn't know, and one it
// refuses, are still answered.
func TestSecondDNSServersNoIsPassedOn(t *testing.T) {
	for name, rcode := range map[string]byte{"refuses": rcodeRefused, "no such name": rcodeNXDomain} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got, _ := twoDNS(t, silentPeer(t), dnsStub(t, rcode, 0))(); got != rcode {
				t.Errorf("code %d, want %d", got, rcode)
			}
		})
	}
}

// dnsOdd is a server at home: it answers names that start with h, and leaves
// other lookups unanswered, as when a site's own servers are broken. The first
// lose lookups get lost on the way.
func dnsOdd(t *testing.T, lose int) string {
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := c.ReadFrom(b)
			if err != nil {
				return
			}
			if lose > 0 {
				lose--
				continue
			}
			if b[13] != 'h' {
				continue
			}
			b[2] |= 0x80
			_, _ = c.WriteTo(b[:n], from)
		}
	}()
	return c.LocalAddr().String()
}

// One lost packet doesn't make the first server a dead one.
func TestLostLookupKeepsTheFirstDNSServer(t *testing.T) {
	t.Parallel()
	look := twoDNSNames(t, dnsOdd(t, 1), dnsStub(t, rcodeNXDomain, 0))
	look('h')
	time.Sleep(dnsGiveUp)
	if got, _ := look('h'); got != rcodeOK {
		t.Errorf("code %d: the second server is asked first", got)
	}
}

// Nor does one name it can't look up, when it answered another before.
func TestBrokenNameKeepsTheFirstDNSServer(t *testing.T) {
	t.Parallel()
	look := twoDNSNames(t, dnsOdd(t, 0), dnsStub(t, rcodeOK, 0))
	look('h')
	look('x')
	time.Sleep(dnsGiveUp)
	if _, took := look('x'); took < dnsNextAfter/2 {
		t.Errorf("answered after %v: the second server is asked first", took)
	}
}

// With the first server off, more lookups at once than there are slots are all
// answered when the second server is asked, not when the first is given up.
func TestAnsweredLookupsLeaveTheirSlots(t *testing.T) {
	t.Parallel()
	c := twoDNSConn(t, silentPeer(t), dnsStub(t, rcodeOK, 0))
	const lookups = dnsAtOnce + 4
	for i := range lookups {
		if _, err := c.Write(dnsQuestion(byte(i), 'a')); err != nil {
			t.Fatal(err)
		}
	}
	_ = c.SetReadDeadline(time.Now().Add(2*dnsNextAfter + dnsNextAfter/2))
	b := make([]byte, 100)
	for i := range lookups {
		if _, err := c.Read(b); err != nil {
			t.Fatalf("%d of %d answered: %v", i, lookups, err)
		}
	}
}

// The first server fails and the second is off: the app soon hears that.
func TestFailureDoesNotWaitForADeadDNSServer(t *testing.T) {
	t.Parallel()
	got, took := twoDNS(t, dnsStub(t, rcodeServFail, 0), silentPeer(t))()
	if got != rcodeServFail || took > 2*dnsNextAfter {
		t.Errorf("code %d after %v", got, took)
	}
}

// At boot the TV has no network yet. The exit runs already, and takes the
// network's DNS servers when it has them.
func TestDirectExitWaitsForDNSServers(t *testing.T) {
	home := dnsStub(t, rcodeOK, 0)
	lab := &directLab{to: map[string]string{"udp 203.0.113.53:53": home}}
	r := NewRouter(nil, ownerAll(10001))
	t.Cleanup(r.Stop)
	if err := r.setDirect(nil, false, labOpts(lab)); err != nil {
		t.Fatal(err)
	}
	if err := r.SetUidMap("10001=" + DirectExit); err != nil {
		t.Fatal(err)
	}
	apps := startRouter(t, r)
	ask := func(wait time.Duration) error {
		c, err := apps.DialUDP(nil, &net.UDPAddr{IP: net.ParseIP(DNSIPv4), Port: 53})
		if err != nil {
			return err
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(wait))
		if _, err := c.Write(dnsQuestion(7, 'a')); err != nil {
			return err
		}
		_, err = c.Read(make([]byte, 100))
		return err
	}
	if err := ask(300 * time.Millisecond); err == nil {
		t.Error("a lookup was answered without a DNS server")
	}
	// Over TCP the app is told at once.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if c, err := apps.DialContext(ctx, "tcp", net.JoinHostPort(DNSIPv4, "53")); err == nil {
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
			t.Errorf("DNS over TCP without a server: %v, want it closed", err)
		}
		_ = c.Close()
	} else if ctx.Err() != nil {
		t.Errorf("DNS over TCP without a server: %v, want it refused at once", err)
	}
	if err := r.setDirect([]netip.Addr{netip4("203.0.113.53")}, false, labOpts(lab)); err != nil {
		t.Fatal(err)
	}
	if err := ask(3 * time.Second); err != nil {
		t.Errorf("after the network arrived: %v", err)
	}
}

// dnsSays is a server that sends what say makes of each packet, in order.
func dnsSays(t *testing.T, say func(q []byte) [][]byte) string {
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := c.ReadFrom(b)
			if err != nil {
				return
			}
			for _, a := range say(bytes.Clone(b[:n])) {
				_, _ = c.WriteTo(a, from)
			}
		}
	}()
	return c.LocalAddr().String()
}

// changed is a copy of b with other bytes from at on.
func changed(b []byte, at int, v ...byte) []byte {
	b = bytes.Clone(b)
	copy(b[at:], v)
	return b
}

// notAnswers are DNS messages that don't answer q, which has one question.
func notAnswers(q []byte) map[string][]byte {
	good := dnsAnswer(q, 0)
	qq, _ := filter.ParseQuery(q)
	return map[string][]byte{
		"another ID":            changed(good, 0, q[0]^1),
		"not a response":        changed(good, 2, 1),
		"the query itself":      q,
		"another name":          changed(good, dnsHeader+1, 'z'),
		"another type":          changed(good, qq.End-3, filter.TypeAAAA),
		"another class":         changed(good, qq.End-1, 3),
		"no question":           {q[0], q[1], 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0},
		"question missing":      good[:dnsHeader],
		"question cut short":    good[:qq.End-2],
		"an error, wrong name":  changed(dnsAnswer(q, rcodeServFail), dnsHeader+1, 'z'),
		"a name that points":    changed(good, dnsHeader, 0xc0, dnsHeader),
		"more than one of them": changed(good, 5, 2),
		"nothing":               {},
		"a single byte":         {'x'},
	}
}

// bareAnswers come without the question, as some servers send them.
func bareAnswers(q []byte) map[string][]byte {
	bare := func(flags, rcode byte) []byte { return []byte{q[0], q[1], flags, rcode, 0, 0, 0, 0, 0, 0, 0, 0} }
	return map[string][]byte{
		"bad format": bare(0x81, 1), "failed": bare(0x81, rcodeServFail), "refused": bare(0x81, rcodeRefused),
		"cut short": bare(0x83, 0),
	}
}

// longWait is for what comes at once unless it is lost: a slow machine passes.
const longWait = 15 * time.Second

// What isn't an answer to the lookup reaches no app and ends no lookup.
func TestDirectLookupWaitsForItsAnswer(t *testing.T) {
	for name := range notAnswers(dnsQuestion(7, 'a')) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := twoDNSConn(t, dnsSays(t, func(q []byte) [][]byte {
				return [][]byte{notAnswers(q)[name], dnsAnswer(q, 0)}
			}), silentPeer(t))
			q := dnsQuestion(7, 'a')
			if _, err := c.Write(q); err != nil {
				t.Fatal(err)
			}
			_ = c.SetReadDeadline(time.Now().Add(longWait))
			b := make([]byte, 200)
			if n, err := c.Read(b); err != nil || !bytes.Equal(b[:n], dnsAnswer(q, 0)) {
				t.Errorf("answer %x, %v", b[:n], err)
			}
		})
	}
}

// A first server from which nothing but that comes is as good as off.
func TestWrongAnswersDoNotShowThatADirectDNSServerWorks(t *testing.T) {
	t.Parallel()
	look := twoDNSNames(t, dnsSays(t, func(q []byte) [][]byte {
		return slices.Collect(maps.Values(notAnswers(q)))
	}), dnsStub(t, rcodeNXDomain, 0))
	if got, took := look('a'); got != rcodeNXDomain || took < dnsNextAfter-dnsNextAfter/10 {
		t.Errorf("code %d after %v", got, took)
	}
	for range 10 { // until it is found to be off
		if _, took := look('b'); took < dnsNextAfter {
			return
		}
	}
	t.Error("the first server is still asked first")
}

// The check of a silent server goes on listening too.
func TestDNSCheckWaitsForItsAnswer(t *testing.T) {
	for name, right := range map[string]bool{"wrong ones only": false, "the right one last": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			asked := make(chan struct{}, 10)
			home := dnsSays(t, func(q []byte) [][]byte {
				asked <- struct{}{}
				out := slices.Collect(maps.Values(notAnswers(q)))
				if right {
					out = append(out, dnsAnswer(q, 0))
				}
				return out
			})
			d, s := oneDirectDNS(t, home)
			began := time.Now()
			if got := d.dnsAnswers(s, 0, dnsQuestion(7, 'a'), 2, began); got != right {
				t.Errorf("answers: %v", got)
			}
			if got := s.heardSince(0, began); got != right {
				t.Errorf("heard: %v", got)
			}
			tries := 2
			if right {
				tries = 1
			}
			if len(asked) != tries {
				t.Errorf("asked %d times", len(asked))
			}
		})
	}
}

func TestDirectAnswersWithoutQuestion(t *testing.T) {
	for name := range bareAnswers(dnsQuestion(7, 'a')) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := twoDNSConn(t, dnsSays(t, func(q []byte) [][]byte { return [][]byte{bareAnswers(q)[name]} }), silentPeer(t))
			q := dnsQuestion(7, 'a')
			if _, err := c.Write(q); err != nil {
				t.Fatal(err)
			}
			_ = c.SetReadDeadline(time.Now().Add(longWait))
			b := make([]byte, 100)
			if n, err := c.Read(b); err != nil || !bytes.Equal(b[:n], bareAnswers(q)[name]) {
				t.Errorf("answer %x, %v", b[:n], err)
			}
		})
	}
}

// What an app sends there that isn't a DNS query has nothing to match an
// answer with: the first one is passed on.
func TestDirectPacketsThatAreNoQueries(t *testing.T) {
	for name, m := range map[string][]byte{"short": []byte("x"), "a response": changed(dnsQuestion(7, 'a'), 2, 0x80)} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := twoDNSConn(t, dnsSays(t, func([]byte) [][]byte { return [][]byte{{'y'}} }), silentPeer(t))
			if _, err := c.Write(m); err != nil {
				t.Fatal(err)
			}
			_ = c.SetReadDeadline(time.Now().Add(longWait))
			b := make([]byte, 100)
			if n, err := c.Read(b); err != nil || string(b[:n]) != "y" {
				t.Errorf("answer %q, %v", b[:n], err)
			}
		})
	}
}

// Nothing listens at the first server: the next one is asked at once.
func TestClosedFirstDNSServerIsPassedOverAtOnce(t *testing.T) {
	t.Parallel()
	// Connected to a port of its own choice, this one is closed to all others,
	// and no other test can get it meanwhile.
	closed, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closed.Close() }()
	if got, took := twoDNS(t, closed.LocalAddr().String(), dnsStub(t, rcodeOK, 0))(); got != rcodeOK || took >= dnsNextAfter {
		t.Errorf("code %d after %v", got, took)
	}
}

// oneDirectDNS is a direct exit whose network has one DNS server.
func oneDirectDNS(t *testing.T, server string) (*directNet, *dnsServers) {
	t.Helper()
	r := NewRouter(nil, ownerAll(10001))
	t.Cleanup(r.Stop)
	lab := &directLab{to: map[string]string{"udp 203.0.113.53:53": server}}
	if err := r.setDirect([]netip.Addr{netip4("203.0.113.53")}, false, labOpts(lab)); err != nil {
		t.Fatal(err)
	}
	d := r.tuns[DirectExit].direct
	return d, d.dns.Load()
}

// Whoever saw an app's lookup can't tell the ID of a check that repeats it.
func TestDirectDNSCheckHasItsOwnID(t *testing.T) {
	t.Parallel()
	asked := make(chan []byte, 10)
	d, s := oneDirectDNS(t, dnsSays(t, func(q []byte) [][]byte {
		asked <- q
		return [][]byte{dnsAnswer(q, 0)}
	}))
	app := dnsQuestion(7, 'a')
	var ids [][]byte
	for range 4 {
		if !d.dnsAnswers(s, 0, app, 1, time.Now()) {
			t.Fatal("no answer")
		}
		q := <-asked
		if !bytes.Equal(q[2:], app[2:]) {
			t.Errorf("asked %x", q)
		}
		ids = append(ids, q[:2])
	}
	if same := slices.CompactFunc(slices.Clone(ids), bytes.Equal); len(same) == 1 { // by chance once in 2^48
		t.Errorf("every check has the ID %x", same[0])
	}
	if known := *s.heard[0].known.Load(); !bytes.Equal(app, dnsQuestion(7, 'a')) || !bytes.Equal(known, app) {
		t.Errorf("the app's question is now %x, the known one %x", app, known)
	}
}

func TestDirectDNSCheckLeavesOtherPacketsAlone(t *testing.T) {
	t.Parallel()
	asked := make(chan []byte, 10)
	d, s := oneDirectDNS(t, dnsSays(t, func(q []byte) [][]byte { asked <- q; return [][]byte{{'y'}} }))
	for _, m := range [][]byte{[]byte("x"), changed(dnsQuestion(7, 'a'), 2, 0x80)} {
		if !d.dnsAnswers(s, 0, m, 1, time.Now()) {
			t.Fatal("no answer")
		}
		if q := <-asked; !bytes.Equal(q, m) {
			t.Errorf("sent %x for %x", q, m)
		}
	}
}

// An answer to the check's first packet counts when the second is out.
func TestDirectDNSCheckHearsALateAnswer(t *testing.T) {
	t.Parallel()
	d, s := oneDirectDNS(t, dnsStub(t, rcodeOK, dnsNextAfter+dnsNextAfter/2))
	if !d.dnsAnswers(s, 0, dnsQuestion(7, 'a'), dnsChecks, time.Now()) {
		t.Error("not heard")
	}
}
