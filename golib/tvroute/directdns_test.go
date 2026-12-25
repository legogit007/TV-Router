package tvroute

import (
	"context"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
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
