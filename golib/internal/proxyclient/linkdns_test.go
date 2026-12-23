package proxyclient

import (
	"strings"
	"testing"
	"time"

	"github.com/legogit007/tv-router/golib/internal/proxytest"
)

const homeDNS = "192.168.77.5"

func fastDNSDown(t *testing.T) {
	fast(t)
	Times.DNSDown = 300 * time.Millisecond // fast puts all of Times back
}

// lookUp has an app ask c's DNS server by UDP, without waiting for an answer.
func lookUp(t *testing.T, c *Client) {
	t.Helper()
	conn, err := c.DialContext(short(t), "udp", homeDNS+":53")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write(proxytest.Query(7, "a.example", 1))
	time.AfterFunc(200*time.Millisecond, func() { _ = conn.Close() })
}

// The client's own checks ask the link's DNS server, and no other.
func TestChecksAskTheLinksDNS(t *testing.T) {
	fast(t)
	eachKindAtOnce(t, func(t *testing.T, n *proxytest.Net, s *proxytest.Server) {
		c := newClient(t, s.LinkWithDNS(homeDNS), nil)
		waitFor(t, "UDP", c.UDP)
		if conn, err := c.DialContext(short(t), "tcp", "203.0.113.5:81"); err == nil {
			_, _ = conn.Write([]byte("hello"))
			_ = conn.Close()
		}
		waitFor(t, "a check", func() bool { return n.Count("tcp "+homeDNS+":53") > 0 })
		if n.Count("udp "+homeDNS+":53") == 0 {
			t.Error("the UDP check asked elsewhere")
		}
		for _, a := range n.Asked() {
			if strings.Contains(a, "1.1.1.1") {
				t.Errorf("asked %s", a)
			}
		}
	})
}

// A dead DNS server isn't a dead proxy, and says nothing about UDP. A
// Shadowsocks server gives no reasons, so there it takes other traffic to tell.
func TestDeadDNSServer(t *testing.T) {
	fastDNSDown(t)
	const down, again = "the DNS server in its link doesn't answer", "the DNS server in its link answers again"
	eachKindAtOnce(t, func(t *testing.T, n *proxytest.Net, s *proxytest.Server) {
		n.RefuseDNS.Store(true)
		lines := &logLines{}
		c := newClient(t, s.LinkWithDNS(homeDNS), lines)
		waitFor(t, "the DNS server to be blamed", func() bool {
			lookUp(t, c)
			if strings.HasPrefix(s.Link, "ss:") {
				_, _ = get(short(t), c, "http://"+webDest+"/")
			}
			return c.DNSDown()
		})
		if lines.count(down) != 1 || lines.count("UDP") != 0 || lines.count(homeDNS) != 0 {
			t.Errorf("log: %q", lines.l)
		}
		n.RefuseDNS.Store(false)
		waitFor(t, "an answer", func() bool { lookUp(t, c); return !c.DNSDown() && lines.count(again) == 1 })
		c.askUDP()
		waitFor(t, "UDP", c.UDP)
	})
}

// The proxy reaches the DNS server's address, but nothing there answers.
func TestSilentDNSServer(t *testing.T) {
	fastDNSDown(t)
	eachKindAtOnce(t, func(t *testing.T, n *proxytest.Net, s *proxytest.Server) {
		if strings.HasPrefix(s.Link, "ss:") {
			t.Skip("can't be told from a silent proxy")
		}
		n.StallDNS.Store(true)
		c := newClient(t, s.LinkWithDNS(homeDNS), nil)
		waitFor(t, "the DNS server to be blamed", func() bool { lookUp(t, c); return c.DNSDown() })
	})
}

// A proxy that says nothing is the one to blame.
func TestDeadProxyIsNotDeadDNS(t *testing.T) {
	fastDNSDown(t)
	Times.Connect, Times.ConnectAgain = 100*time.Millisecond, 10*time.Millisecond
	eachKindAtOnce(t, func(t *testing.T, _ *proxytest.Net, s *proxytest.Server) {
		s.Mute.Store(true)
		lines := &logLines{}
		c := newClient(t, s.LinkWithDNS(homeDNS), lines)
		for end := time.Now().Add(4 * Times.DNSDown); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			lookUp(t, c)
			if c.DNSDown() {
				t.Fatal("the DNS server was blamed")
			}
		}
		if lines.count("DNS server") != 0 {
			t.Errorf("log: %q", lines.l)
		}
		if strings.HasPrefix(s.Link, "ss:") && !strings.Contains(c.Hint(), "the DNS server in its link") {
			t.Errorf("hint %q", c.Hint())
		}
	})
}

// One lost lookup is no reason to blame the server, however long ago it was.
func TestLostLookup(t *testing.T) {
	fastDNSDown(t)
	Times.CheckFor = 200 * time.Millisecond
	n := proxytest.NewNet(t, "")
	c := newClient(t, proxytest.NewSOCKS5(t, n, "", "").LinkWithDNS(homeDNS), nil)
	waitFor(t, "UDP", c.UDP)
	n.StallDNS.Store(true)
	lookUp(t, c)
	time.Sleep(2 * Times.DNSDown)
	lookUp(t, c)
	time.Sleep(50 * time.Millisecond)
	if c.DNSDown() {
		t.Error("blamed")
	}
}

// A DNS server that has no UDP makes no claim about the proxy's.
func TestDNSServerWithoutUDP(t *testing.T) {
	fast(t)
	n := proxytest.NewNet(t, "")
	s := proxytest.NewShadowsocks(t, n, "aes-128-gcm", false)
	s.NoUDP.Store(true)
	lines := &logLines{}
	newClient(t, s.LinkWithDNS(homeDNS), lines)
	waitFor(t, "the check", func() bool { return lines.count("or the DNS server in its link answers over TCP only") == 1 })
}

// A name TV Router itself asks for is looked up where the apps' names are.
func TestNamesUseTheLinksDNS(t *testing.T) {
	eachKind(t, func(t *testing.T, n *proxytest.Net, s *proxytest.Server) {
		if got, err := get(short(t), newClient(t, s.LinkWithDNS(homeDNS), nil), "http://web.example/"); err != nil || got != "203.0.113.50" {
			t.Fatalf("%q, %v", got, err)
		}
		if n.Count("tcp "+homeDNS+":53") == 0 || n.Count("tcp 203.0.113.80:80") != 1 || n.Count("tcp web.example:80") != 0 {
			t.Errorf("asked %q", n.Asked())
		}
		n.RefuseDNS.Store(true)
		c := newClient(t, s.LinkWithDNS(homeDNS), nil)
		if _, err := get(short(t), c, "http://web.example/"); err == nil || strings.Contains(err.Error(), homeDNS) {
			t.Errorf("without a DNS server: %v", err)
		}
		if n.Count("tcp web.example:80") != 0 {
			t.Error("the proxy was given the name")
		}
	})
}

// A Hysteria 2 server that waits for the DNS server says nothing meanwhile, but
// shows that it is there.
func TestHysteria2UnreachableDNSServer(t *testing.T) {
	fastDNSDown(t)
	_, s := hysteria2(t, proxytest.Hysteria2Options{})
	s.Hang.Set(homeDNS + ":53")
	c := newClient(t, s.LinkWithDNS(homeDNS), nil)
	waitFor(t, "the DNS server to be blamed", func() bool { lookUp(t, c); return c.DNSDown() })
}
