package tvroute

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/legogit007/tv-router/golib/filter"
	"github.com/legogit007/tv-router/golib/internal/proxyclient"
	"github.com/legogit007/tv-router/golib/internal/proxytest"
)

const homeDNS = "192.168.77.5"

// A DNS server in the link, here one at home, is asked through the proxy and
// over TCP only. It opens nothing else at home.
func TestLinkDNS(t *testing.T) {
	eachProxy(t, func(t *testing.T, n *proxytest.Net, s *proxytest.Server, wrong func(...netip.AddrPort) []string) {
		_, apps, lines := proxyRouter(t, s.LinkWithDNS(homeDNS))
		if !lines.has("DNS " + homeDNS + " over TCP through it") {
			t.Errorf("log: %q", lines.all())
		}
		q := proxytest.Query(77, "a.example", filter.TypeA)
		for _, server := range []string{DNSIPv4, homeDNS} {
			a, err := askUDP(apps, server+":53", q, 5*time.Second)
			if resp, ok := filter.ParseResponse(a); err != nil || !ok || resp.Q.ID != 77 || len(resp.Addrs) != 1 {
				t.Fatalf("DNS from %s: %x, %v", server, a, err)
			}
		}
		for _, a := range []string{homeDNS + ":80", "192.168.77.6:53", "192.168.77.1:80"} {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			if c, err := apps.DialContext(ctx, "tcp4", a); err == nil {
				_ = c.Close()
				t.Errorf("%s connected", a)
			}
			cancel()
		}
		for _, a := range n.Asked() {
			if a != "tcp "+homeDNS+":53" && a != "udp "+homeDNS+":53" { // the second is the UDP check
				t.Errorf("the proxy was asked for %s", a)
			}
		}
		for _, a := range n.Queries() {
			if a == "udp a.example" {
				t.Error("an app's lookup went over UDP")
			}
		}
		if w := wrong(s.Addr); len(w) != 0 {
			t.Errorf("dialled %q", w)
		}
	})
}

// With the proxy gone, or refusing, the DNS server isn't asked another way,
// though it is there for anyone who connects.
func TestLinkDNSNeverAsksDirectly(t *testing.T) {
	fastProxy(t)
	eachProxy(t, func(t *testing.T, n *proxytest.Net, s *proxytest.Server, _ func(...netip.AddrPort) []string) {
		d := newDecoy(t)
		proxyDNS = netip4("203.0.113.99") // so that only the link names the decoy
		r, _, _ := proxyRouter(t, s.LinkWithDNS(decoyAddr))
		d.untouched(t, r, "working")
		s.Stop()
		d.untouched(t, r, "dead")
		for _, a := range n.Asked() {
			if strings.Contains(a, "203.0.113.99") {
				t.Errorf("fell back to %s", a)
			}
		}
	})
}

// The log blames the DNS server, not the proxy, and the spare takes over.
func TestDeadLinkDNS(t *testing.T) {
	fastProxy(t)
	proxyclient.Times.DNSDown = 200 * time.Millisecond // fastProxy puts Times back
	for _, name := range []string{"socks5", "hysteria2"} {
		t.Run(name, func(t *testing.T) {
			n, other := proxytest.NewNet(t, "203.0.113.50"), proxytest.NewNet(t, "203.0.113.51")
			n.RefuseDNS.Store(true)
			s, spare := proxyServers[name](t, n), proxytest.NewSOCKS5(t, other, "", "")
			r, apps, lines := proxyRouter(t, s.LinkWithDNS(homeDNS), spare.Link)
			q := proxytest.Query(77, "a.example", filter.TypeA)
			told := false
			waitFor(t, "the spare", lines, func() bool {
				_, _ = askUDP(apps, DNSIPv4+":53", q, 50*time.Millisecond)
				st := tunnelStatus(t, r, "SE")
				told = told || st.NotResponding && st.DNSNotResponding
				return st.Config == 2
			})
			if !told {
				t.Error("the status never said it was the DNS server")
			}
			if !lines.has("no answer from the DNS server in its link; the proxy itself answers") || lines.has("answer from the proxy") {
				t.Errorf("log: %q", lines.all())
			}
			if a, err := askUDP(apps, DNSIPv4+":53", q, 5*time.Second); err != nil {
				t.Errorf("the spare's DNS: %x, %v", a, err)
			}
			noSecrets(t, strings.Join(lines.all(), "\n"), s)
		})
	}
}
