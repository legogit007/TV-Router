package tvroute

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/legogit007/tv-router/golib/filter"
	"github.com/legogit007/tv-router/golib/internal/proxyclient"
	"github.com/legogit007/tv-router/golib/internal/proxytest"
	"github.com/legogit007/tv-router/golib/internal/testnet"
	"github.com/legogit007/tv-router/golib/internal/wgtest"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

const (
	proxyWeb  = "203.0.113.5:80"
	proxyEcho = "203.0.113.7:7"
)

// watchDials records every socket the proxy code opens, and every lookup the
// process makes, and returns what went anywhere but to allowed.
func watchDials(t *testing.T) func(allowed ...netip.AddrPort) []string {
	t.Helper()
	var mu sync.Mutex
	var to []string
	note := func(network, address string) {
		mu.Lock()
		to = append(to, network+" "+address)
		mu.Unlock()
	}
	dial, res := proxyclient.DialHost, net.DefaultResolver
	proxyclient.DialHost = func(ctx context.Context, network, address string) (net.Conn, error) {
		note(network, address)
		return dial(ctx, network, address)
	}
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(_ context.Context, network, address string) (net.Conn, error) {
		note("lookup "+network, address)
		return nil, errors.New("no lookups in this test")
	}}
	t.Cleanup(func() { proxyclient.DialHost, net.DefaultResolver = dial, res })
	return func(allowed ...netip.AddrPort) (wrong []string) {
		mu.Lock()
		defer mu.Unlock()
		if len(to) == 0 {
			return []string{"nothing dialled at all"}
		}
		for _, a := range to {
			network, address, _ := strings.Cut(a, " ")
			ok := slices.ContainsFunc(allowed, func(s netip.AddrPort) bool {
				// A SOCKS5 server's UDP relay has a port of its own.
				return address == s.String() || network == "udp" && strings.HasPrefix(address, s.Addr().String()+":")
			})
			if !ok {
				wrong = append(wrong, a)
			}
		}
		return wrong
	}
}

func fastProxy(t *testing.T) {
	fastRecovery(t)
	old, life := proxyclient.Times, proxyKeyLife
	proxyclient.Times.SilentAfter, proxyclient.Times.CheckEvery, proxyclient.Times.CheckWait = 100*time.Millisecond, 200*time.Millisecond, 500*time.Millisecond
	proxyclient.Times.UDPTry = 200 * time.Millisecond
	proxyclient.Times.Connect, proxyclient.Times.ConnectAgain = time.Second, 100*time.Millisecond
	proxyKeyLife = 2 * time.Second
	t.Cleanup(func() { proxyclient.Times, proxyKeyLife = old, life })
}

// eachProxy runs f with a server of each kind, and watchDials' answer.
func eachProxy(t *testing.T, f func(t *testing.T, n *proxytest.Net, s *proxytest.Server, wrong func(...netip.AddrPort) []string)) {
	for name, start := range proxyServers {
		t.Run(name, func(t *testing.T) {
			wrong := watchDials(t)
			n := proxytest.NewNet(t, "203.0.113.50")
			f(t, n, start(t, n), wrong)
		})
	}
}

var proxyServers = map[string]func(*testing.T, *proxytest.Net) *proxytest.Server{
	"socks5": func(t *testing.T, n *proxytest.Net) *proxytest.Server {
		return proxytest.NewSOCKS5(t, n, "someuser", "somepass").Server
	},
	"shadowsocks": func(t *testing.T, n *proxytest.Net) *proxytest.Server {
		return proxytest.NewShadowsocks(t, n, "chacha20-ietf-poly1305", false).Server
	},
	"shadowsocks 2022": func(t *testing.T, n *proxytest.Net) *proxytest.Server {
		return proxytest.NewShadowsocks(t, n, "2022-blake3-aes-256-gcm", false).Server
	},
	"hysteria2": func(t *testing.T, n *proxytest.Net) *proxytest.Server {
		return proxytest.NewHysteria2(t, n, hysteria2Server).Server
	},
}

var hysteria2Server = proxytest.Hysteria2Options{Pass: "someuser:somepass", Obfs: "salamander", ObfsPassword: "someobfs"}

// proxyRouter starts a router whose only app (uid 10001) leaves by link.
func proxyRouter(t *testing.T, link string, spares ...string) (*Router, *testnet.Net, *lineLog) {
	t.Helper()
	lines := &lineLog{}
	r := NewRouter(lines, ownerAll(10001))
	t.Cleanup(r.Stop)
	for _, s := range spares {
		if err := r.AddSpare("SE", s); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.AddTunnel("SE", link); err != nil {
		t.Fatal(err)
	}
	if err := r.SetUidMap("10001=SE"); err != nil {
		t.Fatal(err)
	}
	return r, startRouter(t, r), lines
}

func fetch(apps *testnet.Net, url string) (string, error) {
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: apps.DialContext}}
	resp, err := c.Get(url)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

// askUDP sends msg to address and returns the answer.
func askUDP(apps *testnet.Net, address string, msg []byte, wait time.Duration) ([]byte, error) {
	c, err := apps.Dial("udp", address)
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(wait))
	if _, err := c.Write(msg); err != nil {
		return nil, err
	}
	b := make([]byte, 65535)
	n, err := c.Read(b)
	return b[:n], err
}

// keepFetching has the app ask for the web page until the test ends.
func keepFetching(t *testing.T, apps *testnet.Net) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	t.Cleanup(func() { cancel(); <-done })
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			dctx, dcancel := context.WithTimeout(ctx, time.Second)
			if c, err := apps.DialContext(dctx, "tcp4", proxyWeb); err == nil {
				_ = c.SetDeadline(time.Now().Add(time.Second))
				_, _ = io.WriteString(c, "GET / HTTP/1.0\r\n\r\n")
				_, _ = c.Read(make([]byte, 10))
				_ = c.Close()
			}
			dcancel()
			select {
			case <-ctx.Done():
			case <-time.After(50 * time.Millisecond):
			}
		}
	}()
}

func proxyOf(t *testing.T, r *Router) *proxyclient.Client {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.tuns["SE"].proxy
}

// noSecrets fails if text has anything from a test link.
func noSecrets(t *testing.T, text string, s *proxytest.Server) {
	t.Helper()
	_, rest, _ := strings.Cut(s.Link, "://")
	userinfo, _, _ := strings.Cut(rest, "@")
	for _, bad := range []string{"someuser", "somepass", "someobfs", "pinSHA256", userinfo, s.Addr.String(), "://", "%20server", "a server"} {
		if strings.Contains(text, bad) {
			t.Errorf("%q in %s", bad, text)
		}
	}
}

// A proxy country next to a WireGuard one and the direct exit: each app
// leaves by its own, also after the network changes.
func TestProxyCountryBesideOthers(t *testing.T) {
	eachProxy(t, func(t *testing.T, n *proxytest.Net, s *proxytest.Server, wrong func(...netip.AddrPort) []string) {
		lines := &lineLog{}
		r := NewRouter(lines, fakeOwner{80: 10001, 53: 10001, 7: 10001, 81: 10002, 8080: 10003})
		defer r.Stop()
		addFakeTunnel(t, r, "UK", "198.51.100.44")
		if err := r.AddTunnel("SE", s.Link); err != nil {
			t.Fatal(err)
		}
		home, _ := startLabServers(t, "home", "dns")
		if err := r.setDirect([]netip.Addr{netip4("203.0.113.53")}, false, labOpts(&directLab{to: map[string]string{"tcp 198.51.100.7:8080": home}})); err != nil {
			t.Fatal(err)
		}
		if r.Countries() != "SE,UK" || r.MTU() != 1420 {
			t.Errorf("countries %s, MTU %d", r.Countries(), r.MTU())
		}
		if err := r.SetUidMap("10001=SE\n10002=UK\n10003=DIRECT"); err != nil {
			t.Fatal(err)
		}
		apps := startRouter(t, r)
		for range 2 {
			for url, want := range map[string]string{"http://" + proxyWeb: "203.0.113.50", "http://10.0.0.1:81": "198.51.100.44", "http://198.51.100.7:8080": "home"} {
				if got, err := fetch(apps, url); err != nil || got != want {
					t.Fatalf("%s: %q, %v", url, got, err)
				}
			}
			r.Rebind()
			r.ReconnectProxies()
		}
		if !lines.has("network changed: 1 tunnel(s) rebound") || !lines.has("network changed: connections through 1 proxy(s) closed") {
			t.Errorf("log: %q", lines.all())
		}
		const size = 3000000 // several times what the exit's packet queue holds
		if got, err := fetch(apps, fmt.Sprintf("http://%s/down?bytes=%d", proxyWeb, size)); err != nil || len(got) != size {
			t.Fatalf("%d bytes, %v", len(got), err)
		}

		// DNS: the VPN's address and a hard-coded resolver, both over TCP.
		q := proxytest.Query(77, "a.example", filter.TypeA)
		for _, server := range []string{DNSIPv4, "8.8.8.8"} {
			a, err := askUDP(apps, server+":53", q, 5*time.Second)
			if resp, ok := filter.ParseResponse(a); err != nil || !ok || resp.Q.ID != 77 || len(resp.Addrs) != 1 {
				t.Fatalf("DNS from %s: %x, %v", server, a, err)
			}
		}
		if n.Count("tcp 1.1.1.1:53") == 0 || n.Count("tcp 8.8.8.8:53") != 1 || !slices.Contains(n.Queries(), "tcp a.example") || slices.Contains(n.Queries(), "udp a.example") {
			t.Errorf("asked %q, queries %q", n.Asked(), n.Queries())
		}
		waitFor(t, "UDP", lines, proxyOf(t, r).UDP)
		if a, err := askUDP(apps, proxyEcho, []byte("hello"), 5*time.Second); err != nil || string(a) != "hello" {
			t.Fatalf("UDP: %q, %v", a, err)
		}

		ts := tunnelStatus(t, r, "SE")
		if ts.HandshakeAgeSec < 0 || ts.HandshakeAgeSec > 20 || ts.RxBytes < size || ts.TxBytes == 0 || ts.IPv6 || ts.NotResponding || ts.Config != 1 || ts.Configs != 1 || ts.InOK == 0 {
			t.Errorf("status %+v", ts)
		}
		var st Status
		jsonInto(t, r.StatusJSON(), &st)
		if len(st.Tunnels) != 2 || st.Direct == nil || st.Direct.Kind != "" || tunnelStatus(t, r, "UK").Kind != "wireguard" {
			t.Errorf("status %+v", st)
		}
		if kind, _ := ConfigKind(s.Link); ts.Kind != kind || kind == "" {
			t.Errorf("kind %q, %q", ts.Kind, kind)
		}
		for _, a := range st.Apps {
			if a.UID == 10001 && a.RxBytes < size {
				t.Errorf("app bytes %+v", a)
			}
		}
		noSecrets(t, r.StatusJSON()+strings.Join(lines.all(), "\n"), s)
		if err := r.RemoveTunnel("SE"); err != nil {
			t.Fatal(err)
		}
		if w := wrong(s.Addr); len(w) != 0 {
			t.Errorf("dialled %q", w)
		}
	})
}

// What a proxy country refuses never reaches the proxy, or the network.
func TestProxyRefusals(t *testing.T) {
	eachProxy(t, func(t *testing.T, n *proxytest.Net, s *proxytest.Server, wrong func(...netip.AddrPort) []string) {
		r, apps, _ := proxyRouter(t, s.Link)
		if _, err := fetch(apps, "http://"+proxyWeb); err != nil {
			t.Fatal(err)
		}
		began := time.Now()
		for _, a := range []string{"192.168.1.1:80", "10.0.0.1:80", "100.64.0.1:80", "169.254.1.1:80"} {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			if c, err := apps.DialContext(ctx, "tcp4", a); err == nil {
				_ = c.Close()
				t.Errorf("%s connected", a)
			}
			cancel()
		}
		if d := time.Since(began); d > 3*time.Second {
			t.Errorf("refusals took %v", d)
		}
		if a, err := askUDP(apps, "192.168.1.1:53", proxytest.Query(1, "a.example", 1), 300*time.Millisecond); err == nil {
			t.Errorf("home DNS answered %x", a)
		}
		for _, a := range n.Asked() {
			if a != "tcp "+proxyWeb && !strings.HasSuffix(a, " 1.1.1.1:53") {
				t.Errorf("the proxy was asked for %s", a)
			}
		}
		if w := wrong(s.Addr); len(w) != 0 {
			t.Errorf("dialled %q", w)
		}
		if s := tunnelStatus(t, r, "SE"); s.NotResponding {
			t.Error("refusals made it look silent")
		}
	})
}

// packetRouter is a proxy country whose app is this test, packet by packet.
func packetRouter(t *testing.T, link string) (*Router, *hostCapture, *lineLog) {
	t.Helper()
	lines := &lineLog{}
	r := NewRouter(lines, ownerAll(10001))
	t.Cleanup(r.Stop)
	if err := r.AddTunnel("SE", link); err != nil {
		t.Fatal(err)
	}
	if err := r.SetUidMap("10001=SE"); err != nil {
		t.Fatal(err)
	}
	h := &hostCapture{}
	r.mu.Lock()
	r.host = h
	r.mu.Unlock()
	return r, h, lines
}

func nextPacket(t *testing.T, h *hostCapture, lines *lineLog) []byte {
	t.Helper()
	var got [][]byte
	waitFor(t, "a packet to the app", lines, func() bool { got = append(got, h.take()...); return len(got) > 0 })
	return got[0]
}

func TestProxyIPv6(t *testing.T) {
	eachProxy(t, func(t *testing.T, n *proxytest.Net, s *proxytest.Server, wrong func(...netip.AddrPort) []string) {
		r, h, lines := packetRouter(t, s.Link)
		waitFor(t, "UDP", lines, proxyOf(t, r).UDP)
		const dst = "2606:4700::1111"
		r.fromApps(buildPacket(t, true, protoTCP, HostIPv6, dst, 40000, 443, nil))
		if p, ok := parse(nextPacket(t, h, lines)); !ok || p.proto != protoTCP || p.b[p.l4+13]&0x04 == 0 {
			t.Error("no RST for IPv6 TCP")
		}
		r.fromApps(buildPacket(t, true, protoUDP, HostIPv6, dst, 40001, 443, []byte("x")))
		if b := nextPacket(t, h, lines); b[0]>>4 != 6 || b[6] != protoICMPv6 {
			t.Error("no refusal for IPv6 UDP")
		}
		r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 40002, 53, dnsQuery("a.example", filter.TypeAAAA)))
		b := nextPacket(t, h, lines)
		if resp, ok := filter.ParseResponse(b[28:]); !ok || len(resp.Addrs) != 0 || b[31]&0x0f != 0 {
			t.Errorf("AAAA: %x", b)
		}
		for _, a := range n.Asked() {
			if !strings.HasSuffix(a, " 1.1.1.1:53") {
				t.Errorf("the proxy was asked for %s", a)
			}
		}
		if w := wrong(s.Addr); len(w) != 0 {
			t.Errorf("dialled %q", w)
		}
	})
}

// The filter works in front of a proxy as it does in front of WireGuard.
func TestProxyFilter(t *testing.T) {
	eachProxy(t, func(t *testing.T, n *proxytest.Net, s *proxytest.Server, _ func(...netip.AddrPort) []string) {
		n.DNS.Set(func(q []byte) []byte {
			if proxytest.QueryName(q) != "metrics.shop.example" {
				return proxytest.AnswerA(q, netip4("203.0.113.80"))
			}
			a := dnsAnswerCNAME("metrics.shop.example", "x.tracker.example")
			copy(a, q[:2])
			return a
		})
		r, h, lines := packetRouter(t, s.Link)
		dir := t.TempDir()
		for f, text := range map[string]string{"block": "ads.example.com\ntracker.example\n", "allow": "", "doh": "198.51.100.53\n"} {
			writeFile(t, filepath.Join(dir, f), text)
		}
		if err := r.LoadBlocklists(filepath.Join(dir, "block"), filepath.Join(dir, "allow"), filepath.Join(dir, "doh")); err != nil {
			t.Fatal(err)
		}
		ask := func(sport uint16, name string, typ uint16) filter.Response {
			r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, sport, 53, dnsQuery(name, typ)))
			b := nextPacket(t, h, lines)
			p, ok := parse(b)
			if !ok || p.src != dnsV4 || p.dport != sport {
				t.Fatalf("answer packet %x", b)
			}
			resp, ok := filter.ParseResponse(b[p.l4+8:])
			if !ok {
				t.Fatalf("answer %x", b)
			}
			return resp
		}
		blocked := func(resp filter.Response) bool { return len(resp.Addrs) == 1 && resp.Addrs[0].IsUnspecified() }
		if !blocked(ask(41000, "x.ads.example.com", filter.TypeA)) {
			t.Error("a listed name wasn't blocked")
		}
		if !blocked(ask(41001, "metrics.shop.example", filter.TypeA)) {
			t.Error("a hidden tracker wasn't blocked")
		}
		if resp := ask(41002, "video.example.com", filter.TypeA); len(resp.Addrs) != 1 || resp.Addrs[0] != netip4("203.0.113.80") {
			t.Errorf("an ordinary name: %+v", resp)
		}
		if resp := ask(41003, "video.example.com", filter.TypeHTTPS); len(resp.Addrs) != 0 {
			t.Errorf("an HTTPS record: %+v", resp)
		}
		if slices.Contains(n.Queries(), "tcp x.ads.example.com") {
			t.Error("a blocked query reached the proxy")
		}
		r.fromApps(tcpTo(t, "198.51.100.53", 41004, 443, 0x02, nil)) // a DNS-over-HTTPS server
		if p, ok := parse(nextPacket(t, h, lines)); !ok || p.b[p.l4+13]&0x04 == 0 || n.Count("tcp 198.51.100.53:443") != 0 {
			t.Error("encrypted DNS got through")
		}
	})
}

// A proxy without UDP: apps are told at once, and names still resolve.
func TestProxyWithoutUDP(t *testing.T) {
	fastProxy(t)
	eachProxy(t, func(t *testing.T, n *proxytest.Net, s *proxytest.Server, _ func(...netip.AddrPort) []string) {
		s.NoUDP.Store(true)
		wrong := watchDials(t)
		r, h, lines := packetRouter(t, s.Link)
		for i := range 2 { // before and after the proxy's UDP is known
			sent := buildPacket(t, false, protoUDP, HostIPv4, "203.0.113.9", uint16(42000+i), 443, []byte("quic"))
			r.fromApps(slices.Clone(sent))
			got := nextPacket(t, h, lines)
			if got[9] != 1 || got[20] != 3 || got[21] != 3 || !slices.Equal(got[28:], sent) {
				t.Fatalf("answer %x", got)
			}
			waitFor(t, "the UDP check", lines, func() bool { return lines.has("[SE] the proxy doesn't carry UDP") })
		}
		r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 42010, 53, dnsQuery("a.example", filter.TypeA)))
		if p, ok := parse(nextPacket(t, h, lines)); !ok || p.proto != protoUDP {
			t.Error("no DNS answer")
		}
		if n.Count("udp 203.0.113.9:443") != 0 {
			t.Error("UDP was sent on")
		}
		var st Status
		jsonInto(t, r.StatusJSON(), &st)
		if st.UDPRefused != 2 {
			t.Errorf("%d refusals counted", st.UDPRefused)
		}
		if w := wrong(s.Addr); len(w) != 0 {
			t.Errorf("dialled %q", w)
		}
	})
}

// A proxy that takes connections and then says nothing holds an app's UDP flow
// for a moment only: the country's other traffic needs the room.
func TestSilentProxyFreesUDPFlows(t *testing.T) {
	old := directDialWait
	directDialWait = 500 * time.Millisecond
	t.Cleanup(func() { directDialWait = old })
	n := proxytest.NewNet(t, "203.0.113.50")
	s := proxytest.NewSOCKS5(t, n, "", "")
	r, apps, lines := proxyRouter(t, s.Link)
	waitFor(t, "UDP", lines, proxyOf(t, r).UDP)
	s.Mute.Store(true)
	r.mu.Lock()
	d := r.tuns["SE"].direct
	r.mu.Unlock()
	const flows = 50
	for i := range flows {
		r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, "203.0.113.9", uint16(42000+i), 443, []byte("quic")))
	}
	waitFor(t, "the flows", lines, func() bool { return s.Conns() >= flows })
	waitFor(t, "the flows to end", lines, func() bool { return d.active.Load() == 0 })
	s.Mute.Store(false)
	if got, err := fetch(apps, "http://"+proxyWeb); err != nil || got != "203.0.113.50" {
		t.Errorf("%q, %v", got, err)
	}
	// A flow that was dialled in time outlives the dial's limit.
	c, err := apps.Dial("udp", proxyEcho)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	b := make([]byte, 10)
	for range 3 {
		_, _ = c.Write([]byte("hello"))
		if n, err := c.Read(b); err != nil || string(b[:n]) != "hello" {
			t.Fatalf("%q, %v", b[:n], err)
		}
		time.Sleep(directDialWait)
	}
}

func TestICMP4PortUnreachable(t *testing.T) {
	for _, size := range []int{0, 1, 5, 1200} {
		b := buildPacket(t, false, protoUDP, HostIPv4, "203.0.113.9", 40000, 443, make([]byte, size))
		p, _ := parse(b)
		got := icmpError(p, icmpUnreachable, icmpPortClosed, 0)
		quoted := min(len(b), 576-28)
		if len(got) != 28+quoted || int(binary.BigEndian.Uint16(got[2:])) != len(got) || !slices.Equal(got[28:], b[:quoted]) {
			t.Fatalf("size %d: %x", size, got)
		}
		if onesSum(got[:20], 0) != 0xffff || onesSum(got[20:], 0) != 0xffff {
			t.Errorf("size %d: bad checksum", size)
		}
		if netip.AddrFrom4([4]byte(got[12:16])) != p.dst || netip.AddrFrom4([4]byte(got[16:20])) != p.src || got[9] != 1 || got[20] != 3 || got[21] != 3 {
			t.Errorf("size %d: header %x", size, got[:28])
		}
	}
}

// More checks than the check has ports, one straight after another.
func TestProxyExitChecks(t *testing.T) {
	url, addr := exitProbeURL, exitProbeAddr
	exitProbeURL, exitProbeAddr = "http://"+proxyWeb+"/", netip.MustParseAddrPort(proxyWeb)
	t.Cleanup(func() { exitProbeURL, exitProbeAddr = url, addr })
	eachProxy(t, func(t *testing.T, n *proxytest.Net, s *proxytest.Server, wrong func(...netip.AddrPort) []string) {
		r, _, lines := proxyRouter(t, s.Link)
		const checks = 2*(exitPortLast-exitPortFirst+1) + 5
		for range checks {
			r.checkAllExits(r.lifetime())
			time.Sleep(25 * time.Millisecond)
		}
		es := exitEntries(t, r)
		for i, e := range es {
			if e.Err != "" || e.IP != "203.0.113.50" {
				t.Fatalf("check %d: %+v", i, e)
			}
		}
		if len(es) != checks || !lines.has("[SE] exit IP 203.0.113.50") {
			t.Errorf("%d checks; log %q", len(es), lines.all())
		}
		out, err := r.CheckLocations("")
		if err != nil || !strings.Contains(out, `"country":"SE"`) {
			t.Errorf("location check: %s, %v", out, err)
		}
		if !slices.ContainsFunc(n.Asked(), func(a string) bool { return strings.HasSuffix(a, ":443") }) {
			t.Errorf("the location check didn't use the proxy: %q", n.Asked())
		}
		if w := wrong(s.Addr); len(w) != 0 {
			t.Errorf("dialled %q", w)
		}
	})
}

// A proxy that dies in the middle of a transfer: the app's connection breaks,
// and doesn't look finished. Nothing goes around the proxy.
func TestProxyDiesMidTransfer(t *testing.T) {
	fastProxy(t)
	eachProxy(t, func(t *testing.T, _ *proxytest.Net, s *proxytest.Server, wrong func(...netip.AddrPort) []string) {
		_, apps, lines := proxyRouter(t, s.Link)
		c, err := apps.Dial("tcp4", proxyEcho)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		// All of it comes back before the proxy dies: macOS can lose the reset
		// of a connection whose receiver is behind.
		b := make([]byte, 64<<10)
		go func() { _, _ = c.Write(make([]byte, len(b))) }()
		if _, err := io.ReadFull(c, b); err != nil {
			t.Fatal(err)
		}
		began := time.Now()
		go s.Stop()
		for err == nil {
			_, err = c.Read(b)
		}
		var ne net.Error
		if errors.Is(err, io.EOF) || errors.As(err, &ne) && ne.Timeout() {
			t.Errorf("the transfer ended with %v", err)
		}
		limit := 5 * time.Second
		if strings.HasPrefix(s.Link, "hysteria2:") {
			limit = 15 * time.Second // nothing shows it before the next keep-alive
		}
		if d := time.Since(began); d > limit {
			t.Errorf("the transfer ended after %v", d)
		}
		if _, err := fetch(apps, "http://"+proxyWeb); err == nil {
			t.Error("the web page came from somewhere")
		}
		keepFetching(t, apps)
		waitFor(t, "the silence to be noticed", lines, func() bool { return lines.has("[SE] not responding: sent for ") })
		if !lines.has(" s with no answer from the proxy") {
			t.Errorf("log: %q", lines.all())
		}
		noSecrets(t, strings.Join(lines.all(), "\n"), s)
		if w := wrong(s.Addr); len(w) != 0 {
			t.Errorf("dialled %q", w)
		}
	})
}

// A wrong password is noticed, explained without giving anything away, and
// the country moves to its spare.
func TestProxyWrongPassword(t *testing.T) {
	fastProxy(t)
	for name, hint := range map[string]string{
		"socks5":           "; check its username and password",
		"shadowsocks":      "; check its password and cipher",
		"shadowsocks 2022": "; check its password, its cipher and the TV's clock",
		"hysteria2":        "; check its password",
	} {
		t.Run(name, func(t *testing.T) {
			wrong := watchDials(t)
			n := proxytest.NewNet(t, "203.0.113.51")
			s, good := proxyServers[name](t, n), proxyServers["shadowsocks"](t, n)
			bad := map[string]string{
				"socks5":           "socks5://someuser:wrongpass@",
				"shadowsocks":      "ss://chacha20-ietf-poly1305:wrongpass@",
				"shadowsocks 2022": "ss://2022-blake3-aes-256-gcm:AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA%3D@",
			}[name] + s.Addr.String()
			if name == "hysteria2" {
				bad = strings.Replace(s.Link, "somepass", "wrongpass", 1)
			}
			r, apps, lines := proxyRouter(t, bad, good.Link)
			keepFetching(t, apps)
			waitFor(t, "the switch", lines, func() bool {
				return lines.has("[SE] not responding: switched to spare config 2 of 2") && tunnelStatus(t, r, "SE").HandshakeAgeSec >= 0
			})
			if !lines.has(hint) {
				t.Errorf("no %q in %q", hint, lines.all())
			}
			if got, err := fetch(apps, "http://"+proxyWeb); err != nil || got != "203.0.113.51" {
				t.Errorf("%q, %v", got, err)
			}
			all := strings.Join(lines.all(), "\n")
			noSecrets(t, all, s)
			noSecrets(t, all, good)
			for _, x := range []string{"wrongpass", "AQID", "someobfs"} {
				if strings.Contains(all, x) {
					t.Errorf("%q in the log", x)
				}
			}
			if w := wrong(s.Addr, good.Addr); len(w) != 0 {
				t.Errorf("dialled %q", w)
			}
		})
	}
}

// A proxy that can't be reached from the network there is, such as an IPv6 one
// on an IPv4 network, gives way to the spare. With no network at all it
// doesn't: no other proxy would do better.
func TestUnreachableProxy(t *testing.T) {
	fastProxy(t)
	online := proxyclient.Online
	t.Cleanup(func() { proxyclient.Online = online })
	for _, x := range []struct {
		name   string
		err    error
		online bool
	}{
		{"no route to its kind of address", syscall.ENETUNREACH, true},
		{"host unreachable", syscall.EHOSTUNREACH, true},
		{"offline", syscall.ENETUNREACH, false},
	} {
		t.Run(x.name, func(t *testing.T) {
			wrong := watchDials(t)
			dial := proxyclient.DialHost
			proxyclient.DialHost = func(ctx context.Context, network, address string) (net.Conn, error) {
				if x.online && !strings.HasPrefix(address, "[2001:db8::1]:") {
					return dial(ctx, network, address)
				}
				return nil, &net.OpError{Op: "dial", Net: network, Err: os.NewSyscallError("connect", x.err)}
			}
			proxyclient.Online = func() bool { return x.online }
			n := proxytest.NewNet(t, "203.0.113.50")
			good := proxytest.NewShadowsocks(t, n, "aes-128-gcm", false)
			r, apps, lines := proxyRouter(t, "socks5://[2001:db8::1]:1080", good.Link)
			keepFetching(t, apps)
			if !x.online {
				time.Sleep(3 * (notRespondingAfter + spareAfter) / 2)
				if s := tunnelStatus(t, r, "SE"); s.NotResponding || s.Config != 1 || s.TxBytes != 0 {
					t.Errorf("offline: %+v", s)
				}
				return
			}
			waitFor(t, "the spare", lines, func() bool { return tunnelStatus(t, r, "SE").Config == 2 })
			if got, err := fetch(apps, "http://"+proxyWeb); err != nil || got != "203.0.113.50" {
				t.Errorf("%q, %v", got, err)
			}
			if w := wrong(good.Addr); len(w) != 0 {
				t.Errorf("dialled %q", w)
			}
		})
	}
}

// A silent country moves between configs of any two kinds.
func TestSpareOfAnyKind(t *testing.T) {
	fastProxy(t)
	n := proxytest.NewNet(t, "203.0.113.50")
	socks := func(t *testing.T) (string, func()) {
		s := proxytest.NewSOCKS5(t, n, "", "")
		return s.Link, func() { s.Mute.Store(true) }
	}
	ss := func(t *testing.T) (string, func()) {
		s := proxytest.NewShadowsocks(t, n, "2022-blake3-aes-128-gcm", true)
		return s.Link, func() { s.Mute.Store(true) }
	}
	hy := func(t *testing.T) (string, func()) {
		s := proxytest.NewHysteria2(t, n, hysteria2Server)
		return s.Link, func() { s.Mute.Store(true) }
	}
	wg := func(t *testing.T) (string, func()) {
		conf, port := wgtest.Conf(t, "203.0.113.50", "", "", "")
		conf, relay := relayed(t, conf, port)
		return conf, func() { relay.Mute.Store(true) }
	}
	awg := func(t *testing.T) (string, func()) {
		conf, port := wgtest.Conf(t, "203.0.113.50", awgServer, awgClient, "")
		conf, relay := relayed(t, conf, port)
		return conf, func() { relay.Mute.Store(true) }
	}
	for name, c := range map[string]struct {
		from, to func(*testing.T) (string, func())
		mtu      int
		web      string
	}{
		"WireGuard to SOCKS5":       {wg, socks, 1420, proxyWeb},
		"AmneziaWG to Shadowsocks":  {awg, ss, 1420 - 24, proxyWeb},
		"SOCKS5 to WireGuard":       {socks, wg, 1420, "10.0.0.1:80"},
		"Shadowsocks to AmneziaWG":  {ss, awg, 1420 - 24, "10.0.0.1:80"},
		"SOCKS5 to Shadowsocks":     {socks, ss, 1420, proxyWeb},
		"Shadowsocks to SOCKS5":     {ss, socks, 1420, proxyWeb},
		"Hysteria 2 to WireGuard":   {hy, wg, 1420, "10.0.0.1:80"},
		"AmneziaWG to Hysteria 2":   {awg, hy, 1420 - 24, proxyWeb},
		"Hysteria 2 to SOCKS5":      {hy, socks, 1420, proxyWeb},
		"Shadowsocks to Hysteria 2": {ss, hy, 1420, proxyWeb},
	} {
		t.Run(name, func(t *testing.T) {
			first, mute := c.from(t)
			spare, _ := c.to(t)
			mute()
			r, apps, lines := proxyRouter(t, first, spare)
			if r.MTU() != c.mtu {
				t.Errorf("MTU %d", r.MTU())
			}
			keepFetching(t, apps)
			waitFor(t, "the spare", lines, func() bool { return tunnelStatus(t, r, "SE").Config == 2 })
			if got, err := fetch(apps, "http://"+c.web); err != nil || got != "203.0.113.50" {
				t.Fatalf("%q, %v", got, err)
			}
			want, _ := ConfigKind(spare)
			if k := tunnelStatus(t, r, "SE").Kind; k != want {
				t.Errorf("kind %q, want %q", k, want)
			}
		})
	}
}

// The proxy's name moved to another address: the country follows it.
func TestProxyFollowsMovedName(t *testing.T) {
	fastProxy(t)
	eachProxy(t, func(t *testing.T, _ *proxytest.Net, s *proxytest.Server, wrong func(...netip.AddrPort) []string) {
		var mu sync.Mutex
		addrs := []netip.Addr{netip4("127.0.0.2")} // nothing answers there
		fakeNames(t, func(host string) []netip.Addr {
			mu.Lock()
			defer mu.Unlock()
			if host == "proxy.example" {
				return addrs
			}
			return nil
		})
		proxyclient.DialHost = func(dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
			return func(ctx context.Context, network, address string) (net.Conn, error) {
				c, err := dial(ctx, network, address)
				if strings.HasPrefix(address, "127.0.0.2:") {
					if err == nil {
						_ = c.Close()
					}
					return nil, errors.New("nothing there")
				}
				return c, err
			}
		}(proxyclient.DialHost)
		_, port, _ := net.SplitHostPort(s.Addr.String())
		_, apps, lines := proxyRouter(t, strings.Replace(s.Link, s.Addr.String(), "proxy.example:"+port, 1))
		keepFetching(t, apps)
		waitFor(t, "a first lookup", lines, func() bool { return lines.has("still gives the same, single address") })
		mu.Lock()
		addrs = []netip.Addr{s.Addr.Addr()}
		mu.Unlock()
		waitFor(t, "the move", lines, func() bool { return lines.has("[SE] its server's name now gives a new address: using it (IPv4)") })
		waitFor(t, "answers", lines, func() bool { return lines.has("[SE] responding again") })
		all := strings.Join(lines.all(), "\n")
		noSecrets(t, all, s)
		if strings.Contains(all, "proxy.example") || strings.Contains(all, "127.0.0.") {
			t.Errorf("the server is in the log: %s", all)
		}
		if w := wrong(s.Addr, netip.AddrPortFrom(netip4("127.0.0.2"), s.Addr.Port())); len(w) != 0 {
			t.Errorf("dialled %q", w)
		}
	})
}

// While a proxy's name can't be looked up, nothing leaves the TV for its app,
// not even by way of the system's dialer, and no secret is logged.
func TestProxyWithoutAnAddress(t *testing.T) {
	fakeNames(t, func(string) []netip.Addr { return nil })
	lookupFail := resolveEndpoint
	resolveEndpoint = func(context.Context, string) (netip.Addr, error) {
		return netip.Addr{}, &net.DNSError{Err: "no such host", Name: "proxy.example"}
	}
	t.Cleanup(func() { resolveEndpoint = lookupFail })
	var dialled atomic.Bool
	dial := proxyclient.DialHost
	proxyclient.DialHost = func(context.Context, string, string) (net.Conn, error) {
		dialled.Store(true)
		return nil, errors.New("no")
	}
	t.Cleanup(func() { proxyclient.DialHost = dial })
	lines := &lineLog{}
	r := NewRouter(lines, ownerAll(10001))
	defer r.Stop()
	for _, link := range []string{"socks5://someuser:somepass@proxy.example:1080#tag", "ss://aes-256-gcm:somepass@proxy.example:8388#tag", "hy2://someuser:somepass@proxy.example#tag"} {
		if err := r.AddTunnel("SE", link); err != nil {
			t.Fatal(err)
		}
		if err := r.SetUidMap("10001=SE"); err != nil {
			t.Fatal(err)
		}
		if s := tunnelStatus(t, r, "SE"); !s.NotResponding || s.HandshakeAgeSec != -1 {
			t.Errorf("status %+v", s)
		}
		r.fromApps(tcpTo(t, "203.0.113.5", 40000, 80, 0x02, nil))
		r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 40001, 53, dnsQuery("a.example", 1)))
		time.Sleep(100 * time.Millisecond)
		if dialled.Load() {
			t.Error("something was dialled")
		}
		if err := r.RemoveTunnel("SE"); err != nil {
			t.Fatal(err)
		}
	}
	if !lines.has("no such host") {
		t.Errorf("the reason isn't logged: %q", lines.all())
	}
	for _, s := range []string{"someuser", "somepass", "proxy.example", "tag"} {
		if strings.Contains(strings.Join(lines.all(), ""), s) {
			t.Errorf("%q in %q", s, lines.all())
		}
	}
}

// echo sends msg on c and fails unless it comes back.
func echo(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	b := make([]byte, len(msg))
	if _, err := io.WriteString(c, msg); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, b); err != nil || string(b) != msg {
		t.Fatalf("%q, %v", b, err)
	}
}

// Another network ends the connections through a proxy at once, so apps
// connect again. Rebind is for WireGuard and leaves them alone.
func TestReconnectProxies(t *testing.T) {
	eachProxy(t, func(t *testing.T, _ *proxytest.Net, s *proxytest.Server, wrong func(...netip.AddrPort) []string) {
		r, apps, lines := proxyRouter(t, s.Link)
		c, err := apps.Dial("tcp4", proxyEcho)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		echo(t, c, "one")
		r.Rebind()
		time.Sleep(100 * time.Millisecond)
		echo(t, c, "two")
		if !lines.has("network changed: 0 tunnel(s) rebound") {
			t.Errorf("log: %q", lines.all())
		}
		r.ReconnectProxies()
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		var ne net.Error
		if _, err := c.Read(make([]byte, 5)); err == nil || errors.As(err, &ne) && ne.Timeout() {
			t.Errorf("the connection is still open: %v", err)
		}
		c2, err := apps.Dial("tcp4", proxyEcho)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c2.Close() }()
		echo(t, c2, "three")
		if w := wrong(s.Addr); len(w) != 0 {
			t.Errorf("dialled %q", w)
		}
	})
	lines := &lineLog{}
	r := NewRouter(lines, fakeOwner{})
	defer r.Stop()
	r.ReconnectProxies()
	if len(lines.all()) != 0 {
		t.Errorf("with no proxies: %q", lines.all())
	}
}

// decoy is a real server on this machine that an app asks for: a TCP port, a
// UDP port and a DNS server. The proxies' made-up internet doesn't have it,
// so anything that arrives went around the proxy.
type decoy struct {
	tcp, udp, dns uint16
	sport         atomic.Int32
	mu            sync.Mutex
	got           []string
}

const decoyAddr = "127.0.0.1"

func newDecoy(t *testing.T) *decoy {
	t.Helper()
	d := &decoy{}
	d.sport.Store(20000)
	var wg sync.WaitGroup
	t.Cleanup(wg.Wait) // runs once everything is closed
	note := func(what string) {
		d.mu.Lock()
		d.got = append(d.got, what)
		d.mu.Unlock()
	}
	listen := func() (net.Listener, uint16) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return ln, netip.MustParseAddrPort(ln.Addr().String()).Port()
	}
	accept := func(what string, ln net.Listener) {
		t.Cleanup(func() { _ = ln.Close() })
		wg.Go(func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				note(what)
				_ = c.Close()
			}
		})
	}
	listenUDP := func(port uint16) (*net.UDPConn, error) {
		return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	}
	receive := func(what string, c *net.UDPConn) {
		t.Cleanup(func() { _ = c.Close() })
		wg.Go(func() {
			for b := make([]byte, 1500); ; {
				if _, _, err := c.ReadFromUDPAddrPort(b); err != nil {
					return
				}
				note(what)
			}
		})
	}
	tcp, port := listen()
	accept("TCP", tcp)
	udp, err := listenUDP(0)
	if err != nil {
		t.Fatal(err)
	}
	receive("UDP", udp)
	d.tcp, d.udp = port, netip.MustParseAddrPort(udp.LocalAddr().String()).Port()
	for try := 0; ; try++ { // a port that is free for TCP can be taken for UDP
		tcp, port := listen()
		udp, err := listenUDP(port)
		if err == nil {
			accept("DNS over TCP", tcp)
			receive("DNS", udp)
			d.dns = port
			break
		}
		_ = tcp.Close()
		if try == 20 {
			t.Fatal(err)
		}
	}
	opts, dns := proxyOpts, proxyDNS
	proxyOpts.allow = func(a netip.Addr) bool { return a == netip4(decoyAddr) || isPublic(a) }
	proxyOpts.dnsPort, proxyDNS = d.dns, netip4(decoyAddr)
	t.Cleanup(func() { proxyOpts, proxyDNS = opts, dns })
	return d
}

// ask has the app ask for all of it, on new connections and on one UDP flow
// that stays the same.
func (d *decoy) ask(t *testing.T, r *Router) {
	t.Helper()
	r.mu.Lock()
	for _, tun := range r.tuns {
		// Without this the exit's own network stack drops packets to the decoy
		// before anything could be dialled.
		loopback := tcpip.AllowExternalLoopbackTrafficOption(true)
		if err := tun.direct.st.SetNetworkProtocolOption(ipv4.ProtocolNumber, &loopback); err != nil {
			t.Error(err)
		}
	}
	r.mu.Unlock()
	p := uint16(d.sport.Add(3))
	syn := tcpTo(t, decoyAddr, p, d.tcp, 0x02, nil)
	sp, _ := parse(syn)
	binary.BigEndian.PutUint16(syn[sp.l4ChecksumOffset():], 0)
	binary.BigEndian.PutUint16(syn[sp.l4ChecksumOffset():], l4Checksum(sp))
	r.fromApps(syn)
	r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, decoyAddr, p+1, d.udp, []byte("x")))
	r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, decoyAddr, 19999, d.udp, []byte("x")))
	r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, p+2, 53, dnsQuery("a.example", filter.TypeA)))
}

func (d *decoy) arrived() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.got)
}

// untouched keeps the app asking for a while and fails if anything arrived.
func (d *decoy) untouched(t *testing.T, r *Router, when string) {
	t.Helper()
	for range 10 {
		d.ask(t, r)
		time.Sleep(30 * time.Millisecond)
	}
	if got := d.arrived(); len(got) != 0 {
		t.Errorf("%s: reached around the proxy: %q", when, got)
	}
}

// Whatever happens to a proxy, nothing its apps ask for is reached another
// way, not even a server that is there for anyone who connects.
func TestNothingGoesAroundTheProxy(t *testing.T) {
	fastProxy(t)
	t.Run("the decoy can be reached", func(t *testing.T) {
		d := newDecoy(t)
		r := NewRouter(nil, ownerAll(10001))
		t.Cleanup(r.Stop)
		opts := defaultDirectOpts()
		opts.allow, opts.dnsPort = proxyOpts.allow, proxyOpts.dnsPort
		if err := r.setDirect([]netip.Addr{proxyDNS}, false, opts); err != nil {
			t.Fatal(err)
		}
		if err := r.SetUidMap("10001=" + DirectExit); err != nil {
			t.Fatal(err)
		}
		r.host = &hostCapture{}
		d.ask(t, r)
		waitFor(t, "all of it", &lineLog{}, func() bool {
			got := d.arrived()
			return slices.Contains(got, "TCP") && slices.Contains(got, "UDP") && slices.Contains(got, "DNS")
		})
	})
	each := func(name string, f func(t *testing.T, n *proxytest.Net, s *proxytest.Server, d *decoy)) {
		t.Run(name, func(t *testing.T) {
			eachProxy(t, func(t *testing.T, n *proxytest.Net, s *proxytest.Server, _ func(...netip.AddrPort) []string) {
				f(t, n, s, newDecoy(t))
			})
		})
	}
	// up is a country whose proxy works and is known to carry UDP, so the
	// app's UDP gets as far as a dial.
	up := func(t *testing.T, s *proxytest.Server, d *decoy, spares ...string) (*Router, *testnet.Net, *lineLog) {
		t.Helper()
		r, apps, lines := proxyRouter(t, s.Link, spares...)
		waitFor(t, "UDP", lines, proxyOf(t, r).UDP)
		d.untouched(t, r, "working") // the proxy refuses these destinations
		return r, apps, lines
	}
	each("dead at the start", func(t *testing.T, _ *proxytest.Net, s *proxytest.Server, d *decoy) {
		s.Stop()
		r, _, _ := proxyRouter(t, s.Link)
		d.untouched(t, r, "dead")
	})
	each("dies in the middle of a transfer", func(t *testing.T, _ *proxytest.Net, s *proxytest.Server, d *decoy) {
		r, apps, _ := up(t, s, d)
		c, err := apps.Dial("tcp4", proxyEcho)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		echo(t, c, "hello")
		stopped := make(chan struct{})
		go func() { defer close(stopped); s.Stop() }()
		d.untouched(t, r, "dying")
		<-stopped
		d.untouched(t, r, "dead")
	})
	each("refuses the password", func(t *testing.T, n *proxytest.Net, s *proxytest.Server, d *decoy) {
		link := "socks5://someuser:wrongpass@" + s.Addr.String()
		if strings.HasPrefix(s.Link, "ss:") {
			link = "ss://aes-256-gcm:wrongpass@" + s.Addr.String()
		}
		if strings.HasPrefix(s.Link, "hysteria2:") {
			link = strings.Replace(s.Link, "somepass", "wrongpass", 1)
		}
		r, _, _ := proxyRouter(t, link)
		d.untouched(t, r, "refused")
		if len(n.Asked()) != 0 {
			t.Errorf("the proxy took it: %q", n.Asked())
		}
	})
	each("connects again", func(t *testing.T, _ *proxytest.Net, s *proxytest.Server, d *decoy) {
		r, _, _ := up(t, s, d)
		for range 5 {
			d.ask(t, r)
			r.ReconnectProxies()
			r.Rebind()
			d.ask(t, r)
		}
		d.untouched(t, r, "after the resets")
	})
	each("gives way to a spare", func(t *testing.T, n *proxytest.Net, s *proxytest.Server, d *decoy) {
		r, apps, lines := up(t, s, d, proxytest.NewSOCKS5(t, n, "", "").Link)
		s.Stop()
		keepFetching(t, apps)
		waitFor(t, "the spare", lines, func() bool {
			d.ask(t, r)
			return tunnelStatus(t, r, "SE").Config == 2
		})
		d.untouched(t, r, "switched")
	})
	each("is removed", func(t *testing.T, _ *proxytest.Net, s *proxytest.Server, d *decoy) {
		r, _, _ := up(t, s, d)
		d.ask(t, r) // still being dialled
		if err := r.RemoveTunnel("SE"); err != nil {
			t.Fatal(err)
		}
		d.untouched(t, r, "removed")
	})
	hysteria2 := func(name string, f func(t *testing.T, n *proxytest.Net, s *proxytest.Hysteria2, d *decoy)) {
		t.Run(name, func(t *testing.T) {
			n := proxytest.NewNet(t, "203.0.113.50")
			f(t, n, proxytest.NewHysteria2(t, n, hysteria2Server), newDecoy(t))
		})
	}
	hysteria2("its certificate isn't trusted", func(t *testing.T, n *proxytest.Net, s *proxytest.Hysteria2, d *decoy) {
		r, _, _ := proxyRouter(t, strings.Replace(s.Link, "insecure=1", "insecure=0", 1))
		d.untouched(t, r, "refused")
		if len(n.Asked()) != 0 || s.SignIns.Load() != 0 {
			t.Errorf("%d sign-ins, asked %q", s.SignIns.Load(), n.Asked())
		}
	})
	hysteria2("never answers the sign-in", func(t *testing.T, _ *proxytest.Net, s *proxytest.Hysteria2, d *decoy) {
		s.Stall.Store(true)
		r, _, _ := proxyRouter(t, s.Link)
		d.untouched(t, r, "stalled")
		if s.SignIns.Load() == 0 {
			t.Error("no sign-in")
		}
	})
	hysteria2("restarts", func(t *testing.T, _ *proxytest.Net, s *proxytest.Hysteria2, d *decoy) {
		r, apps, _ := up(t, s.Server, d)
		s.Stop()
		d.untouched(t, r, "gone")
		s.Restart(t)
		d.untouched(t, r, "back")
		waitFor(t, "the proxy again", &lineLog{}, func() bool {
			got, err := fetch(apps, "http://"+proxyWeb)
			return err == nil && got == "203.0.113.50"
		})
	})
}

// A country no app uses isn't silent, however long, and one whose Hysteria 2
// server restarted is back without a switch to the spare.
func TestHysteria2IdleAndRestarted(t *testing.T) {
	fastProxy(t)
	n := proxytest.NewNet(t, "203.0.113.50")
	s := proxytest.NewHysteria2(t, n, hysteria2Server)
	r, apps, lines := proxyRouter(t, s.Link, proxytest.NewSOCKS5(t, n, "", "").Link)
	if _, err := fetch(apps, "http://"+proxyWeb); err != nil {
		t.Fatal(err)
	}
	if !lines.has("[SE] Hysteria 2 proxy set up") {
		t.Errorf("log: %q", lines.all())
	}
	time.Sleep(2*proxyKeyLife + notRespondingAfter)
	if st := tunnelStatus(t, r, "SE"); st.NotResponding || st.Config != 1 || lines.has("not responding") {
		t.Errorf("idle: %+v, log %q", st, lines.all())
	}
	s.Stop()
	s.Restart(t)
	keepFetching(t, apps)
	waitFor(t, "the proxy again", lines, func() bool {
		got, err := fetch(apps, "http://"+proxyWeb)
		return err == nil && got == "203.0.113.50"
	})
	if st := tunnelStatus(t, r, "SE"); st.Config != 1 || st.Kind != "hysteria2" {
		t.Errorf("restarted: %+v", st)
	}
}

// appsStay is a VPN interface that closes without waiting for the apps on it,
// as Android's does. In tests the apps' network stack is part of the device, and
// ending it in the middle of an upload can take seconds on a busy machine.
type appsStay struct{ tun.Device }

func (d appsStay) Close() error {
	go func() { _ = d.Device.Close() }()
	return nil
}

// endsSoon waits a second for done, in short naps. When the machine is too busy
// to run the test, each nap is late too, so what is waited for gets its turn. The
// second is then longer: a delay just over it shows only on a machine that isn't
// busy, while a wait that doesn't end always shows.
func endsSoon(done <-chan struct{}) bool {
	for range 100 {
		select {
		case <-done:
			return true
		case <-time.After(10 * time.Millisecond):
		}
	}
	return false
}

// Whatever an app is still sending, and whether the proxy answers or not,
// a proxy country ends promptly.
func TestProxyEndsPromptly(t *testing.T) {
	ends := map[string]func(*testing.T, *Router){
		"stopped": func(_ *testing.T, r *Router) { r.Stop() },
		"removed": func(t *testing.T, r *Router) {
			if err := r.RemoveTunnel("SE"); err != nil {
				t.Error(err)
			}
		},
		"switched": func(t *testing.T, r *Router) {
			r.mu.Lock()
			tun := r.tuns["SE"]
			r.mu.Unlock()
			r.switchConfig(tun, false)
			if st := tunnelStatus(t, r, "SE"); st.Config != 2 {
				t.Errorf("config %d", st.Config)
			}
		},
	}
	for name, end := range ends {
		for _, network := range []string{"tcp4", "udp"} {
			t.Run(name+" "+network, func(t *testing.T) {
				eachProxy(t, func(t *testing.T, n *proxytest.Net, s *proxytest.Server, _ func(...netip.AddrPort) []string) {
					// The client's own checks would end the wait.
					old := proxyclient.Times
					proxyclient.Times.SilentAfter = time.Minute
					t.Cleanup(func() { proxyclient.Times = old })
					r, apps, lines := proxyRouter(t, s.Link, proxytest.NewSOCKS5(t, n, "", "").Link)
					r.mu.Lock()
					host := r.host
					r.host = appsStay{host}
					r.mu.Unlock()
					t.Cleanup(func() { _ = host.Close() }) // waits for the apps' stack
					waitFor(t, "UDP", lines, proxyOf(t, r).UDP)
					to := "203.0.113.9:9" // never reads
					if network == "udp" {
						to = proxyEcho
					}
					c, err := apps.Dial(network, to)
					if err != nil {
						t.Fatal(err)
					}
					if network == "udp" {
						if _, err := c.Write([]byte("x")); err != nil {
							t.Fatal(err)
						}
						_, _ = c.Read(make([]byte, 1)) // the flow is up
						s.Mute.Store(true)
					}
					var sending sync.WaitGroup
					defer sending.Wait()
					defer func() { _ = c.Close() }()
					sending.Go(func() {
						for b := make([]byte, 1000); ; {
							if _, err := c.Write(b); err != nil {
								return
							}
							if network == "udp" {
								time.Sleep(time.Millisecond)
							}
						}
					})
					wait := time.Second
					if network == "udp" && strings.HasPrefix(s.Link, "hysteria2:") {
						wait *= 4 // QUIC tries again ever less often, and each try lets some out
					}
					time.Sleep(wait)
					done := make(chan struct{})
					began := time.Now()
					go func() { defer close(done); end(t, r) }()
					if !endsSoon(done) {
						t.Errorf("still ending after %v", time.Since(began))
						s.Stop()
						select {
						case <-done:
						case <-time.After(40 * time.Second):
							t.Fatalf("and after %v", time.Since(began))
						}
					}
				})
			})
		}
	}
}

// Removing the country ends its app's connections.
func TestProxyRemoved(t *testing.T) {
	eachProxy(t, func(t *testing.T, _ *proxytest.Net, s *proxytest.Server, wrong func(...netip.AddrPort) []string) {
		r, apps, _ := proxyRouter(t, s.Link)
		c, err := apps.Dial("tcp4", proxyEcho)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		_, _ = c.Write([]byte("hello"))
		if _, err := io.ReadFull(c, make([]byte, 5)); err != nil {
			t.Fatal(err)
		}
		if err := r.RemoveTunnel("SE"); err != nil {
			t.Fatal(err)
		}
		_, _ = c.Write([]byte("more"))
		_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		if n, err := c.Read(make([]byte, 5)); err == nil {
			t.Errorf("%d more bytes", n)
		}
		if a, err := askUDP(apps, DNSIPv4+":53", proxytest.Query(1, "a.example", 1), 300*time.Millisecond); err == nil {
			t.Errorf("DNS answered %x", a)
		}
		if w := wrong(s.Addr); len(w) != 0 {
			t.Errorf("dialled %q", w)
		}
	})
}

func TestConfigKinds(t *testing.T) {
	wg, _ := wgtest.Conf(t, "x", "", "", "")
	awg, _ := wgtest.Conf(t, "x", awgServer, awgClient, "")
	const ss, socks, hy = "ss://aes-128-gcm:p@192.0.2.1:8388", "\ufeff socks5://192.0.2.1:1080/\r\n", "hy2://p@192.0.2.1"
	for text, want := range map[string]string{wg: "wireguard", awg: "amneziawg", ss: "shadowsocks", socks: "socks5", hy: "hysteria2"} {
		if got, err := ConfigKind(text); err != nil || got != want {
			t.Errorf("%q, %v; want %s", got, err, want)
		}
		if err := errors.Join(ValidateConfig(text), ValidateStoredConfig(text)); err != nil {
			t.Error(err)
		}
	}
	for _, text := range []string{ss, socks, hy} {
		if psk, err := ConfigHasPSK(text); psk || err != nil {
			t.Errorf("preshared key %v, %v", psk, err)
		}
	}
	for _, bad := range []string{"", "x", "http://someuser:somepass@192.0.2.1:80", "ss://none:somepass@192.0.2.1:1", ss + "\n" + ss, "hy2://somepass@192.0.2.1/?insecure=1", "hysteria://192.0.2.1:1?auth=somepass"} {
		_, kindErr := ConfigKind(bad)
		_, pskErr := ConfigHasPSK(bad)
		errs := []error{ValidateConfig(bad), ValidateStoredConfig(bad), kindErr, pskErr, NewRouter(nil, fakeOwner{}).AddTunnel("SE", bad)}
		if bad != "" { // the place of a config that can't be read
			errs = append(errs, NewRouter(nil, fakeOwner{}).AddSpare("SE", bad))
		}
		for _, err := range errs {
			if err == nil || strings.Contains(err.Error(), "somepass") || strings.Contains(err.Error(), "someuser") {
				t.Errorf("%q: %v", bad, err)
			}
		}
	}
}

func TestStatusHasKind(t *testing.T) {
	r := NewRouter(nil, fakeOwner{})
	defer r.Stop()
	if err := r.AddTunnel("SE", "socks5://192.0.2.1:1080"); err != nil {
		t.Fatal(err)
	}
	var raw struct{ Tunnels []map[string]json.RawMessage }
	jsonInto(t, r.StatusJSON(), &raw)
	if len(raw.Tunnels) != 1 || string(raw.Tunnels[0]["kind"]) != `"socks5"` || string(raw.Tunnels[0]["handshakeAgeSec"]) != "-1" {
		t.Errorf("%s", fmt.Sprint(raw))
	}
}
