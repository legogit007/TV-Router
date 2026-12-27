package tvroute

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"

	"github.com/legogit007/tv-router/golib/internal/testnet"
)

// directLab stands in for the normal network: dials to "public" test
// addresses go to servers on 127.0.0.1, and every dial is recorded.
type directLab struct {
	mu    sync.Mutex
	to    map[string]string // "203.0.113.53:53" -> "127.0.0.1:port"
	dials []string
}

func (l *directLab) dial(ctx context.Context, network, address string) (net.Conn, error) {
	l.mu.Lock()
	l.dials = append(l.dials, network+" "+address)
	target, ok := l.to[network+" "+address]
	l.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("lab: no server for %s %s", network, address)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, target)
}

func (l *directLab) dialed(s string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, d := range l.dials {
		if d == s {
			return true
		}
	}
	return false
}

// startLabServers starts an HTTP server answering body and a UDP echo
// server prefixing replies with tag, both on 127.0.0.1.
func startLabServers(t *testing.T, body, tag string) (httpAddr, udpAddr string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) }), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	uc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = uc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := uc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = uc.WriteTo(append([]byte(tag+":"), buf[:n]...), from)
		}
	}()
	return ln.Addr().String(), uc.LocalAddr().String()
}

func labOpts(l *directLab) directOpts {
	o := defaultDirectOpts()
	o.dial = l.dial
	return o
}

func TestDirectExit(t *testing.T) {
	httpA, udpA := startLabServers(t, "home", "dns1")
	_, udpB := startLabServers(t, "", "dns2")
	lab := &directLab{to: map[string]string{
		"tcp 198.51.100.7:80": httpA,
		"udp 203.0.113.53:53": udpA,
		"udp 203.0.113.54:53": udpB,
		"udp 192.168.1.1:53":  udpA, // the home router's DNS, asked directly
		"tcp 192.168.1.20:80": httpA,
	}}
	owner := fakeOwner{80: 10001, 53: 10001}
	r := NewRouter(nil, owner)
	defer r.Stop()

	if err := r.SetUidMap("10001=" + DirectExit); err == nil {
		t.Fatal("mapping to the direct exit before it runs should fail")
	}
	dns := []netip.Addr{netip.MustParseAddr("203.0.113.53"), netip.MustParseAddr("192.168.1.1")}
	if err := r.setDirect(dns, false, labOpts(lab)); err != nil {
		t.Fatal(err)
	}
	if err := r.SetUidMap("10001=" + DirectExit); err != nil {
		t.Fatal(err)
	}
	if got := r.Countries(); got != "" {
		t.Errorf("Countries() = %q, want the direct exit left out", got)
	}
	if got := r.MTU(); got <= 0 || got > 1500 {
		t.Errorf("MTU() = %d with only the direct exit", got)
	}

	hostTun, apps, err := testnet.CreateNetTUN([]netip.Addr{hostV4}, nil, r.MTU())
	if err != nil {
		t.Fatal(err)
	}
	if err := r.startWithDevice(hostTun); err != nil {
		t.Fatal(err)
	}
	get := func(url string) (string, error) {
		c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: apps.DialContext, DisableKeepAlives: true}}
		resp, err := c.Get(url)
		if err != nil {
			return "", err
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		return string(b), err
	}
	dnsAsk := func(server string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c, err := apps.DialContext(ctx, "udp", net.JoinHostPort(server, "53"))
		if err != nil {
			return "", err
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write([]byte("q")); err != nil {
			return "", err
		}
		b := make([]byte, 100)
		n, err := c.Read(b)
		return string(b[:n]), err
	}

	// A public address goes out over the "normal network".
	if got, err := get("http://198.51.100.7/"); err != nil || got != "home" {
		t.Errorf("public address: got %q, %v", got, err)
	}
	// DNS to the VPN DNS address goes to the first DNS server, and the reply
	// comes back from the VPN DNS address.
	if got, err := dnsAsk(DNSIPv4); err != nil || got != "dns1:q" {
		t.Errorf("VPN DNS: got %q, %v", got, err)
	}
	// DNS straight to the home router's resolver is allowed (it is one of
	// the network's DNS servers); other home-network addresses are not.
	if got, err := dnsAsk("192.168.1.1"); err != nil || got != "dns1:q" {
		t.Errorf("home DNS server: got %q, %v", got, err)
	}
	began := time.Now()
	if got, err := get("http://192.168.1.20/"); err == nil {
		t.Errorf("home-network address reached: %q", got)
	} else if time.Since(began) > 2*time.Second {
		t.Errorf("home-network address refused only after %v, want a fast RST", time.Since(began))
	}
	if lab.dialed("tcp 192.168.1.20:80") {
		t.Error("the direct exit dialed a home-network address")
	}

	// New DNS servers apply in place, without replacing the exit.
	r.mu.Lock()
	before := r.tuns[DirectExit]
	r.mu.Unlock()
	if err := r.setDirect([]netip.Addr{netip.MustParseAddr("203.0.113.54")}, false, labOpts(lab)); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	after := r.tuns[DirectExit]
	r.mu.Unlock()
	if before != after {
		t.Error("a DNS change replaced the exit")
	}
	if got, err := dnsAsk(DNSIPv4); err != nil || got != "dns2:q" {
		t.Errorf("after the DNS change: got %q, %v", got, err)
	}

	var s Status
	if err := json.Unmarshal([]byte(r.StatusJSON()), &s); err != nil {
		t.Fatal(err)
	}
	if len(s.Tunnels) != 0 || s.Direct == nil || s.Direct.Country != DirectExit || s.Direct.Flows == 0 || s.Direct.IPv6 || s.DirectRefused == 0 {
		t.Errorf("status = %+v, direct = %+v", s, s.Direct)
	}
	if a := s.Apps; len(a) != 1 || a[0].UID != 10001 || a[0].RxBytes == 0 || a[0].TxBytes == 0 {
		t.Errorf("app counters = %+v", a)
	}

	// Turning IPv6 on replaces the exit; traffic keeps working through the new one.
	if err := r.setDirect([]netip.Addr{netip.MustParseAddr("203.0.113.53")}, true, labOpts(lab)); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	v6 := r.tuns[DirectExit].addr6.IsValid()
	r.mu.Unlock()
	if !v6 {
		t.Error("IPv6 not turned on")
	}
	if got, err := get("http://198.51.100.7/"); err != nil || got != "home" {
		t.Errorf("after replacing the exit: got %q, %v", got, err)
	}

	// Removing it drops the app's traffic (nothing reaches the network) and
	// forgets its mapping.
	r.RemoveDirect()
	r.RemoveDirect() // a second call is harmless
	if got, err := get("http://198.51.100.7/"); err == nil {
		t.Errorf("traffic after RemoveDirect: %q", got)
	}
	r.mu.Lock()
	_, mapped := r.uids[10001]
	r.mu.Unlock()
	if mapped {
		t.Error("uid still mapped to the removed exit")
	}
}

// A connection asked for just as the exit closes is dropped: close waits for
// every open one, so none may start behind its back.
func TestDirectExitDropsConnectionWhileClosing(t *testing.T) {
	r := NewRouter(nil, ownerAll(10001))
	defer r.Stop()
	asked, closed, handled, end := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	defer close(end)
	opts := defaultDirectOpts()
	opts.allow = func(netip.Addr) bool {
		close(asked)
		<-closed // the stack handles a new connection in a goroutine of its own, which can be this late
		return true
	}
	opts.dial = func(context.Context, string, string) (net.Conn, error) {
		<-end
		return nil, errors.New("closed")
	}
	if err := r.setDirect([]netip.Addr{netip.MustParseAddr("203.0.113.53")}, false, opts); err != nil {
		t.Fatal(err)
	}
	if err := r.SetUidMap("10001=" + DirectExit); err != nil {
		t.Fatal(err)
	}
	d := r.tuns[DirectExit].direct
	d.st.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(d.st, 0, directTCPQueued, func(req *tcp.ForwarderRequest) {
		defer close(handled)
		d.onTCP(req)
	}).HandlePacket)
	apps := startRouter(t, r)
	ctx, cancel := context.WithCancel(context.Background())
	dialled := make(chan struct{})
	go func() {
		defer close(dialled)
		if c, err := apps.DialContext(ctx, "tcp4", "198.51.100.7:80"); err == nil {
			_ = c.Close()
		}
	}()
	defer func() { cancel(); <-dialled }()
	<-asked
	r.Stop()
	close(closed)
	<-handled
	if n := d.active.Load(); n != 0 {
		t.Errorf("%d connections outlived the exit", n)
	}
}

// A server that answers just as the exit closes doesn't hold closing up. The
// handshake with the app then starts after the stack was closed, and left
// alone it would go on for two minutes.
func TestDirectExitClosesDuringLateHandshake(t *testing.T) {
	for name, end := range map[string]func(*Router){"Stop": (*Router).Stop, "RemoveDirect": (*Router).RemoveDirect} {
		for _, to := range []string{"198.51.100.7:80", "[2001:db8::7]:80"} {
			t.Run(name+" "+to, func(t *testing.T) {
				r := NewRouter(nil, ownerAll(10001))
				t.Cleanup(r.Stop)
				dialing := make(chan struct{})
				var other *gonet.TCPListener
				opts := defaultDirectOpts()
				opts.allow = func(netip.Addr) bool { return true }
				opts.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
					close(dialing)
					<-ctx.Done()
					// Ends once the stack's Close has listed what it aborts.
					_, _ = other.Accept()
					out, _ := net.Pipe()
					return out, nil
				}
				if err := r.setDirect(nil, true, opts); err != nil {
					t.Fatal(err)
				}
				if err := r.SetUidMap("10001=" + DirectExit); err != nil {
					t.Fatal(err)
				}
				d := r.tuns[DirectExit].direct
				var err error
				if other, err = gonet.ListenTCP(d.st, tcpip.FullAddress{Port: 1}, ipv4.ProtocolNumber); err != nil {
					t.Fatal(err)
				}
				hostTun, apps, err := testnet.CreateNetTUN([]netip.Addr{hostV4, hostV6}, nil, r.MTU())
				if err != nil {
					t.Fatal(err)
				}
				if err := r.startWithDevice(hostTun); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(context.Background())
				dialled := make(chan struct{})
				go func() {
					defer close(dialled)
					if c, err := apps.DialContext(ctx, "tcp", to); err == nil {
						_ = c.Close()
					}
				}()
				defer func() { cancel(); <-dialled }()
				select {
				case <-dialing:
				case <-time.After(20 * time.Second):
					t.Fatal("the app's connection never reached the exit")
				}
				ended := make(chan struct{})
				go func() { defer close(ended); end(r) }()
				select {
				case <-ended:
				case <-time.After(5 * time.Second):
					t.Fatal("still closing after 5 seconds")
				}
				if n := d.dialed.Load(); n != 1 {
					t.Errorf("%d connections opened, want the late one", n)
				}
				if n := d.active.Load(); n != 0 {
					t.Errorf("%d connections outlived the exit", n)
				}
			})
		}
	}
}

// busyExit is an exit whose stack sends many more packets than its queue
// holds, while the router takes none until take is closed. It returns what
// the router got, and a channel closed once all were sent.
func busyExit(t *testing.T, packets int, take <-chan struct{}) (d *directNet, got *atomic.Int64, sent <-chan struct{}) {
	t.Helper()
	got = &atomic.Int64{}
	pipe := newPipeTUN(directMTU, func(b []byte) {
		<-take
		if int64(b[0])<<8|int64(b[1]) == got.Load() { // in order
			got.Add(1)
		}
	})
	d, err := newDirectNet(pipe, []netip.Addr{netip.MustParseAddr("203.0.113.53")}, defaultDirectOpts(), nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range packets {
			var l stack.PacketBufferList
			l.PushBack(stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData([]byte{byte(i >> 8), byte(i)})}))
			_, _ = d.ep.WritePackets(l)
			l.Reset()
		}
	}()
	return d, got, done
}

// A router that falls behind slows the exit down and loses nothing: TCP takes
// many seconds to recover from a queue's worth of lost packets.
func TestDirectExitLosesNothingWhenBusy(t *testing.T) {
	const packets = 3000
	take := make(chan struct{})
	d, got, sent := busyExit(t, packets, take)
	defer d.close()
	select {
	case <-sent:
		t.Error("the stack didn't wait")
	case <-time.After(100 * time.Millisecond):
	}
	close(take)
	<-sent
	waitFor(t, "the packets", &lineLog{}, func() bool { return got.Load() == packets })
}

// Closing doesn't wait for a router that takes nothing.
func TestDirectExitClosesWhenBusy(t *testing.T) {
	take := make(chan struct{})
	d, _, sent := busyExit(t, 3000, take)
	time.Sleep(50 * time.Millisecond) // the queue fills up
	closed := make(chan struct{})
	go func() { defer close(closed); d.close() }()
	select {
	case <-sent:
	case <-time.After(5 * time.Second):
		t.Error("the stack is still waiting")
	}
	close(take)
	<-closed
}

func TestDirectExitNotACountry(t *testing.T) {
	r := NewRouter(nil, fakeOwner{})
	defer r.Stop()
	if err := r.AddTunnel(DirectExit, "[Interface]\n"); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Errorf("AddTunnel(%q) = %v, want reserved", DirectExit, err)
	}
	if err := r.SetDirect("", false); err != nil {
		t.Errorf("SetDirect before there is a network: %v", err)
	}
	if err := r.SetDirect("8.8.8.8, nonsense", false); err == nil {
		t.Error("SetDirect with a bad DNS server should fail")
	}
	if err := r.SetDirect("fe80::1%wlan0, 192.168.1.1, 192.168.1.1", true); err != nil {
		t.Fatal(err)
	}
	r.Rebind() // must skip the direct exit (it has no WireGuard device)
}

func TestParseDNSServers(t *testing.T) {
	got, err := parseDNSServers(" 192.168.1.1,fe80::1%wlan0 ,192.168.1.1,::ffff:1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	if s := joinAddrs(got); s != "192.168.1.1, fe80::1%wlan0, 1.1.1.1" {
		t.Errorf("got %s", s)
	}
	if got, err := parseDNSServers(" , "); err != nil || len(got) != 0 {
		t.Errorf("none: got %v, %v", got, err)
	}
	for _, bad := range []string{"0.0.0.0", "224.0.0.251", "1.2.3"} {
		if _, err := parseDNSServers(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestIsPublic(t *testing.T) {
	for a, want := range map[string]bool{
		"1.1.1.1": true, "198.51.100.7": true, "2606:4700::1111": true, "::ffff:8.8.8.8": true,
		"10.0.0.1": false, "172.16.0.1": false, "192.168.1.1": false, "fd00::1": false,
		"127.0.0.1": false, "::1": false, "169.254.1.1": false, "fe80::1": false,
		"224.0.0.251": false, "ff02::fb": false, "255.255.255.255": false, "0.0.0.0": false,
		DNSIPv4: false, HostIPv4: false,
		// Special-purpose ranges netip still calls global unicast.
		"0.1.2.3": false, "100.64.0.1": false, "100.127.255.254": false, "100.63.255.255": true, "100.128.0.1": true,
		"192.0.0.9": false, "198.18.0.1": false, "198.19.255.255": false, "198.20.0.1": true, "240.0.0.1": false,
		// NAT64 well-known prefix: judged by the IPv4 address inside it.
		"64:ff9b::808:808": true, "64:ff9b::c0a8:101": false, "64:ff9b::a00:1": false, "64:ff9b::6440:1": false,
	} {
		if got := isPublic(netip.MustParseAddr(a)); got != want {
			t.Errorf("isPublic(%s) = %v, want %v", a, got, want)
		}
	}
}

// FuzzDirectExit feeds arbitrary packets from a filtered app into the
// direct exit (gVisor stack included). Nothing may panic or hang; the lab
// network has no servers, so every dial fails.
func FuzzDirectExit(f *testing.F) {
	f.Add([]byte{0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 10, 111, 0, 2, 198, 51, 100, 7, 0x9c, 0x40, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		r := NewRouter(nil, ownerAll(10001))
		defer r.Stop()
		if err := r.setDirect([]netip.Addr{netip.MustParseAddr("203.0.113.53")}, true, labOpts(&directLab{})); err != nil {
			t.Fatal(err)
		}
		if err := r.SetUidMap("10001=" + DirectExit); err != nil {
			t.Fatal(err)
		}
		r.fromApps(slices.Clone(b))
	})
}

// ownerAll says every flow belongs to uid.
type ownerAll int

func (o ownerAll) OwnerUid(int, string, int, string, int) int { return int(o) }

// relayUDP ends a direct-exit UDP flow only when neither way has carried a
// datagram for idle: traffic one way keeps the other way open too.
func TestRelayUDPIdleCountsBothWays(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &directNet{conns: map[io.Closer]struct{}{}, udp: map[*udpFlow]struct{}{}}
		app, in := net.Pipe()
		out, server := net.Pipe()
		defer func() { _ = app.Close(); _ = server.Close() }()
		start := time.Now()
		var lasted time.Duration
		done := make(chan struct{})
		go func() {
			defer close(done)
			d.relayUDP(in, out, directDNSIdle)
			lasted = time.Since(start)
		}()
		pass := func(from, to net.Conn, msg string) {
			t.Helper()
			go func() { _, _ = from.Write([]byte(msg)) }()
			b := make([]byte, 64)
			n, err := to.Read(b)
			if err != nil || string(b[:n]) != msg {
				t.Fatalf("%q: got %q, %v", msg, b[:n], err)
			}
		}
		time.Sleep(directDNSIdle * 8 / 10)
		pass(app, server, "query")
		time.Sleep(directDNSIdle * 8 / 10)
		pass(server, app, "answer") // the app→server way has been quiet longer than idle
		last := time.Since(start)
		time.Sleep(directDNSIdle - time.Millisecond)
		select {
		case <-done:
			t.Fatal("relay ended before it was idle")
		default:
		}
		<-done
		if want := last + directDNSIdle; lasted != want {
			t.Fatalf("relay lasted %v, want %v", lasted, want)
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		if len(d.conns) != 0 {
			t.Fatalf("%d connections still tracked", len(d.conns))
		}
	})
}

func TestUDPIdleByPort(t *testing.T) {
	for port, want := range map[uint16]time.Duration{
		53: 10 * time.Second, 443: time.Minute, 1023: time.Minute, 1024: 2 * time.Minute, 51820: 2 * time.Minute,
	} {
		if got := udpIdle(port); got != want {
			t.Errorf("port %d: %v, want %v", port, got, want)
		}
	}
}

// At the limit, the UDP flow that has been quiet longest makes room, but none
// that a short idle time would have kept.
func TestQuietUDPMakesRoom(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &directNet{conns: map[io.Closer]struct{}{}, udp: map[*udpFlow]struct{}{}}
		relay := func() (app, server net.Conn, done chan struct{}) {
			app, in := net.Pipe()
			out, server := net.Pipe()
			done = make(chan struct{})
			if !d.reserve() {
				t.Fatal("no room")
			}
			go func() {
				defer close(done)
				if d.relayUDP(in, out, udpIdle(51820)) {
					d.release()
				}
			}()
			synctest.Wait()
			return app, server, done
		}
		ended := func(c chan struct{}) bool {
			synctest.Wait()
			select {
			case <-c:
				return true
			default:
				return false
			}
		}
		app1, server1, first := relay()
		time.Sleep(10 * time.Second)
		app2, server2, second := relay()
		defer func() {
			for _, c := range []net.Conn{app1, server1, app2, server2} {
				_ = c.Close()
			}
			<-first
			<-second
		}()
		d.active.Add(maxDirectConns - 2) // the others are busy

		time.Sleep(45 * time.Second)
		if d.reserve() || ended(first) {
			t.Fatal("a flow quiet for under a minute made room")
		}
		time.Sleep(10 * time.Second) // now 65 and 55 seconds
		if !d.reserve() || !ended(first) || ended(second) {
			t.Fatal("the flow quiet for over a minute didn't make room")
		}
		if n := d.active.Load(); n != maxDirectConns {
			t.Errorf("%d connections counted, want %d", n, maxDirectConns)
		}
		if d.reserve() {
			t.Error("over the limit")
		}
		d.release()
	})
}

// The first DNS server is dead: lookups move on to the next one, as Android's
// own resolver does for apps outside the VPN, and stay there.
func TestDirectExitUsesTheNextDNSServer(t *testing.T) {
	tcpDNS, udpDNS := startLabServers(t, "home", "dns2")
	lab := &directLab{to: map[string]string{
		"udp 203.0.113.53:53": silentPeer(t),
		"udp 203.0.113.54:53": udpDNS,
		"tcp 203.0.113.54:53": tcpDNS, // nothing takes TCP on the first
	}}
	r := NewRouter(nil, ownerAll(10001))
	defer r.Stop()
	if err := r.setDirect([]netip.Addr{netip4("203.0.113.53"), netip4("203.0.113.54")}, false, labOpts(lab)); err != nil {
		t.Fatal(err)
	}
	if err := r.SetUidMap("10001=" + DirectExit); err != nil {
		t.Fatal(err)
	}
	apps := startRouter(t, r)
	ask := func(wait time.Duration) (string, error) {
		c, err := apps.DialUDP(nil, &net.UDPAddr{IP: net.ParseIP(DNSIPv4), Port: 53})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(wait))
		if _, err := c.Write([]byte("q1 lookup")); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 100)
		n, err := c.Read(b)
		return string(b[:n]), err
	}
	// Android's resolver waits 5 s for an answer before it asks again.
	if got, err := ask(4 * time.Second); err != nil || got != "dns2:q1 lookup" {
		t.Fatalf("first lookup: %q, %v", got, err)
	}
	time.Sleep(dnsGiveUp) // by then the first server counts as dead
	began := time.Now()
	if got, err := ask(4 * time.Second); err != nil || got != "dns2:q1 lookup" {
		t.Fatalf("second lookup: %q, %v", got, err)
	}
	if d := time.Since(began); d > 500*time.Millisecond {
		t.Errorf("second lookup took %v: the dead server is still asked first", d)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	c, err := apps.DialContext(ctx, "tcp4", DNSIPv4+":53")
	if err != nil {
		t.Fatalf("over TCP: %v", err)
	}
	_ = c.Close()
}
