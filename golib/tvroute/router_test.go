package tvroute

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/legogit007/tv-router/golib/filter"
	"github.com/legogit007/tv-router/golib/internal/testnet"
	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
)

// ---- checksum tests -------------------------------------------------------

// l4Checksum computes a TCP/UDP checksum from scratch (RFC 9293 3.1,
// RFC 768, RFC 8200 8.1) to compare against the incremental update.
func l4Checksum(p pkt) uint16 {
	b := p.b
	seg := b[p.l4:]
	var pseudo []byte
	pseudo = append(pseudo, p.src.AsSlice()...)
	pseudo = append(pseudo, p.dst.AsSlice()...)
	if p.v6 {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(seg)))
		pseudo = append(pseudo, l[:]...)
		pseudo = append(pseudo, 0, 0, 0, p.proto)
	} else {
		pseudo = append(pseudo, 0, p.proto, byte(len(seg)>>8), byte(len(seg)))
	}
	tmp := append([]byte(nil), seg...)
	off := p.l4ChecksumOffset() - p.l4
	tmp[off], tmp[off+1] = 0, 0
	s := uint32(onesSum(pseudo, 0))
	s += uint32(onesSum(tmp, 0))
	for s>>16 != 0 {
		s = (s & 0xffff) + (s >> 16)
	}
	return ^uint16(s)
}

func buildPacket(t testing.TB, v6 bool, proto uint8, src, dst string, sport, dport uint16, payload []byte) []byte {
	t.Helper()
	l4len := 8
	if proto == protoTCP {
		l4len = 20
	}
	var b []byte
	if v6 {
		b = make([]byte, 40+l4len+len(payload))
		b[0] = 6 << 4
		binary.BigEndian.PutUint16(b[4:], uint16(l4len+len(payload)))
		b[6] = proto
		b[7] = 64
		copy(b[8:], netip.MustParseAddr(src).AsSlice())
		copy(b[24:], netip.MustParseAddr(dst).AsSlice())
	} else {
		b = make([]byte, 20+l4len+len(payload))
		b[0] = 4<<4 | 5
		binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
		b[8] = 64
		b[9] = proto
		copy(b[12:], netip.MustParseAddr(src).AsSlice())
		copy(b[16:], netip.MustParseAddr(dst).AsSlice())
		ipv4HeaderChecksum(b[:20])
	}
	p, ok := parse(b)
	if !ok {
		t.Fatal("parse failed on built packet")
	}
	binary.BigEndian.PutUint16(b[p.l4:], sport)
	binary.BigEndian.PutUint16(b[p.l4+2:], dport)
	if proto == protoTCP {
		b[p.l4+12] = 5 << 4
	} else {
		binary.BigEndian.PutUint16(b[p.l4+4:], uint16(l4len+len(payload)))
	}
	copy(b[p.l4+l4len:], payload)
	p, _ = parse(b)
	binary.BigEndian.PutUint16(b[p.l4ChecksumOffset():], l4Checksum(p))
	return b
}

func TestRewriteKeepsChecksumsValid(t *testing.T) {
	cases := []struct {
		v6       bool
		proto    uint8
		src, dst string
		newSrc   string
		newDst   string
	}{
		{false, protoTCP, "10.111.0.2", "93.184.216.34", "10.2.0.2", ""},
		{false, protoUDP, "10.111.0.2", "10.111.0.53", "10.2.0.2", "10.2.0.1"},
		{true, protoTCP, "fd00:6d31:7476::2", "2606:4700::1111", "2001:db8:2::2", ""},
		{true, protoUDP, "2001:db8:2::2", "2606:4700::1111", "", "fd00:6d31:7476::2"},
	}
	for _, c := range cases {
		b := buildPacket(t, c.v6, c.proto, c.src, c.dst, 40000, 443, []byte("hello, odd length"))
		p, _ := parse(b)
		if c.newSrc != "" {
			p.setSrc(netip.MustParseAddr(c.newSrc))
		}
		if c.newDst != "" {
			p.setDst(netip.MustParseAddr(c.newDst))
		}
		p2, ok := parse(b)
		if !ok {
			t.Fatalf("%+v: reparse failed", c)
		}
		got := binary.BigEndian.Uint16(b[p2.l4ChecksumOffset():])
		if want := l4Checksum(p2); got != want && (got != 0xffff || want != 0) {
			t.Errorf("%+v: L4 checksum %04x, want %04x", c, got, want)
		}
		if !c.v6 && onesSum(b[:20], 0) != 0xffff {
			t.Errorf("%+v: bad IPv4 header checksum", c)
		}
	}
}

func TestTCPResetIsValid(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		src, dst := "10.111.0.2", DNSIPv4
		if v6 {
			src, dst = HostIPv6, "fd00:6d31:7476::53"
		}
		syn := buildPacket(t, v6, protoTCP, src, dst, 40000, 853, nil)
		p, _ := parse(syn)
		binary.BigEndian.PutUint32(syn[p.l4+4:], 1000) // seq
		syn[p.l4+13] = 0x02                            // SYN
		p, _ = parse(syn)
		rst := tcpReset(p)
		r, ok := parse(rst)
		if !ok {
			t.Fatalf("v6=%v: RST does not parse", v6)
		}
		if r.src != p.dst || r.dst != p.src || r.sport != 853 || r.dport != 40000 {
			t.Errorf("v6=%v: RST addressing wrong: %+v", v6, r)
		}
		h := rst[r.l4:]
		if h[13] != 0x14 || binary.BigEndian.Uint32(h[8:]) != 1001 {
			t.Errorf("v6=%v: flags %#x ack %d, want RST|ACK ack 1001", v6, h[13], binary.BigEndian.Uint32(h[8:]))
		}
		if got, want := binary.BigEndian.Uint16(h[16:]), l4Checksum(r); got != want {
			t.Errorf("v6=%v: checksum %04x want %04x", v6, got, want)
		}
		rst[r.l4+13] = 0x04
		if again, _ := parse(rst); tcpReset(again) != nil {
			t.Errorf("v6=%v: answered a RST", v6)
		}
	}
}

func TestParseRejects(t *testing.T) {
	icmp := buildPacket(t, false, protoUDP, "10.0.0.1", "10.0.0.2", 1, 2, nil)
	icmp[9] = 1 // ICMP
	frag := buildPacket(t, false, protoUDP, "10.0.0.1", "10.0.0.2", 1, 2, nil)
	binary.BigEndian.PutUint16(frag[6:], 5) // fragment offset 5
	short := buildPacket(t, false, protoTCP, "10.0.0.1", "10.0.0.2", 1, 2, nil)[:30]
	for name, b := range map[string][]byte{"icmp": icmp, "fragment": frag, "truncated": short, "empty": nil} {
		if _, ok := parse(b); ok {
			t.Errorf("%s: parse accepted it", name)
		}
	}
}

func FuzzParseAndRewrite(f *testing.F) {
	f.Add([]byte{0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 0, 1, 0, 2, 0, 8, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		p, ok := parse(b)
		if !ok {
			return
		}
		if p.v6 {
			p.setSrc(hostV6)
		} else {
			p.setSrc(hostV4)
			p.setDst(dnsV4)
		}
	})
}

// ---- end-to-end: one TUN, two WireGuard tunnels, routing by owner UID ------

func genKey(t *testing.T) (privB64, pubB64, privHex, pubHex string) {
	t.Helper()
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		t.Fatal(err)
	}
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(priv[:]), base64.StdEncoding.EncodeToString(pub),
		hex.EncodeToString(priv[:]), hex.EncodeToString(pub)
}

// startFakeServer stands in for one WireGuard server: HTTP on 10.0.0.1:80 and
// :81 and a UDP "DNS" on 10.0.0.1:53, each answering with exitIP.
func startFakeServer(t *testing.T, exitIP, clientPubHex string) (serverPubB64, port string) {
	t.Helper()
	_, pubB64, privHex, _ := genKey(t)
	tunDev, tnet, err := testnet.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "server: "))
	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=0\npublic_key=%s\nallowed_ip=10.0.0.2/32\n", privHex, clientPubHex)); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dev.Close)
	dump, _ := dev.IpcGet()
	for line := range strings.SplitSeq(dump, "\n") {
		if v, ok := strings.CutPrefix(line, "listen_port="); ok {
			port = v
		}
	}
	for _, p := range []int{80, 81} {
		ln, err := tnet.ListenTCP(&net.TCPAddr{Port: p})
		if err != nil {
			t.Fatal(err)
		}
		go func() { // returns when the listener closes at cleanup
			_ = http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, exitIP) }))
		}()
		t.Cleanup(func() { _ = ln.Close() })
	}
	uc, err := tnet.ListenUDP(&net.UDPAddr{Port: 53})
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
			_, _ = uc.WriteTo(append([]byte(exitIP+":"), buf[:n]...), from) // a lost reply fails the test's read
		}
	}()
	return pubB64, port
}

// fakeOwner plays getConnectionOwnerUid: the "app" is chosen by remote port.
type fakeOwner map[int]int

func (f fakeOwner) OwnerUid(_ int, _ string, _ int, _ string, rport int) int {
	if uid, ok := f[rport]; ok {
		return uid
	}
	return -1
}

func TestRoutesEachAppToItsCountry(t *testing.T) {
	owner := fakeOwner{80: 10001, 53: 10002, 81: 10002, 82: 10003}
	r := NewRouter(nil, owner)
	defer r.Stop()

	for _, c := range []struct{ country, exit string }{{"UK", "198.51.100.44"}, {"IN", "203.0.113.20"}} {
		cPriv, _, _, cPubHex := genKey(t)
		sPub, port := startFakeServer(t, c.exit, cPubHex)
		// Same Address and DNS in both, as WireGuard configs can have.
		conf := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\nDNS = 10.0.0.1\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:%s\n", cPriv, sPub, port)
		if err := r.AddTunnel(c.country, conf); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.mapUID(10001, "UK"); err != nil {
		t.Fatal(err)
	}
	if err := r.mapUID(10002, "IN"); err != nil {
		t.Fatal(err)
	}
	if err := r.mapUID(10003, "US"); err == nil {
		t.Fatal("mapping to a missing tunnel should fail")
	}

	// The "phone side": a netstack holding the TUN address, standing in for
	// Android's kernel TUN. Its tun.Device Read = packets apps send.
	hostTun, apps, err := testnet.CreateNetTUN([]netip.Addr{hostV4}, nil, r.MTU())
	if err != nil {
		t.Fatal(err)
	}
	if err := r.startWithDevice(hostTun); err != nil {
		t.Fatal(err)
	}

	appsNet := apps // which "phone side" the requests come from
	get := func(port int) (string, error) {
		c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: appsNet.DialContext, DisableKeepAlives: true}}
		resp, err := c.Get(fmt.Sprintf("http://10.0.0.1:%d/", port))
		if err != nil {
			return "", err
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		return string(b), err
	}
	if got, err := get(80); err != nil || got != "198.51.100.44" {
		t.Errorf("uid 10001 (UK): got %q, %v", got, err)
	}
	if got, err := get(81); err != nil || got != "203.0.113.20" {
		t.Errorf("uid 10002 (IN): got %q, %v", got, err)
	}

	// DNS to the VPN's DNS address goes to the owning app's tunnel, and the
	// reply comes back from the VPN DNS address (a connected UDP socket
	// would discard it otherwise).
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dc, err := apps.DialContext(ctx, "udp", net.JoinHostPort(DNSIPv4, "53"))
	if err != nil {
		t.Fatal(err)
	}
	if err := dc.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := dc.Write([]byte("q")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 100)
	n, err := dc.Read(buf)
	if err != nil || string(buf[:n]) != "203.0.113.20:q" {
		t.Errorf("DNS via IN: got %q, %v", buf[:n], err)
	}
	_ = dc.Close()

	// Private DNS "automatic" probes TCP 853 on the VPN DNS address; it
	// must be refused at once, not left to time out.
	began := time.Now()
	_, err = apps.DialContext(ctx, "tcp", net.JoinHostPort(DNSIPv4, "853"))
	if err == nil || !strings.Contains(err.Error(), "refused") || time.Since(began) > 2*time.Second {
		t.Errorf("TCP 853 to VPN DNS: err=%v after %v, want fast 'connection refused'", err, time.Since(began))
	}

	// An app with no country must not get through anywhere.
	if got, err := get(82); err == nil {
		t.Errorf("unmapped uid reached a server: %q", got)
	}

	// Rebinding (network change) must keep both tunnels working.
	r.Rebind()
	if got, err := get(80); err != nil || got != "198.51.100.44" {
		t.Errorf("after Rebind, UK: got %q, %v", got, err)
	}
	// Route change without a gap: a new VPN interface replaces the
	// old one while every WireGuard tunnel stays up.
	hostTun2, apps2, err := testnet.CreateNetTUN([]netip.Addr{hostV4}, nil, r.MTU())
	if err != nil {
		t.Fatal(err)
	}
	if err := r.replaceHost(hostTun2); err != nil {
		t.Fatal(err)
	}
	appsNet = apps2
	if got, err := get(80); err != nil || got != "198.51.100.44" {
		t.Errorf("after ReplaceTUN, UK: got %q, %v", got, err)
	}
	appsNet = apps
	if got, err := get(80); err == nil {
		t.Errorf("old interface still carries traffic after ReplaceTUN: %q", got)
	}
	appsNet = apps2
	// Moving an app to another country takes effect on its next flow.
	if err := r.SetUidMap("10001=IN\n10002=IN"); err != nil {
		t.Fatal(err)
	}
	if got, err := get(80); err != nil || got != "203.0.113.20" {
		t.Errorf("uid 10001 moved to IN: got %q, %v", got, err)
	}
	if err := r.SetUidMap("10001=UK\n10002=IN"); err != nil {
		t.Fatal(err)
	}

	if ValidateConfig("[Interface]\nPrivateKey = x\n") == nil {
		t.Error("ValidateConfig accepted a bad config")
	}

	var s Status
	if err := json.Unmarshal([]byte(r.StatusJSON()), &s); err != nil {
		t.Fatal(err)
	}
	if len(s.Tunnels) != 2 || s.UnroutedPkts == 0 || s.DoTRefused == 0 {
		t.Errorf("status = %+v", s)
	}
	for _, ts := range s.Tunnels {
		if ts.HandshakeAgeSec < 0 || ts.Flows == 0 || (ts.Country == "IN" && ts.DNSFlows == 0) {
			t.Errorf("%s: %+v", ts.Country, ts)
		}
	}
	// Per-app counters: both routed apps sent and received real traffic.
	got := map[int]AppStatus{}
	for _, a := range s.Apps {
		got[a.UID] = a
	}
	for _, uid := range []int{10001, 10002} {
		if a := got[uid]; a.RxBytes == 0 || a.TxBytes == 0 {
			t.Errorf("app %d counters = %+v, want rx and tx > 0", uid, a)
		}
	}
}

// swapOwner plays getConnectionOwnerUid for one app at a time: whichever
// uid is set owns every socket.
type swapOwner struct{ uid atomic.Int64 }

func (o *swapOwner) OwnerUid(int, string, int, string, int) int { return int(o.uid.Load()) }

// A port one app used for a DNS lookup can be handed to another app right
// after. The second app's lookup must go out its own country, not follow
// the first app's flow (the flow key holds no uid).
func TestReusedPortFollowsNewOwner(t *testing.T) {
	owner := &swapOwner{}
	r := NewRouter(nil, owner)
	defer r.Stop()
	for _, c := range []struct{ country, exit string }{{"UK", "198.51.100.44"}, {"IN", "203.0.113.20"}} {
		cPriv, _, _, cPubHex := genKey(t)
		sPub, port := startFakeServer(t, c.exit, cPubHex)
		conf := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\nDNS = 10.0.0.1\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:%s\n", cPriv, sPub, port)
		if err := r.AddTunnel(c.country, conf); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.SetUidMap("10001=UK\n10002=IN"); err != nil {
		t.Fatal(err)
	}
	hostTun, apps, err := testnet.CreateNetTUN([]netip.Addr{hostV4}, nil, r.MTU())
	if err != nil {
		t.Fatal(err)
	}
	if err := r.startWithDevice(hostTun); err != nil {
		t.Fatal(err)
	}
	lookup := func() string {
		t.Helper()
		laddr := &net.UDPAddr{IP: hostV4.AsSlice(), Port: 40053}
		raddr := &net.UDPAddr{IP: net.ParseIP(DNSIPv4), Port: 53}
		c, err := apps.DialUDP(laddr, raddr)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write([]byte("q")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 100)
		n, err := c.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		return string(buf[:n])
	}
	owner.uid.Store(10001)
	if got := lookup(); got != "198.51.100.44:q" {
		t.Fatalf("first app (UK): got %q", got)
	}
	owner.uid.Store(10002) // same local port, now another app's
	if got := lookup(); got != "203.0.113.20:q" {
		t.Errorf("second app on the reused port: got %q, want its own country (IN)", got)
	}
	var s Status
	if err := json.Unmarshal([]byte(r.StatusJSON()), &s); err != nil {
		t.Fatal(err)
	}
	if s.Reowned != 1 {
		t.Errorf("reowned = %d, want 1", s.Reowned)
	}
}

// Only packets that may come from a new socket cost an owner lookup.
func TestOwnerMayHaveChanged(t *testing.T) {
	now := time.Now().Unix()
	tcp := func(flags byte) pkt {
		b := buildPacket(t, false, protoTCP, "10.111.0.2", "192.0.2.1", 40000, 443, nil)
		p, _ := parse(b)
		b[p.l4+13] = flags
		return p
	}
	f := &flow{}
	f.lastSeen.Store(now)
	for _, c := range []struct {
		flags byte
		want  bool
	}{{0x02, true}, {0x12, false}, {0x10, false}, {0x18, false}, {0x11, false}} {
		if got := ownerMayHaveChanged(f, tcp(c.flags), now); got != c.want {
			t.Errorf("TCP flags %#x: got %v, want %v", c.flags, got, c.want)
		}
	}
	udp, _ := parse(buildPacket(t, false, protoUDP, "10.111.0.2", "10.111.0.53", 40000, 53, []byte("q")))
	if ownerMayHaveChanged(f, udp, now) {
		t.Error("UDP in a busy flow: re-checked")
	}
	if !ownerMayHaveChanged(f, udp, now+udpRecheck) {
		t.Error("UDP after a quiet spell: not re-checked")
	}
	f.told.Store(now)
	for range 2 { // the first may be the old app's
		if !ownerMayHaveChanged(f, udp, now) {
			t.Error("after an answer: not re-checked")
		}
	}
	f.lastSeen.Store(now + udpRecheck + 1)
	if ownerMayHaveChanged(f, udp, now+udpRecheck+1) {
		t.Error("re-checked long after an answer")
	}
}

// connect opens a TCP connection from port 41000 at sequence number isn and
// sends a ClientHello for sni. It reports whether the ClientHello was
// forwarded, and returns what was written back to the app.
func connect(t *testing.T, r *Router, tn *tunnel, h *hostCapture, isn uint32, sni string) (bool, [][]byte) {
	t.Helper()
	r.fromApps(tcpAt(t, "203.0.113.7", 41000, 443, 0x02, isn, nil))
	drain(tn)
	h.take()
	r.fromApps(tcpAt(t, "203.0.113.7", 41000, 443, 0x18, isn+1, clientHello(t, sni)))
	return len(drain(tn)) == 1, h.take()
}

func TestReusedPortIsFilteredAgain(t *testing.T) {
	r, tn, h := labRouter(t, fullConf)
	if sent, _ := connect(t, r, tn, h, 1000, "video.example.org"); !sent {
		t.Fatal("first connection: allowed ClientHello dropped")
	}
	sent, back := connect(t, r, tn, h, 900000, "tracker.example")
	if sent {
		t.Fatal("listed ClientHello forwarded on a reused port")
	}
	if len(back) != 1 || back[0][20+13]&0x04 == 0 {
		t.Fatal("no RST to the app")
	}
}

func TestReusedPortAfterBlockIsOpen(t *testing.T) {
	r, tn, h := labRouter(t, fullConf)
	if sent, _ := connect(t, r, tn, h, 1000, "tracker.example"); sent {
		t.Fatal("first connection: listed ClientHello forwarded")
	}
	if sent, _ := connect(t, r, tn, h, 900000, "video.example.org"); !sent {
		t.Fatal("new connection on a reused port still blocked")
	}
}

// A flow first seen mid-connection has no SYN to compare with.
func TestReusedPortAfterMidStreamFlow(t *testing.T) {
	r, tn, h := labRouter(t, fullConf)
	r.fromApps(tcpAt(t, "203.0.113.7", 41000, 443, 0x18, 5000, clientHello(t, "video.example.org")))
	if sent, _ := connect(t, r, tn, h, 900000, "tracker.example"); sent {
		t.Fatal("listed ClientHello forwarded on a reused port")
	}
}

func TestResentSYNKeepsFlow(t *testing.T) {
	r, _, _ := labRouter(t, fullConf)
	key := flowKey{protoTCP, 41000, netip4("203.0.113.7"), 443}
	r.fromApps(tcpAt(t, "203.0.113.7", 41000, 443, 0x02, 1000, nil))
	first := r.flows[key]
	r.fromApps(tcpAt(t, "203.0.113.7", 41000, 443, 0x02, 1000, nil))
	if first == nil || r.flows[key] != first {
		t.Fatal("a resent SYN replaced the flow")
	}
}

// The first message of a TCP connection is read as DNS on port 53, afresh for
// every connection a resolver's reused port carries.
func TestReusedPortDNSOverTCPIsFilteredAgain(t *testing.T) {
	r, tn, h := labRouter(t, fullConf)
	ask := func(isn uint32, name string) (bool, [][]byte) {
		t.Helper()
		r.fromApps(tcpAt(t, DNSIPv4, 41000, 53, tcpSYN, isn, nil))
		drain(tn)
		h.take()
		m := dnsQuery(name, filter.TypeA)
		data := append(binary.BigEndian.AppendUint16(nil, uint16(len(m))), m...)
		r.fromApps(tcpAt(t, DNSIPv4, 41000, 53, 0x18, isn+1, data))
		return len(drain(tn)) == 1, h.take()
	}
	refused := func(isn uint32) {
		t.Helper()
		sent, back := ask(isn, "tracker.example")
		if sent {
			t.Fatal("listed name forwarded")
		}
		if len(back) != 1 || back[0][20+13]&0x04 == 0 {
			t.Fatal("no RST to the app")
		}
	}
	refused(1000)
	if sent, _ := ask(900000, "video.example.org"); !sent {
		t.Fatal("clean name on a reused port not forwarded")
	}
	refused(1800000)
}

// A lookup that finds no owner says nothing about a change of owner, so the
// new connection stays with the app that had the port.
func TestReusedPortKeepsOwnerWhenLookupFails(t *testing.T) {
	r, tn, _ := labRouter(t, fullConf)
	owner := &swapOwner{}
	owner.uid.Store(10001)
	r.owner = owner
	key := flowKey{protoTCP, 41000, netip4("203.0.113.7"), 443}
	r.fromApps(tcpAt(t, "203.0.113.7", 41000, 443, tcpSYN, 1000, nil))
	first := r.flows[key]
	drain(tn)
	owner.uid.Store(-1)
	r.fromApps(tcpAt(t, "203.0.113.7", 41000, 443, tcpSYN, 900000, nil))
	f := r.flows[key]
	if first == nil || f == nil || f == first {
		t.Fatal("no new flow for the new connection")
	}
	if f.uid != 10001 || len(drain(tn)) != 1 {
		t.Fatalf("uid %d, want 10001 with its SYN forwarded", f.uid)
	}
	if n := r.reowned.Load(); n != 0 {
		t.Fatalf("reowned = %d, want 0", n)
	}
}

// An app on the normal connection had the port. Without knowing who has it
// now, sending it out the same way could show a routed app's real address.
func TestUnknownOwnerNeverInheritsTheNormalConnection(t *testing.T) {
	r, tn, _ := labRouter(t, "off")
	tn.direct = &directNet{} // tn stands in for the direct exit
	owner := &swapOwner{}
	owner.uid.Store(10001)
	r.owner = owner
	r.fromApps(tcpAt(t, "203.0.113.7", 41000, 443, tcpSYN, 1000, nil))
	r.fromApps(udpFromApp(t, 41001))
	if n := len(drain(tn)); n != 2 {
		t.Fatalf("%d packets sent, want 2", n)
	}
	owner.uid.Store(-1)
	r.flows[flowKey{protoUDP, 41001, netip4("203.0.113.9"), 443}].told.Store(time.Now().Unix())
	r.fromApps(tcpAt(t, "203.0.113.7", 41000, 443, tcpSYN, 900000, nil))
	r.fromApps(udpFromApp(t, 41001))
	if n := len(drain(tn)); n != 0 {
		t.Fatalf("%d packets of an unknown app sent over the normal connection", n)
	}
}
