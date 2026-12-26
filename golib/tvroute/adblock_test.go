package tvroute

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/legogit007/tv-router/golib/filter"
	"golang.zx2c4.com/wireguard/tun"
	"net/netip"
)

// hostCapture is a fake VpnService TUN that records what the router writes.
type hostCapture struct {
	mu  sync.Mutex
	got [][]byte
}

func (h *hostCapture) File() *os.File                         { return nil }
func (h *hostCapture) Read([][]byte, []int, int) (int, error) { select {} }
func (h *hostCapture) Write(b [][]byte, off int) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, x := range b {
		h.got = append(h.got, append([]byte(nil), x[off:]...))
	}
	return len(b), nil
}
func (h *hostCapture) MTU() (int, error)        { return 1500, nil }
func (h *hostCapture) Name() (string, error)    { return "cap", nil }
func (h *hostCapture) Events() <-chan tun.Event { return nil }
func (h *hostCapture) Close() error             { return nil }
func (h *hostCapture) BatchSize() int           { return 1 }
func (h *hostCapture) take() [][]byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	g := h.got
	h.got = nil
	return g
}

func pushed(tn *tunnel) int { return len(tn.pipe.out) }
func drain(tn *tunnel) [][]byte {
	var out [][]byte
	for {
		select {
		case b := <-tn.pipe.out:
			out = append(out, *b)
		default:
			return out
		}
	}
}

func labRouter(t *testing.T, conf string) (*Router, *tunnel, *hostCapture) {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "block.txt"), "ads.example.com\ntracker.example\n")
	writeFile(t, filepath.Join(dir, "allow.txt"), "ok.ads.example.com\n")
	writeFile(t, filepath.Join(dir, "doh.txt"), "dns.example\n198.51.100.53\n2001:db8::53 # comment\n")
	r := NewRouter(nil, &countingOwner{uid: 10001})
	tn := fakeTunnel(r, "UK")
	tn.dns4 = netip4("10.2.0.1")
	if err := r.SetUidMap("10001=UK"); err != nil {
		t.Fatal(err)
	}
	h := &hostCapture{}
	r.host = h
	if conf != "off" {
		if err := r.LoadBlocklists(filepath.Join(dir, "block.txt"), filepath.Join(dir, "allow.txt"), filepath.Join(dir, "doh.txt")); err != nil {
			t.Fatal(err)
		}
	}
	return r, tn, h
}

const fullConf = "on"

func dnsQuery(name string, typ uint16) []byte {
	m := []byte{0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for l := range strings.SplitSeq(name, ".") {
		m = append(m, byte(len(l)))
		m = append(m, l...)
	}
	m = append(m, 0)
	m = binary.BigEndian.AppendUint16(m, typ)
	return binary.BigEndian.AppendUint16(m, 1)
}

func TestDNSBlockAnswersLocally(t *testing.T) {
	r, tn, h := labRouter(t, fullConf)
	r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 40000, 53, dnsQuery("x.ads.example.com", filter.TypeA)))
	if pushed(tn) != 0 {
		t.Fatal("blocked query reached the tunnel")
	}
	got := h.take()
	if len(got) != 1 {
		t.Fatalf("%d replies", len(got))
	}
	p, ok := parse(got[0])
	if !ok || p.src.String() != DNSIPv4 || p.sport != 53 || p.dport != 40000 || l4Checksum(p) != binary.BigEndian.Uint16(got[0][p.l4+6:]) {
		t.Fatalf("bad reply packet %+v", p)
	}
	resp, ok := filter.ParseResponse(got[0][p.l4+8:])
	if !ok || len(resp.Addrs) != 1 || !resp.Addrs[0].IsUnspecified() || resp.Q.ID != 0xabcd {
		t.Fatalf("%+v", resp)
	}
	// allowlisted subdomain and an unlisted name go to the tunnel
	r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 40001, 53, dnsQuery("ok.ads.example.com", filter.TypeA)))
	r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 40002, 53, dnsQuery("video.example.com", filter.TypeA)))
	if pushed(tn) != 2 || len(h.take()) != 0 {
		t.Fatal("allowed queries not forwarded")
	}
	// HTTPS records are answered empty (no ECH keys reach the app)
	r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 40003, 53, dnsQuery("video.example.com", filter.TypeHTTPS)))
	if got := h.take(); len(got) != 1 {
		t.Fatal("HTTPS query not stripped")
	}
}

func TestFilterOffChangesNothing(t *testing.T) {
	r, tn, h := labRouter(t, "off")
	r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 40000, 53, dnsQuery("ads.example.com", filter.TypeA)))
	r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, "203.0.113.9", 40001, 443, []byte{0xc0, 0, 0, 0, 1, 0, 0, 0}))
	r.fromApps(tcpSeg(t, 40002, 853, 0x02, nil))
	if pushed(tn) != 3 || len(h.take()) != 0 {
		t.Fatalf("pushed %d", pushed(tn))
	}
}

// tcpSeq numbers each test connection's segments the way a TCP stack does:
// the SYN takes sequence 1000, its data starts at 1001.
var tcpSeq = struct {
	sync.Mutex
	next map[string]uint32
}{next: map[string]uint32{}}

func tcpSeg(t *testing.T, sport, dport uint16, flags byte, data []byte) []byte {
	return tcpTo(t, "203.0.113.7", sport, dport, flags, data)
}

func tcpTo(t *testing.T, dst string, sport, dport uint16, flags byte, data []byte) []byte {
	b := buildPacket(t, false, protoTCP, HostIPv4, dst, sport, dport, data)
	p, _ := parse(b)
	b[p.l4+13] = flags
	k := t.Name() + "|" + dst + "|" + string(rune(sport))
	tcpSeq.Lock()
	seq, ok := tcpSeq.next[k]
	if !ok {
		seq = 1000
		if flags&0x02 == 0 {
			seq = 1001
		}
	}
	n := uint32(len(data))
	if flags&0x02 != 0 {
		n++
	}
	tcpSeq.next[k] = seq + n
	tcpSeq.Unlock()
	binary.BigEndian.PutUint32(b[p.l4+4:], seq)
	return b
}

// tcpAt is a segment with an explicit sequence number.
func tcpAt(t *testing.T, dst string, sport, dport uint16, flags byte, seq uint32, data []byte) []byte {
	b := buildPacket(t, false, protoTCP, HostIPv4, dst, sport, dport, data)
	p, _ := parse(b)
	b[p.l4+13] = flags
	binary.BigEndian.PutUint32(b[p.l4+4:], seq)
	return b
}

func clientHello(t testing.TB, sni string) []byte {
	c, s := net.Pipe()
	go func() {
		cl := tls.Client(c, &tls.Config{ServerName: sni})
		_ = cl.SetDeadline(time.Now().Add(2 * time.Second)) // net.Pipe: never fails
		_ = cl.Handshake()                                  // fails once the reader stops; only the ClientHello is wanted
		_ = c.Close()
	}()
	var buf bytes.Buffer
	_ = s.SetReadDeadline(time.Now().Add(2 * time.Second))
	b := make([]byte, 4096)
	for buf.Len() < 5 || buf.Len() < 5+int(binary.BigEndian.Uint16(buf.Bytes()[3:])) {
		n, err := s.Read(b)
		buf.Write(b[:n])
		if err != nil {
			break
		}
	}
	_ = s.Close()
	return buf.Bytes()
}

func TestSNIBlockAcrossSegments(t *testing.T) {
	r, tn, h := labRouter(t, fullConf)
	ch := clientHello(t, "pixel.tracker.example")
	r.fromApps(tcpSeg(t, 41000, 443, 0x02, nil)) // SYN
	r.fromApps(tcpSeg(t, 41000, 443, 0x18, ch[:60]))
	if pushed(tn) != 2 || len(h.take()) != 0 {
		t.Fatal("first segment should pass while the SNI isn't known")
	}
	r.fromApps(tcpSeg(t, 41000, 443, 0x18, ch[60:]))
	if pushed(tn) != 2 {
		t.Fatal("segment with blocked SNI was forwarded")
	}
	got := h.take()
	if len(got) != 1 || got[0][20+13]&0x04 == 0 {
		t.Fatal("no RST to the app")
	}
	r.fromApps(tcpSeg(t, 41000, 443, 0x10, []byte("more")))
	if pushed(tn) != 2 {
		t.Fatal("blocked flow kept sending")
	}
	// an allowed name passes whole
	ok := clientHello(t, "video.example.com")
	r.fromApps(tcpSeg(t, 41001, 443, 0x18, ok))
	if pushed(tn) != 3 {
		t.Fatal("allowed ClientHello dropped")
	}
}

func TestDoTRefused(t *testing.T) {
	r, tn, h := labRouter(t, fullConf)
	r.fromApps(tcpSeg(t, 42000, 853, 0x02, nil))
	if pushed(tn) != 0 || len(h.take()) != 1 {
		t.Fatal("DoT not refused with RST")
	}
	// QUIC that isn't a readable Initial for a listed name passes
	r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, "203.0.113.9", 42001, 443, make([]byte, 1200)))
	r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, "203.0.113.9", 42002, 3478, []byte("stun")))
	if pushed(tn) != 2 {
		t.Fatal("unlisted UDP blocked")
	}
}

func dnsAnswerCNAME(name, target string) []byte {
	m := dnsQuery(name, filter.TypeA)
	binary.BigEndian.PutUint16(m[2:], 0x8180)
	binary.BigEndian.PutUint16(m[6:], 1)
	m = append(m, 0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60)
	var tb []byte
	for l := range strings.SplitSeq(target, ".") {
		tb = append(tb, byte(len(l)))
		tb = append(tb, l...)
	}
	tb = append(tb, 0)
	m = binary.BigEndian.AppendUint16(m, uint16(len(tb)))
	return append(m, tb...)
}

func TestCNAMEUncloaking(t *testing.T) {
	r, tn, h := labRouter(t, fullConf)
	r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 43000, 53, dnsQuery("metrics.shop.example", filter.TypeA)))
	if pushed(tn) != 1 {
		t.Fatal("query not forwarded")
	}
	ans := buildPacket(t, false, protoUDP, "10.2.0.1", "10.2.0.2", 53, 43000, dnsAnswerCNAME("metrics.shop.example", "x.tracker.example"))
	r.fromTunnel(tn, ans)
	got := h.take()
	if len(got) != 1 {
		t.Fatal("no answer delivered")
	}
	p, _ := parse(got[0])
	resp, ok := filter.ParseResponse(got[0][p.l4+8:])
	if !ok || len(resp.CNAMEs) != 0 || len(resp.Addrs) != 1 || !resp.Addrs[0].IsUnspecified() || p.src.String() != DNSIPv4 {
		t.Fatalf("cloaked tracker not blocked: %+v", resp)
	}
}

// FuzzLabRouter feeds arbitrary packets both ways with every hook on.
func FuzzLabRouter(f *testing.F) {
	f.Add([]byte{0x45}, false)
	f.Fuzz(func(t *testing.T, b []byte, fromTunnel bool) {
		r, tn, _ := labRouter(t, fullConf)
		r.SetCandidates(true) // the tracker candidate finder sees every name too
		r.SetAdSignal(10001, 15_000)
		if fromTunnel {
			r.fromTunnel(tn, append([]byte(nil), b...))
		} else {
			r.fromApps(append([]byte(nil), b...))
			r.fromApps(append([]byte(nil), b...))
		}
		drain(tn)
		_ = r.CandidatesJSON()
	})
}

// writeFile writes a test fixture, failing the test on error.
func writeFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func netip4(s string) netip.Addr { return netip.MustParseAddr(s) }
func netip6(s string) netip.Addr { return netip.MustParseAddr(s) }

func jsonInto(t *testing.T, s string, v any) {
	t.Helper()
	if err := json.Unmarshal([]byte(s), v); err != nil {
		t.Fatal(err)
	}
}

func TestSetBlockingOffAndCounters(t *testing.T) {
	r, tn, h := labRouter(t, fullConf)
	q := func(port uint16) {
		r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, port, 53, dnsQuery("ads.example.com", filter.TypeA)))
	}
	q(44000)
	r.SetBlocking(false)
	q(44001)
	if pushed(tn) != 1 || len(h.take()) != 1 {
		t.Fatal("off should forward, on should answer locally")
	}
	r.SetBlocking(true)
	q(44002)
	var s BlockStatus
	if err := json.Unmarshal([]byte(r.BlockStatusJSON()), &s); err != nil {
		t.Fatal(err)
	}
	if !s.On || s.Domains != 2 || len(s.Apps) != 1 || s.Apps[0].UID != 10001 || s.Apps[0].DNS != 2 {
		t.Fatalf("%+v", s)
	}
}

func TestDoHServerAddressRefused(t *testing.T) {
	r, tn, h := labRouter(t, fullConf)
	// the app looks up a listed DoH server: the app gets 0.0.0.0 at once,
	// and the query still goes to the resolver so its address is learned
	r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 45000, 53, dnsQuery("dns.example", filter.TypeA)))
	if pushed(tn) != 1 || len(h.take()) != 1 {
		t.Fatal("DoH name: want a local blocked answer and the query forwarded")
	}
	drain(tn)
	ans := dnsQuery("dns.example", filter.TypeA)
	binary.BigEndian.PutUint16(ans[2:], 0x8180)
	binary.BigEndian.PutUint16(ans[6:], 1)
	ans = append(ans, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 53)
	r.fromTunnel(tn, buildPacket(t, false, protoUDP, "10.2.0.1", "10.2.0.2", 53, 45000, ans))
	if got := h.take(); len(got) != 0 {
		t.Fatal("the real answer for a DoH server reached the app")
	}
	// an AAAA query for it is forwarded too; other types are not
	r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 45003, 53, dnsQuery("dns.example", filter.TypeHTTPS)))
	if pushed(tn) != 0 || len(h.take()) != 1 {
		t.Fatal("HTTPS query for a DoH name should only be answered locally")
	}
	b := buildPacket(t, false, protoTCP, HostIPv4, "203.0.113.53", 45002, 443, nil)
	b[20+13] = 0x02
	r.fromApps(b)
	if pushed(tn) != 0 || len(h.take()) != 1 {
		t.Fatal("connection to a learned DoH address not refused")
	}
}

func TestSeveralBlockFiles(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), "ads.example.com\n")
	writeFile(t, filepath.Join(dir, "b.txt"), "lma.npaw.com\napi.segment.io\n")
	r := NewRouter(nil, &countingOwner{uid: 10001})
	tn := fakeTunnel(r, "UK")
	tn.dns4 = netip4("10.2.0.1")
	if err := r.SetUidMap("10001=UK"); err != nil {
		t.Fatal(err)
	}
	h := &hostCapture{}
	r.host = h
	if err := r.LoadBlocklists(filepath.Join(dir, "a.txt")+","+filepath.Join(dir, "b.txt"), "", ""); err != nil {
		t.Fatal(err)
	}
	for i, n := range []string{"ads.example.com", "lma.npaw.com", "x.api.segment.io"} {
		r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, uint16(46000+i), 53, dnsQuery(n, filter.TypeA)))
	}
	if pushed(tn) != 0 || len(h.take()) != 3 {
		t.Fatal("names from both files should be blocked")
	}
	if err := r.LoadBlocklists(filepath.Join(dir, "a.txt")+","+filepath.Join(dir, "missing.txt"), "", ""); err == nil {
		t.Fatal("missing file accepted")
	}
	var s BlockStatus
	jsonInto(t, r.BlockStatusJSON(), &s)
	if !s.On || s.Domains != 3 {
		t.Fatalf("a failed reload must keep the previous lists: %+v", s)
	}
}

// Allowing a site while the lists are loading must not be undone when the
// load finishes with the allow list it read before.
func TestAllowDuringListLoadIsKept(t *testing.T) {
	r, _, _ := labRouter(t, fullConf)
	dir := t.TempDir()
	block, allow, doh := filepath.Join(dir, "block.txt"), filepath.Join(dir, "allow.txt"), filepath.Join(dir, "doh.txt")
	writeFile(t, block, "tracker.example\n")
	writeFile(t, allow, "")
	// The load stops at the pipe, after it has read the allow list.
	if err := syscall.Mkfifo(doh, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded := make(chan error, 1)
	go func() { loaded <- r.LoadBlocklists(block, allow, doh) }()
	pipe, err := os.OpenFile(doh, os.O_WRONLY, 0) // waits for the load to open it
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, allow, "tracker.example\n")
	allowed := make(chan error, 1)
	go func() { allowed <- r.SetAllowList("tracker.example\n") }()
	time.Sleep(100 * time.Millisecond)
	_ = pipe.Close()
	if err := <-loaded; err != nil {
		t.Fatal(err)
	}
	if err := <-allowed; err != nil {
		t.Fatal(err)
	}
	if r.ab.cfg.Load().match("tracker.example") {
		t.Fatal("the allowed site is blocked again")
	}
}

// A name that no list can hold is still under one that a list holds.
func TestOddNamesUnderAListedOneAreBlocked(t *testing.T) {
	r, tn, h := fragLab(t, fullConf, 1420)
	for i, c := range []struct {
		name string
		typ  uint16
	}{{"x.ads.example.com", filter.TypeA}, {"!.ads.example.com", filter.TypeA}, {"!.ads.example.com", filter.TypeHTTPS}} {
		port := uint16(41000 + i)
		q := dnsQuery(c.name, c.typ)
		r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, port, 53, q))
		sent := len(drain(tn))
		h.take()
		a := slices.Clone(q)
		a[2], a[3], a[7] = 0x81, 0x80, 1
		a = append(a, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 7)
		r.fromTunnel(tn, buildPacket(t, false, protoUDP, "10.2.0.1", tunnelAddr(tn, false), 53, port, a))
		if got := len(h.take()); sent != 0 || got != 0 {
			t.Errorf("%s type %d: %d lookups sent on, %d answers delivered", c.name, c.typ, sent, got)
		}
	}
}

func TestOddNameDoesNotMakeItsParentACandidate(t *testing.T) {
	r, _, _ := fragLab(t, fullConf, 1420)
	r.ab.cands.on.Store(true)
	r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 41000, 53, dnsQuery("a b.goodsite.com", filter.TypeA)))
	for k := range r.ab.cands.m {
		t.Errorf("candidate %q, never looked up", k.host)
	}
}
