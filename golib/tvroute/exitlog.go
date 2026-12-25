package tvroute

// Exit-IP log: while it is on (StartExitLog), each country's tunnel is asked
// every few minutes which public IP address it leaves from, so an app error
// can be matched against the exit IP and country the tunnel had at that
// moment. It is off unless the user turns it on: whether a server is still
// there is the health check's business (healthcheck.go).
//
// The check runs on its own tiny userspace TCP/IP stack (gVisor) that uses
// the tunnel's own address and pushes its packets straight into that
// tunnel, so it leaves exactly like the routed apps' traffic and never
// touches the apps' flows: its local ports are 1000–1023, which Android
// apps can't bind (unprivileged ports start at 1024), and replies to those
// ports are handed to the check before the flow table is consulted.
//
// One HTTPS GET per tunnel per interval to Cloudflare's trace page at
// 1.1.1.1 (no DNS needed); it answers with ip=, loc= (the country
// Cloudflare places that IP in) and colo= (the Cloudflare site that
// answered). Results stay in memory only, the last exitLogMax of them.

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/legogit007/tv-router/golib/internal/geocheck"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

const (
	exitPortFirst = 1000 // below 1024: no Android app can own these ports
	exitPortLast  = 1023
	exitLogMax    = 300 // ≈ 12 h of one country at 5 min, or 6 h of two
	exitTimeout   = 20 * time.Second
	exitMinEvery  = 60 * time.Second
	exitBodyLimit = 4096
)

// Package variables so tests can point the check at a fake server.
var (
	exitFirstDelay = 15 * time.Second
	exitProbeURL   = "https://1.1.1.1/cdn-cgi/trace"
	exitProbeAddr  = netip.MustParseAddrPort("1.1.1.1:443")
)

// exitEntry is one check of one tunnel.
type exitEntry struct {
	Time    int64  `json:"t"` // unix seconds
	Country string `json:"country"`
	IP      string `json:"ip,omitempty"`
	Loc     string `json:"loc,omitempty"`  // Cloudflare's country for that IP
	Colo    string `json:"colo,omitempty"` // Cloudflare site that answered
	Ms      int64  `json:"ms,omitempty"`   // request time
	Err     string `json:"err,omitempty"`
}

type exitLog struct {
	mu      sync.Mutex
	entries []exitEntry
	last    map[string]string  // country -> last IP seen ("" after an error)
	end     context.CancelFunc // ends the checks; nil while the log is off
}

// exitProbe is one check's stack, attached to one tunnel while it runs.
type exitProbe struct {
	ep *channel.Endpoint
	st *stack.Stack
}

// isExitProbePacket reports whether a packet from t is a reply to the check.
func isExitProbePacket(t *tunnel, p pkt) bool {
	return !p.v6 && p.proto == protoTCP && p.dst == t.addr4 &&
		p.dport >= exitPortFirst && p.dport <= exitPortLast
}

func (e *exitProbe) inject(b []byte) {
	pk := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), b...))})
	e.ep.InjectInbound(header.IPv4ProtocolNumber, pk)
	pk.DecRef()
}

// Every check gets a new stack, but a server may still hold the last
// check's connection on the same ports in TIME-WAIT, and then takes a new
// SYN only if its sequence number (and timestamp) is above the old one's.
// gVisor derives both from a secret it draws when the stack is built plus
// the stack's clock, so all check stacks share one clock and draw the same
// secrets: to a server they are one host whose numbers keep rising.
// Randomness drawn after the build (IP IDs, ports) stays fresh, and the
// secrets never leave this process.
var (
	exitClock = tcpip.NewStdClock()
	exitSeed  = func() (k [32]byte) {
		_, _ = rand.Read(k[:]) // never fails
		return k
	}()
)

// exitRNG is a check stack's SecureRNG: ChaCha8 from exitSeed, the same
// for every stack, until the stack is built, then crypto/rand.
type exitRNG struct {
	mu    sync.Mutex
	build *mrand.ChaCha8 // nil once the stack is built
}

func (g *exitRNG) Read(p []byte) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.build == nil {
		return rand.Read(p)
	}
	return g.build.Read(p)
}

func (g *exitRNG) built() {
	g.mu.Lock()
	g.build = nil
	g.mu.Unlock()
}

func newExitProbe(addr netip.Addr, mtu int) (*exitProbe, error) {
	rng := &exitRNG{build: mrand.NewChaCha8(exitSeed)}
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
		Clock:              exitClock,
		SecureRNG:          rng,
	})
	rng.built()
	ep := channel.New(64, uint32(mtu), "")
	fail := func(what string, e tcpip.Error) (*exitProbe, error) {
		st.Close()
		ep.Close()
		return nil, fmt.Errorf("%s: %v", what, e)
	}
	if e := st.CreateNIC(1, ep); e != nil {
		return fail("CreateNIC", e)
	}
	pa := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddrFromSlice(addr.AsSlice()).WithPrefix()}
	if e := st.AddProtocolAddress(1, pa, stack.AddressProperties{}); e != nil {
		return fail("AddProtocolAddress", e)
	}
	st.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	if e := st.SetPortRange(exitPortFirst, exitPortLast); e != nil {
		return fail("SetPortRange", e)
	}
	return &exitProbe{ep: ep, st: st}, nil
}

func (e *exitProbe) close() {
	e.st.Close()
	e.ep.Close()
	e.st.Wait()
}

// withExitStack attaches a check stack to t for one check and calls fn
// with a dialer that reaches IP addresses through t, until life ends. Only
// one check per tunnel runs at a time.
func (r *Router) withExitStack(life context.Context, t *tunnel, timeout time.Duration, fn func(ctx context.Context, dial geocheck.DialIP)) error {
	if !t.addr4.IsValid() {
		return errors.New("tunnel has no IPv4 address")
	}
	mtu := 1280
	if t.cfg != nil && t.cfg.MTU > 0 {
		mtu = t.cfg.MTU
	}
	// The exit-IP log and the location check take turns on a tunnel.
	t.checkMu.Lock()
	defer t.checkMu.Unlock()
	if life.Err() != nil {
		return errRoutingStopped
	}
	if t.proxy != nil {
		t.direct.endChecks()
	}
	pr, err := newExitProbe(t.addr4, mtu)
	if err != nil {
		return err
	}
	if !t.probe.CompareAndSwap(nil, pr) {
		pr.close()
		return errors.New("a check is already running")
	}
	ctx, cancel := context.WithTimeout(life, timeout)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { // stack → tunnel
		defer wg.Done()
		for {
			pk := pr.ep.ReadContext(ctx)
			if pk == nil {
				return
			}
			v := pk.ToView()
			pk.DecRef()
			t.pipe.pushCopy(v.AsSlice())
			v.Release()
		}
	}()
	defer func() {
		cancel()
		t.probe.Store(nil)
		pr.close()
		wg.Wait()
	}()
	fn(ctx, func(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
		if !ap.Addr().Is4() {
			return nil, errors.New("the check reaches IPv4 addresses only")
		}
		// Taking the ports in turn keeps a port out of use until the
		// other 23 have been used, so a server rarely sees the same ports
		// again while it still holds the old connection (newExitProbe).
		n := t.checkPorts.Add(1) - 1
		local := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(t.addr4.AsSlice()), Port: exitPortFirst + uint16(n%(exitPortLast-exitPortFirst+1))}
		fa := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(ap.Addr().AsSlice()), Port: ap.Port()}
		return gonet.DialTCPWithBind(ctx, pr.st, local, fa, ipv4.ProtocolNumber)
	})
	return nil
}

// checkExit makes one request through t and returns what it saw.
func (r *Router) checkExit(life context.Context, t *tunnel) (ent exitEntry) {
	ent = exitEntry{Time: time.Now().Unix(), Country: t.country}
	err := r.withExitStack(life, t, exitTimeout, func(ctx context.Context, dial geocheck.DialIP) {
		tr := &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dial(ctx, exitProbeAddr)
			},
			TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
			DisableKeepAlives: true,
			ForceAttemptHTTP2: false,
		}
		defer tr.CloseIdleConnections()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, exitProbeURL, nil)
		if err != nil {
			ent.Err = err.Error()
			return
		}
		start := time.Now()
		resp, err := (&http.Client{Transport: tr}).Do(req)
		if err != nil {
			ent.Err = shortErr(err)
			return
		}
		defer func() { _ = resp.Body.Close() }() // read-only body: a close error changes nothing
		body, err := io.ReadAll(io.LimitReader(resp.Body, exitBodyLimit))
		ent.Ms = time.Since(start).Milliseconds()
		if err != nil {
			ent.Err = shortErr(err)
			return
		}
		if resp.StatusCode != http.StatusOK {
			ent.Err = fmt.Sprintf("HTTP %d", resp.StatusCode)
			return
		}
		ent.IP, ent.Loc, ent.Colo = parseTrace(string(body))
		if ent.IP == "" {
			ent.Err = "no ip= in the answer"
		}
	})
	if err != nil {
		ent.Err = err.Error()
	}
	return ent
}

// parseTrace reads Cloudflare's trace page (key=value lines). A body that
// is just an IP address is accepted too (tests' fake server).
func parseTrace(body string) (ip, loc, colo string) {
	sc := bufio.NewScanner(strings.NewReader(body))
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok {
			continue
		}
		switch k {
		case "ip":
			if a, err := netip.ParseAddr(v); err == nil {
				ip = a.String()
			}
		case "loc":
			loc = v
		case "colo":
			colo = v
		}
	}
	if ip == "" {
		if a, err := netip.ParseAddr(strings.TrimSpace(body)); err == nil {
			ip = a.String()
		}
	}
	return ip, loc, colo
}

func shortErr(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "timed out"
	}
	s := err.Error()
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

// add records e. l.mu is held.
func (l *exitLog) add(e exitEntry) (prev string, changed bool) {
	if l.last == nil {
		l.last = map[string]string{}
	}
	l.entries = append(l.entries, e)
	if n := len(l.entries); n > exitLogMax {
		l.entries = append([]exitEntry(nil), l.entries[n-exitLogMax:]...)
	}
	prev, seen := l.last[e.Country]
	l.last[e.Country] = e.IP
	return prev, !seen || prev != e.IP
}

// countryTunnels are the countries' tunnels, in order, without the direct exit.
func (r *Router) countryTunnels() (ts []*tunnel) {
	r.mu.Lock()
	for _, t := range r.tuns {
		if t.isCountry() {
			ts = append(ts, t)
		}
	}
	r.mu.Unlock()
	sort.Slice(ts, func(i, j int) bool { return ts[i].country < ts[j].country })
	return ts
}

// checkAllExits checks every country's tunnel once, one after another, until
// life ends.
func (r *Router) checkAllExits(life context.Context) {
	for _, t := range r.countryTunnels() {
		e := r.checkExit(life, t)
		r.exits.mu.Lock()
		if life.Err() != nil { // under the lock: StopExitLog has cleared the log
			r.exits.mu.Unlock()
			return // cut short: it says nothing about the tunnel
		}
		prev, changed := r.exits.add(e)
		r.exits.mu.Unlock()
		switch {
		case e.Err != "":
			if changed { // first failure after a success (or at start)
				r.logf("[%s] exit IP check failed: %s", e.Country, e.Err)
			}
		case changed && prev != "":
			r.logf("[%s] exit IP changed: %s → %s (Cloudflare: %s)", e.Country, prev, e.IP, e.Loc)
		case changed:
			r.logf("[%s] exit IP %s (Cloudflare: %s)", e.Country, e.IP, e.Loc)
		}
	}
}

// StartExitLog checks every tunnel's exit IP now (after a short delay) and
// then every intervalSec seconds (at least 60) until StopExitLog or Stop.
// Call it after Start; a second call while it runs does nothing.
func (r *Router) StartExitLog(intervalSec int) (err error) {
	defer recoverTo(&err)
	every := max(time.Duration(intervalSec)*time.Second, exitMinEvery)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stop == nil {
		return errors.New("routing is not started")
	}
	r.exits.mu.Lock()
	defer r.exits.mu.Unlock()
	if r.exits.end != nil {
		return nil
	}
	life, end := context.WithCancel(r.life)
	r.exits.end = end
	r.wg.Add(1) // r.stop != nil, so Stop has not reached wg.Wait yet
	go func() {
		defer r.wg.Done()
		defer end()
		defer func() {
			p := recover()
			if p == nil {
				return
			}
			r.exits.mu.Lock()
			if life.Err() == nil { // no later run has taken over
				r.exits.end = nil
			}
			r.exits.mu.Unlock()
			r.logf("exit IP log stopped: %v", p)
		}()
		wait := exitFirstDelay
		for {
			select {
			case <-life.Done():
				return
			case <-time.After(wait):
			}
			r.checkAllExits(life)
			wait = every
		}
	}()
	return nil
}

// StopExitLog ends the checks, one in progress included, and forgets what
// they found. It doesn't wait for them.
func (r *Router) StopExitLog() {
	r.exits.mu.Lock()
	defer r.exits.mu.Unlock()
	if r.exits.end != nil {
		r.exits.end()
	}
	r.exits.end, r.exits.entries, r.exits.last = nil, nil, nil
}

// ExitLogJSON returns the recorded checks, oldest first.
func (r *Router) ExitLogJSON() (out string) {
	defer func() {
		if recover() != nil {
			out = "[]"
		}
	}()
	r.exits.mu.Lock()
	es := append([]exitEntry(nil), r.exits.entries...)
	r.exits.mu.Unlock()
	if es == nil {
		es = []exitEntry{}
	}
	b, _ := json.Marshal(es)
	return string(b)
}
