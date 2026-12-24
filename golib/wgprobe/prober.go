// Package wgprobe runs several WireGuard tunnels at the same
// time, each on its own userspace network stack (internal/memtun),
// and probes the exit IP of each one. A config can also be a Shadowsocks,
// SOCKS5 or Hysteria 2 link, probed through that proxy. Config parsing is shared with the
// router (internal/wgconf, internal/proxylink).
//
// It is exported to Android with gomobile bind, so every exported symbol uses
// only gobind-supported types (string, bool, int, []byte, error, interfaces).
package wgprobe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/legogit007/tv-router/golib/internal/memtun"
	"github.com/legogit007/tv-router/golib/internal/proxyclient"
	"github.com/legogit007/tv-router/golib/internal/proxylink"
	"github.com/legogit007/tv-router/golib/internal/wgconf"
	"github.com/legogit007/tv-router/golib/internal/wgengine"
)

// Logger receives human-readable log lines. Implemented in Kotlin.
// Lines never contain key material.
type Logger interface {
	Log(line string)
}

// DefaultProbeURL is ipify's documented no-key JSON endpoint ({"ip":"..."}).
const DefaultProbeURL = "https://api.ipify.org?format=json"

// DirectProbeURL needs no DNS: Cloudflare's trace page on 1.1.1.1, whose
// certificate covers the IP address. It answers plain text with an "ip=" line.
const DirectProbeURL = "https://1.1.1.1/cdn-cgi/trace"

// dialer connects through one tunnel; names are looked up through it too.
type dialer func(ctx context.Context, network, address string) (net.Conn, error)

// tunnel is a WireGuard tunnel (cfg, dev) or a proxy.
type tunnel struct {
	name  string
	cfg   *wgconf.Config
	dev   wgengine.Device
	proxy *proxyclient.Client
	dial  dialer
}

func (t *tunnel) close() {
	if t.proxy != nil {
		t.proxy.Close()
		return
	}
	t.dev.Close()
}

func (t *tunnel) stats() (age, rx, tx int64) {
	if t.proxy != nil {
		return t.proxy.Stats()
	}
	return stats(t.dev)
}

// Prober holds any number of concurrently running tunnels.
type Prober struct {
	mu      sync.Mutex
	log     Logger
	tunnels map[string]*tunnel
	ctx     context.Context // ends with StopAll
	cancel  context.CancelFunc
}

var errStopped = errors.New("the check was stopped")

// NewProber creates an empty Prober. logger may be nil.
func NewProber(logger Logger) *Prober {
	ctx, cancel := context.WithCancel(context.Background())
	return &Prober{log: logger, tunnels: map[string]*tunnel{}, ctx: ctx, cancel: cancel}
}

// add takes over t, or closes it if there is no place for it any more.
func (s *Prober) add(t *tunnel) error {
	s.mu.Lock()
	err := s.free(t.name)
	if err == nil {
		s.tunnels[t.name] = t
	}
	s.mu.Unlock()
	if err != nil {
		t.close()
	}
	return err
}

// free reports why no tunnel called name can start; s.mu is held.
func (s *Prober) free(name string) error {
	if s.ctx.Err() != nil {
		return fmt.Errorf("%s: %w", name, errStopped)
	}
	if s.tunnels[name] != nil {
		return fmt.Errorf("%s: already running", name)
	}
	return nil
}

// recoverTo converts a panic into an error. gobind docs: "Exceptions and
// panics are not yet supported. If either pass a language boundary, the
// program will exit." Every exported method therefore recovers.
func recoverTo(err *error) {
	if r := recover(); r != nil {
		*err = fmt.Errorf("internal error: %v", r)
	}
}

func (s *Prober) logf(format string, args ...any) {
	if s.log != nil {
		s.log.Log(fmt.Sprintf(format, args...))
	}
}

// AddTunnel parses a wg-quick .conf or a proxy link and brings the tunnel up
// immediately, alongside any tunnels that are already running.
func (s *Prober) AddTunnel(name, confText string) (err error) {
	defer recoverTo(&err)
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("tunnel name is empty")
	}
	if proxylink.Is(confText) {
		return s.addProxy(name, confText)
	}
	cfg, err := wgconf.ParseStored(confText)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if err := s.canStart(name); err != nil {
		return err
	}

	uapi, err := cfg.UAPI(func(host string) (netip.Addr, error) {
		a, err := wgconf.ResolveOnHostNetwork(s.ctx, host)
		if err != nil {
			return a, proxyclient.Cause(err)
		}
		return a, nil
	})
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}

	mem, err := memtun.New(cfg.Addresses, cfg.DNS, cfg.MTU)
	if err != nil {
		return fmt.Errorf("%s: network stack: %w", name, err)
	}

	dev := wgengine.New(mem, cfg.AmneziaWG(), func(format string, args ...any) {
		s.logf("[%s] wireguard error: "+format, append([]any{name}, args...)...)
	})
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		return fmt.Errorf("%s: configure: %w", name, err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return fmt.Errorf("%s: up: %w", name, err)
	}

	if err := s.add(&tunnel{name: name, cfg: cfg, dev: dev, dial: mem.DialContext}); err != nil {
		return err
	}
	s.logf("[%s] up, address %s", name, joinAddrs(cfg.Addresses))
	return nil
}

func (s *Prober) canStart(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.free(name)
}

func (s *Prober) addProxy(name, link string) error {
	l, err := proxylink.Parse(link)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if err := s.canStart(name); err != nil {
		return err
	}
	addr, err := netip.ParseAddr(l.Host)
	if err != nil {
		if addr, err = wgconf.ResolveOnHostNetwork(s.ctx, l.Host); err != nil {
			return fmt.Errorf("%s: looking up the proxy's name: %w", name, proxyclient.Cause(err))
		}
	}
	c, err := proxyclient.New(l, netip.AddrPortFrom(addr, l.Port), func(format string, args ...any) {
		s.logf("[%s] "+format, append([]any{name}, args...)...)
	})
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if err := s.add(&tunnel{name: name, proxy: c, dial: c.DialContext}); err != nil {
		return err
	}
	s.logf("[%s] proxy set up", name)
	return nil
}

// runningCount returns how many tunnels are up.
func (s *Prober) runningCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.tunnels)
}

// ProbeResult is one row of ProbeAll's JSON output.
type ProbeResult struct {
	Name             string `json:"name"`
	InterfaceAddress string `json:"interfaceAddress"`
	ExitIP           string `json:"exitIp,omitempty"`
	LatencyMs        int64  `json:"latencyMs,omitempty"`
	Error            string `json:"error,omitempty"`
	// DirectIP / DirectError: the same check without DNS, straight to an IP
	// address (DirectProbeURL). It tells "the tunnel carries no data" apart
	// from "only the config's DNS server doesn't answer".
	DirectIP    string `json:"directIp,omitempty"`
	DirectError string `json:"directError,omitempty"`
	// AllowedIPs and DNS as written in the config (no key material); a proxy
	// has neither, nor an InterfaceAddress.
	AllowedIPs      string `json:"allowedIps"`
	DNS             string `json:"dns"`
	HandshakeAgeSec int64  `json:"handshakeAgeSec"` // -1 = no handshake yet; a proxy's last answer
	RxBytes         int64  `json:"rxBytes"`
	TxBytes         int64  `json:"txBytes"`
}

// ProbeAll fetches probeURL through every tunnel concurrently and returns a
// JSON array of ProbeResult sorted by name. probeURL "" uses DefaultProbeURL.
func (s *Prober) ProbeAll(probeURL string, timeoutSec int) (out string) {
	defer func() {
		var err error
		recoverTo(&err)
		if err != nil {
			b, _ := json.Marshal([]ProbeResult{{Name: "probe", Error: err.Error()}})
			out = string(b)
		}
	}()
	if probeURL == "" {
		probeURL = DefaultProbeURL
	}
	if timeoutSec <= 0 {
		timeoutSec = 15
	}
	s.mu.Lock()
	list := make([]*tunnel, 0, len(s.tunnels))
	for _, t := range s.tunnels {
		list = append(list, t)
	}
	s.mu.Unlock()

	results := make([]ProbeResult, len(list))
	var wg sync.WaitGroup
	for i, t := range list {
		wg.Add(1)
		go func(i int, t *tunnel) {
			defer wg.Done()
			defer func() { // a panic in a goroutine is not caught by the caller's recover
				if p := recover(); p != nil {
					results[i] = ProbeResult{Name: t.name, Error: fmt.Sprintf("internal error: %v", p)}
				}
			}()
			r := ProbeResult{Name: t.name}
			began := time.Now()
			ip, err := probe(s.ctx, t.dial, probeURL, time.Duration(timeoutSec)*time.Second)
			if err != nil {
				r.Error = err.Error()
			} else {
				r.ExitIP = ip
				r.LatencyMs = time.Since(began).Milliseconds()
			}
			if ip, err := probe(s.ctx, t.dial, DirectProbeURL, time.Duration(timeoutSec)*time.Second); err != nil {
				r.DirectError = err.Error()
			} else {
				r.DirectIP = traceIP(ip)
			}
			if t.cfg != nil {
				var allowed []string
				for _, p := range t.cfg.Peers {
					for _, a := range p.AllowedIPs {
						allowed = append(allowed, a.String())
					}
				}
				r.InterfaceAddress = joinAddrs(t.cfg.Addresses)
				r.AllowedIPs = strings.Join(allowed, ", ")
				r.DNS = joinAddrs(t.cfg.DNS)
			}
			r.HandshakeAgeSec, r.RxBytes, r.TxBytes = t.stats()
			results[i] = r
		}(i, t)
	}
	wg.Wait()
	sort.Slice(results, func(a, b int) bool { return results[a].Name < results[b].Name })
	b, _ := json.Marshal(results)
	return string(b)
}

// DefaultSpeedURL is Cloudflare's speed-test download endpoint (the one its
// speed.cloudflare.com page uses); "bytes" sets the size. It needs no key.
const DefaultSpeedURL = "https://speed.cloudflare.com/__down?bytes=%d"

// SpeedResult is one row of SpeedTestAll's JSON.
type SpeedResult struct {
	Name      string  `json:"name"`
	Mbps      float64 `json:"mbps,omitempty"`      // download speed after the first byte
	Bytes     int64   `json:"bytes,omitempty"`     // bytes actually received
	LatencyMs int64   `json:"latencyMs,omitempty"` // request → first response header
	Error     string  `json:"error,omitempty"`
}

// SpeedTestAll downloads sizeBytes through each tunnel in turn (not in
// parallel, so countries don't share the home connection during the test)
// and returns []SpeedResult as JSON. urlFmt "" uses DefaultSpeedURL; it must
// contain one %d for the size. The download goes through the tunnel's own
// network stack, DNS included, exactly like ProbeAll.
func (s *Prober) SpeedTestAll(urlFmt string, sizeBytes int64, timeoutSec int) (out string) {
	defer func() {
		if p := recover(); p != nil {
			b, _ := json.Marshal([]SpeedResult{{Error: fmt.Sprintf("internal error: %v", p)}})
			out = string(b)
		}
	}()
	if urlFmt == "" {
		urlFmt = DefaultSpeedURL
	}
	if sizeBytes <= 0 || sizeBytes > 100<<20 {
		sizeBytes = 10 << 20
	}
	if timeoutSec <= 0 {
		timeoutSec = 30
	}
	s.mu.Lock()
	list := make([]*tunnel, 0, len(s.tunnels))
	for _, t := range s.tunnels {
		list = append(list, t)
	}
	s.mu.Unlock()
	sort.Slice(list, func(a, b int) bool { return list[a].name < list[b].name })

	results := make([]SpeedResult, 0, len(list))
	for _, t := range list {
		r := SpeedResult{Name: t.name}
		n, latency, dur, err := download(s.ctx, t.dial, fmt.Sprintf(urlFmt, sizeBytes), sizeBytes, time.Duration(timeoutSec)*time.Second)
		r.Bytes, r.LatencyMs = n, latency.Milliseconds()
		switch {
		case err != nil && n == 0:
			r.Error = err.Error()
		case dur <= 0:
			r.Error = "too fast to measure"
		default:
			// A timeout part-way still gives a fair speed for what arrived.
			r.Mbps = float64(n*8) / dur.Seconds() / 1e6
		}
		results = append(results, r)
	}
	b, _ := json.Marshal(results)
	return string(b)
}

// download fetches url through dial and discards up to limit bytes. It
// returns the bytes read, the time to the response headers, and the time
// spent reading the body (so TLS setup doesn't lower the speed figure).
func download(ctx context.Context, dial dialer, url string, limit int64, timeout time.Duration) (n int64, latency, dur time.Duration, err error) {
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:         dial, // DNS + TCP both go through this tunnel
			TLSHandshakeTimeout: timeout,
			DisableKeepAlives:   true,
			DisableCompression:  true,
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, 0, 0, err
	}
	began := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, 0, err
	}
	defer func() { _ = resp.Body.Close() }() // read-only body: a close error changes nothing
	latency = time.Since(began)
	if resp.StatusCode != http.StatusOK {
		return 0, latency, 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	bodyStart := time.Now()
	n, err = io.Copy(io.Discard, io.LimitReader(resp.Body, limit))
	return n, latency, time.Since(bodyStart), err
}

// StopAll closes every tunnel and ends the checks that run. The Prober can't
// be used again, so no tunnel can start after it.
func (s *Prober) StopAll() {
	defer func() { _ = recover() }() // see recoverTo; nothing useful to return here
	s.mu.Lock()
	s.cancel()
	list := s.tunnels
	s.tunnels = map[string]*tunnel{}
	s.mu.Unlock()
	for _, t := range list {
		t.close()
		s.logf("[%s] stopped", t.name)
	}
}

func probe(ctx context.Context, dial dialer, url string, timeout time.Duration) (string, error) {
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:         dial, // DNS + TCP both go through this tunnel
			TLSHandshakeTimeout: timeout,
			DisableKeepAlives:   true,
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }() // read-only body: a close error changes nothing
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", err
	}
	var v struct {
		IP string `json:"ip"`
	}
	if err := json.Unmarshal(body, &v); err != nil || v.IP == "" {
		return strings.TrimSpace(string(body)), nil // plain-text endpoints
	}
	return v.IP, nil
}

// traceIP takes the "ip=" line of a Cloudflare trace body; other bodies
// come back unchanged.
func traceIP(body string) string {
	for line := range strings.SplitSeq(body, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "ip="); ok {
			return v
		}
	}
	return body
}

// stats reads handshake age and byte counters from the device's UAPI dump.
func stats(dev wgengine.Device) (handshakeAge, rx, tx int64) {
	handshakeAge = -1
	dump, err := dev.IpcGet()
	if err != nil {
		return
	}
	var hsSec int64
	for line := range strings.SplitSeq(dump, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		n, _ := strconv.ParseInt(v, 10, 64)
		switch k {
		case "last_handshake_time_sec":
			hsSec = n
		case "rx_bytes":
			rx += n
		case "tx_bytes":
			tx += n
		}
	}
	if hsSec > 0 {
		handshakeAge = int64(time.Since(time.Unix(hsSec, 0)).Seconds())
	}
	return
}

func joinAddrs(a []netip.Addr) string {
	s := make([]string, len(a))
	for i, x := range a {
		s[i] = x.String()
	}
	return strings.Join(s, ", ")
}
