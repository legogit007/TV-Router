package tvroute

// What happens when a country stops answering, after the tunnel
// watch (tunnelwatch.go) flags it as not responding:
//
//  1. Its server's name is looked up again, if the config's Endpoint is a
//     name rather than an IP address. If the name now gives an address the
//     tunnel isn't using (a dynamic-DNS change), the tunnel moves to it; if
//     it gives several (an IPv4 and an IPv6 address, say), the tunnel tries
//     the next one. Repeated every reresolveEvery while it stays silent.
//     WireGuard's own reresolve-dns script (wireguard-tools
//     contrib/reresolve-dns) does the same; the address changes through
//     UAPI "update_only" and "endpoint" (wireguard.com/xplatform,
//     "Configuration Protocol").
//  2. If the country has spare configs (AddSpare) and is still silent
//     spareAfter later, its apps move to the next config: the tunnel is
//     rebuilt from it and replaces the silent one under the same country, so
//     the app-to-country map stays as it is. Open connections of those apps
//     end and are made again by the apps.
//     The tunnel stays on the config that works until routing restarts.
//
// A server's name that can't be looked up at the start, such as when the TV
// has just been turned on and isn't online yet, doesn't keep the country from
// starting: its tunnel waits without an address (tunnel.noAddr), its apps
// have no network, and the name is looked up until it gives one.
//
// Every change is logged. The lookups use the TV's normal connection (the
// VPN never includes this app), the same lookup the tunnel made at start.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/legogit007/tv-router/golib/internal/proxyclient"
	"github.com/legogit007/tv-router/golib/internal/wgconf"
)

// MaxSpares is how many spare configs a country can have besides its main one.
const MaxSpares = 4

// Package variables so tests can run quickly and resolve test names.
var (
	reresolveEvery  = 30 * time.Second
	spareAfter      = 30 * time.Second
	waitingEager    = 2 * time.Minute // a tunnel without an address looks its name up at every sample this long, then every reresolveEvery
	lookupHost      = wgconf.ResolveAllOnHostNetwork
	resolveEndpoint = wgconf.ResolveOnHostNetwork
)

// AddSpare keeps confText as a spare config for country. Call it before
// AddTunnel for that country, once per spare, in the order to try them. "" is
// one that can't be used: it is never tried, but those after it keep the number
// the TV's screen shows for them.
func (r *Router) AddSpare(country, confText string) (err error) {
	defer recoverTo(&err)
	country = strings.ToUpper(strings.TrimSpace(country))
	if country == "" || country == DirectExit {
		return fmt.Errorf("no spares for %q", country)
	}
	if confText != "" {
		c, err := parseConfig(confText, true)
		if err == nil && c.wg != nil {
			err = c.wg.Usable()
		}
		if err != nil {
			return fmt.Errorf("%s spare: %w", country, err)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, up := r.tuns[country]; up {
		return fmt.Errorf("%s: add spares before the tunnel", country)
	}
	if len(r.spares[country]) >= MaxSpares {
		return fmt.Errorf("%s: at most %d spares", country, MaxSpares)
	}
	r.spares[country] = append(r.spares[country], confText)
	return nil
}

// errNoAddress is why a config can't start yet, though nothing is wrong with
// it as far as is known.
var errNoAddress = errors.New("its server's name can't be looked up")

// noAddressYet stands in for resolveEndpoint when the lookup is left for later.
func noAddressYet(context.Context, string) (netip.Addr, error) { return netip.Addr{}, nil }

// configName names config i of n for the log.
func configName(i, n int) string {
	if i == 0 {
		return fmt.Sprintf("its main config (1 of %d)", n)
	}
	return fmt.Sprintf("spare config %d of %d", i+1, n)
}

// hasNamedPeer reports whether a peer's Endpoint, or the proxy, is a host name.
func (t *tunnel) hasNamedPeer() bool {
	if t.link != nil {
		_, err := netip.ParseAddr(t.link.Host)
		return err != nil
	}
	if t.cfg == nil {
		return false
	}
	for _, p := range t.cfg.Peers {
		if host, _, err := net.SplitHostPort(p.Endpoint); err == nil {
			if _, err := netip.ParseAddr(host); err != nil {
				return true
			}
		}
	}
	return false
}

// lookupEvery is how long a silent tunnel keeps an address: at least until
// the config's own retry time has sent it a handshake it can answer. cfg is
// nil for a proxy.
func lookupEvery(cfg *wgconf.Config) time.Duration {
	if cfg == nil {
		return reresolveEvery
	}
	if d := cfg.RekeyTimeout(); d > 0 {
		return max(reresolveEvery, d+5*time.Second)
	}
	return reresolveEvery
}

// recoverSilent starts the next step for a tunnel flagged as not responding,
// unless one is still running. Called by watchTunnels on every sample.
func (r *Router) recoverSilent(t *tunnel, h *tunnelHealth, now time.Time) {
	if t.busy.Load() {
		return
	}
	named := t.hasNamedPeer()
	every := lookupEvery(t.cfg)
	if t.noAddr.Load() {
		if every = reresolveEvery; now.Sub(h.since) < waitingEager {
			every = 0
		}
	}
	var step func()
	switch {
	// Between tries, the name gets its turns: the spares may never start.
	case h.down && len(t.confs) > 1 && now.Sub(h.downAt) >= spareAfter && now.Sub(h.lastSwitch) >= spareAfter && (!named || !h.lastLookup.IsZero()):
		again := !h.lastSwitch.IsZero()
		h.lastSwitch = now
		step = func() { r.switchConfig(t, again) }
	case named && (h.lastLookup.IsZero() || now.Sub(h.lastLookup) >= every):
		first := h.lastLookup.IsZero()
		h.lastLookup = now
		step = func() { r.relookup(t, first) }
	default:
		return
	}
	t.busy.Store(true)
	r.wg.Add(1) // watchTunnels is counted, so this can't race Stop's Wait
	go func() {
		defer r.wg.Done()
		defer t.busy.Store(false)
		defer func() {
			if p := recover(); p != nil {
				r.logf("[%s] recovery stopped: %v", t.country, p)
			}
		}()
		step()
	}()
}

// stillIn reports whether t is still the tunnel for its country.
func (r *Router) stillIn(t *tunnel) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.tuns[t.country] == t
}

// relookup looks up each named peer's server again and moves the peer to a
// new or the next address. first: the first lookup since the country went
// silent (only then is "no change" logged). While t waits for an address,
// only the peers without one are looked up, and failures aren't logged again.
func (r *Router) relookup(t *tunnel, first bool) {
	waiting := t.noAddr.Load()
	if t.proxy != nil {
		r.relookupProxy(t, first)
		return
	}
	missing := false
	for _, p := range t.cfg.Peers {
		host, port, err := net.SplitHostPort(p.Endpoint)
		if err != nil {
			continue
		}
		if _, err := netip.ParseAddr(host); err == nil {
			continue // an IP address: nothing to look up
		}
		cur := peerEndpoint(t.dev, p.PublicKeyHex).Addr()
		if waiting && cur.IsValid() {
			continue
		}
		addrs, err := lookupHost(r.lifetime(), host)
		if err != nil {
			missing = true
			if !waiting {
				r.logf("[%s] looking up its server's name again failed: %v", t.country, proxyclient.Cause(err))
			}
			continue
		}
		next, why := nextAddr(addrs, cur)
		if !next.IsValid() {
			if first {
				r.logf("[%s] its server's name still gives the same, single address", t.country)
			}
			continue
		}
		// The port passed wgconf's range check when the tunnel started; parse it
		// as 16 bits anyway, so a bad one is skipped rather than truncated.
		portN, err := strconv.ParseUint(port, 10, 16)
		if err != nil || portN == 0 {
			continue
		}
		ap := netip.AddrPortFrom(next, uint16(portN))
		if !r.stillIn(t) {
			return
		}
		if err := t.dev.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\nendpoint=%s\n", p.PublicKeyHex, ap)); err != nil {
			missing = true
			r.logf("[%s] couldn't change its server address: %v", t.country, err)
			continue
		}
		if waiting {
			why = foundAddr
		}
		r.logf("[%s] %s (%s)", t.country, why, family(next))
	}
	if waiting && !missing {
		t.noAddr.Store(false)
	}
}

// foundAddr is logged when a waiting tunnel gets its address.
const foundAddr = "its server's name could be looked up now: using its address"

func family(a netip.Addr) string {
	if a.Is6() {
		return "IPv6"
	}
	return "IPv4"
}

// nextAddr picks the address to try after cur: the first one if cur isn't
// among addrs any more (the name moved), else the one after it. Invalid when
// there is nothing else to try.
func nextAddr(addrs []netip.Addr, cur netip.Addr) (netip.Addr, string) {
	i := slices.Index(addrs, cur)
	switch {
	case len(addrs) == 0:
		return netip.Addr{}, ""
	case i < 0:
		return addrs[0], "its server's name now gives a new address: using it"
	case len(addrs) > 1:
		j := (i + 1) % len(addrs)
		return addrs[j], fmt.Sprintf("trying its server's address %d of %d", j+1, len(addrs))
	}
	return netip.Addr{}, ""
}

// peerEndpoint is the address WireGuard currently sends to for the peer
// with public key pubHex (UAPI get: "public_key=" then "endpoint=").
func peerEndpoint(dev interface{ IpcGet() (string, error) }, pubHex string) netip.AddrPort {
	dump, err := dev.IpcGet()
	if err != nil {
		return netip.AddrPort{}
	}
	in := false
	for line := range strings.SplitSeq(dump, "\n") {
		k, v, _ := strings.Cut(line, "=")
		switch k {
		case "public_key":
			in = v == pubHex
		case "endpoint":
			if in {
				ap, _ := netip.ParseAddrPort(v)
				return ap
			}
		}
	}
	return netip.AddrPort{}
}

// switchConfig replaces t with a tunnel built from the next config that
// starts, keeping the country's app map. Nothing changes if none starts.
// again: it was tried before. A TV that stays offline tries all day, so then
// names that still can't be looked up aren't logged.
func (r *Router) switchConfig(t *tunnel, again bool) {
	n := len(t.confs)
	quiet := again
	for k := 1; k < n; k++ {
		i := (t.confIdx + k) % n
		if t.confs[i] == "" {
			continue // AddSpare
		}
		if !r.stillIn(t) {
			return
		}
		nt, err := r.newTunnel(t.country, t.confs[i], resolveEndpoint)
		if err != nil {
			if !again || !errors.Is(err, errNoAddress) {
				quiet = false
				r.logf("[%s] %s didn't start: %v", t.country, configName(i, n), err)
			}
			continue
		}
		nt.confs, nt.confIdx = t.confs, i
		r.mu.Lock()
		if r.tuns[t.country] != t { // removed, replaced or stopped meanwhile
			r.mu.Unlock()
			nt.close()
			return
		}
		r.tuns[t.country] = nt
		for key, f := range r.flows {
			if f.t == t {
				delete(r.flows, key)
				r.ab.conns.dropped(f.conn)
			}
		}
		r.mu.Unlock()
		t.close()
		r.logf("[%s] not responding: switched to %s", t.country, configName(i, n))
		return
	}
	if !quiet {
		r.logf("[%s] no other config started; staying on %s", t.country, configName(t.confIdx, n))
	}
}
