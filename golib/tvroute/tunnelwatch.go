package tvroute

// Tunnel watch: notices a country that stopped answering.
//
// A tunnel that once completed a handshake can't be called connected for
// good: its server may go away later. This watch notices that and logs it.
//
// Rule, from WireGuard's own timers (wireguard-go device/constants.go):
// keys older than RejectAfterTime (180 s) can't carry data, and while a peer
// has something to send without valid keys it sends a handshake initiation
// every RekeyTimeout (5 s), for up to RekeyAttemptTime (90 s). wireguard-go
// counts every successful send, handshakes included, in tx_bytes
// (Peer.SendBuffers). So a tunnel whose last handshake is missing or older
// than 180 s and whose tx_bytes kept growing for notRespondingAfter is
// trying and getting no answer. An idle tunnel sends nothing and is never
// flagged, however old its handshake. If the TV's own network is down,
// sends fail, tx_bytes doesn't grow, and nothing is flagged either.
//
// It reports a log line when a country stops answering and when it answers
// again, and NotResponding in StatusJSON. WireGuard keeps retrying by itself
// whenever the apps send. A silent country's server name is also looked up
// again, and it can move to a spare config (spares.go).
//
// An AmneziaWG config can set other times: keyLife then replaces the 180 s.
// notRespondingAfter stays: that long without an answer is silence,
// however often the config retries.
//
// A proxy country follows the same rule with the proxy's last answer as its
// handshake and proxyKeyLife as its keyLife.

import (
	"cmp"
	"time"

	"github.com/legogit007/tv-router/golib/internal/wgconf"
	"golang.zx2c4.com/wireguard/device"
)

// Package variables so tests can run the watch quickly.
var (
	tunnelWatchEvery   = 5 * time.Second
	notRespondingAfter = 20 * time.Second // four handshake attempts
)

// tunnelHealth follows one tunnel between samples. Used by one goroutine.
type tunnelHealth struct {
	keyLife    time.Duration // how long a handshake is good for (keyLife); 0 for WireGuard's 180 s
	lastTx     int64
	trying     time.Time // first sample that sent without a fresh handshake; zero if none
	down       bool
	downAt     time.Time // when down last became true
	lastLookup time.Time // last server-name lookup while down (spares.go); zero if none
	lastSwitch time.Time // last try to move to a spare; zero if none
	since      time.Time // first sample
	waiting    bool      // the tunnel had no server address at the last sample
}

// keyLife is how long after a handshake a sending tunnel may go without
// another before that counts as silence. Keys that live longer than usual
// don't extend it: a sending tunnel handshakes again after RekeyAfterTime,
// and the margin of 60 s is WireGuard's own (120 s and 180 s). Keys too
// short-lived to answer in don't make a tunnel silent.
func keyLife(cfg *wgconf.Config) time.Duration {
	life := cmp.Or(cfg.RejectAfter(), device.RejectAfterTime)
	life = min(life, max(device.RejectAfterTime, cfg.RekeyAfter()+time.Minute))
	return max(life, notRespondingAfter)
}

// update takes one sample (handshake age in seconds, -1 for none; bytes sent)
// and reports whether down changed.
func (h *tunnelHealth) update(now time.Time, hsAge, tx int64) (changed bool) {
	sent := tx > h.lastTx
	h.lastTx = tx
	if hsAge >= 0 && time.Duration(hsAge)*time.Second < cmp.Or(h.keyLife, device.RejectAfterTime) {
		h.trying = time.Time{}
		h.lastLookup = time.Time{}
		if h.down {
			h.down = false
			return true
		}
		return false
	}
	if sent && h.trying.IsZero() {
		h.trying = now
	}
	if !h.down && !h.trying.IsZero() && now.Sub(h.trying) >= notRespondingAfter {
		h.down = true
		h.downAt = now
		return true
	}
	return false
}

// addressFound starts the watch afresh for a tunnel that waited for its address.
func (h *tunnelHealth) addressFound() {
	h.waiting, h.down = false, false
	h.lastLookup, h.trying = time.Time{}, time.Time{}
}

// watchTunnels samples every country's tunnel until stop is closed.
func (r *Router) watchTunnels(stop <-chan struct{}) {
	defer r.wg.Done()
	defer func() {
		if p := recover(); p != nil {
			r.logf("tunnel watch stopped: %v", p)
		}
	}()
	health := map[*tunnel]*tunnelHealth{}
	tick := time.NewTicker(tunnelWatchEvery)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
		}
		r.mu.Lock()
		tuns := make([]*tunnel, 0, len(r.tuns))
		for _, t := range r.tuns {
			if t.isCountry() { // the direct exit has no server to watch
				tuns = append(tuns, t)
			}
		}
		r.mu.Unlock()
		now := time.Now()
		seen := make(map[*tunnel]bool, len(tuns))
		for _, t := range tuns {
			seen[t] = true
			h := health[t]
			if h == nil {
				h = &tunnelHealth{keyLife: proxyKeyLife, since: now}
				if t.noAddr.Load() {
					h.waiting, h.down, h.downAt = true, true, now // notResponding is set already
				}
				if t.proxy == nil {
					h.keyLife = keyLife(t.cfg)
				}
				health[t] = h
			}
			if h.waiting && !t.noAddr.Load() {
				// The server has had no chance to answer yet.
				h.addressFound()
				t.notResponding.Store(false)
				t.askServer() // the health check left it out until now
			}
			hs, tx := t.heard()
			if h.update(now, hs, tx) {
				t.notResponding.Store(h.down)
				if h.down {
					missing, hint := "WireGuard handshake reply", ""
					if t.proxy != nil {
						missing = "answer from the proxy"
						if hint = t.proxy.Hint(); hint != "" {
							hint = "; " + hint
						}
						if t.proxy.DNSDown() {
							missing, hint = "answer from the DNS server in its link", "; the proxy itself answers"
						}
					} else if t.cfg.MustMatchServer() {
						hint = "; its S1 to S4, H1 to H4, HeaderProtectionKey and RandomTrailers settings must match the server's"
					}
					r.logf("[%s] not responding: sent for %d s with no %s%s", t.country, int(now.Sub(h.trying).Seconds()), missing, hint)
				} else {
					r.logf("[%s] responding again", t.country)
				}
			}
			if h.down || h.waiting {
				r.recoverSilent(t, h, now)
			}
		}
		for t := range health {
			if !seen[t] {
				delete(health, t) // removed or replaced tunnel
			}
		}
	}
}
