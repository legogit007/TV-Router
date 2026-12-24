package tvroute

// Stitched-ad rules: the product form of the session-split experiment
// (split.go). Some apps get their ads stitched into the
// video by a server-side ad session (AWS MediaTailor, for one) and fall
// back to the plain stream when that session can't be created. The session
// request comes from a different HTTP client than the video, and the two
// can be told apart by the TLS ClientHello's ALPN list. A rule refuses only
// the ad-session client's connections to the listed hosts.
//
// Rules are set per app UID by TV Router (Blocking.kt) and apply only while
// that app's level is "Trackers and ads". A guard pauses an app's rule for
// stitchPauseMs if it refuses more than stitchMaxRefusals connections in
// stitchWindowMs: if an app update ever moved its video onto the refused
// kind of client, playback would otherwise keep failing.

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/legogit007/tv-router/golib/filter"
)

const (
	stitchMaxRules    = 16
	stitchMaxRefusals = 20
	stitchWindowMs    = 60_000
	stitchPauseMs     = 15 * 60_000
)

type stitchRule struct {
	mode  string   // splitResetH2 or splitResetH1
	hosts []string // normalized; a host also matches its subdomains
}

type stitchGuard struct {
	times    []int64 // unix ms of recent refusals
	offUntil int64   // unix ms; rule paused until then
}

type stitchState struct {
	rules atomic.Pointer[map[int]*stitchRule]
	mu    sync.Mutex
	guard map[int]*stitchGuard
}

func (r *stitchRule) matches(host string) bool {
	for _, h := range r.hosts {
		if host == h || strings.HasSuffix(host, "."+h) {
			return true
		}
	}
	return false
}

// refuse decides one TCP flow with a parsed ClientHello. paused reports a
// refusal that the guard turned into a pass (for the Diagnostics note).
func (s *stitchState) refuse(uid int, levelAds bool, h filter.Hello) (refuse, paused bool) {
	if !levelAds || h.SNI == "" {
		return false, false
	}
	m := s.rules.Load()
	if m == nil {
		return false, false
	}
	rule := (*m)[uid]
	if rule == nil || !rule.matches(h.SNI) {
		return false, false
	}
	switch rule.mode {
	case splitResetH2:
		refuse = h.OffersH2()
	case splitResetH1:
		refuse = h.ALPNKnown() && !h.OffersH2()
	}
	if !refuse {
		return false, false
	}
	now := time.Now().UnixMilli()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.guard == nil {
		s.guard = map[int]*stitchGuard{}
	}
	g := s.guard[uid]
	if g == nil {
		g = &stitchGuard{}
		s.guard[uid] = g
	}
	if now < g.offUntil {
		return false, true
	}
	keep := g.times[:0]
	for _, t := range g.times {
		if now-t < stitchWindowMs {
			keep = append(keep, t)
		}
	}
	g.times = append(keep, now)
	if len(g.times) > stitchMaxRefusals {
		g.times, g.offUntil = nil, now+stitchPauseMs
		return false, true
	}
	return true, false
}

// pausedUntil returns the unix ms until which uid's rule is paused by
// the guard (0 if it isn't).
func (s *stitchState) pausedUntil(uid int) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if g := s.guard[uid]; g != nil && time.Now().UnixMilli() < g.offUntil {
		return g.offUntil
	}
	return 0
}

// SetStitchRules replaces all stitched-ad rules. One rule per line:
// "uid=10123;mode=noh2;hosts=video.example.com". mode is h2
// (refuse clients offering HTTP/2) or noh2 (refuse clients that don't). An
// empty spec removes every rule. Rules apply only to apps at LevelAds. On
// error nothing changes.
func (r *Router) SetStitchRules(spec string) (err error) {
	defer recoverTo(&err)
	m := map[int]*stitchRule{}
	for _, line := range strings.Split(spec, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		uid := -1
		rule := &stitchRule{}
		for _, kv := range strings.Split(line, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
			if !ok {
				return fmt.Errorf("stitch: %q is not key=value", kv)
			}
			switch k {
			case "uid":
				n, err := strconv.Atoi(v)
				if err != nil || n < 10000 {
					return fmt.Errorf("stitch: bad uid %q", v)
				}
				uid = n
			case "mode":
				if v != splitResetH2 && v != splitResetH1 {
					return fmt.Errorf("stitch: mode %q is not h2 or noh2", v)
				}
				rule.mode = v
			case "hosts":
				for _, h := range strings.Split(v, ",") {
					n, ok := filter.Normalize(h)
					if !ok || !strings.Contains(n, ".") {
						return fmt.Errorf("stitch: bad host %q", h)
					}
					rule.hosts = append(rule.hosts, n)
				}
			default:
				return fmt.Errorf("stitch: unknown key %q", k)
			}
		}
		if uid < 0 || rule.mode == "" || len(rule.hosts) == 0 || len(rule.hosts) > maxSplitHosts {
			return fmt.Errorf("stitch: %q needs uid, mode and 1–%d hosts", line, maxSplitHosts)
		}
		if _, dup := m[uid]; dup {
			return fmt.Errorf("stitch: uid %d listed twice", uid)
		}
		m[uid] = rule
		if len(m) > stitchMaxRules {
			return fmt.Errorf("stitch: more than %d rules", stitchMaxRules)
		}
	}
	r.ab.stitch.rules.Store(&m)
	return nil
}
