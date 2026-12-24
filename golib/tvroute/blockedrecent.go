package tvroute

// Recently blocked names per app, for the app pane's "Blocked recently" list,
// where you can allow a site for every app. Without it, the only way past a
// block that broke an app would be to pause blocking for that app for 15
// minutes.
//
// Privacy (PRIVACY.md): host names, per app,
// in memory only, at most maxBlockedPerApp per app and maxBlockedApps apps,
// with a count and no times. Emptied when blocking is turned off, and gone
// when routing stops (a new Router each time). Nothing is written or sent.
//
// Names of encrypted-DNS servers are never kept: allowing one would let apps
// resolve around the filter, so they are not offered (and the allow list
// can't open them anyway: see abConfig.match).

import (
	"encoding/json"
	"net/netip"
	"strings"
	"sync"

	"golang.org/x/net/publicsuffix"

	"github.com/legogit007/tv-router/golib/filter"
)

const (
	maxBlockedPerApp = 20
	maxBlockedApps   = 256
)

// BlockedName is one entry of RecentBlockedJSON.
type BlockedName struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

type blockedEntry struct {
	BlockedName
	seen uint64 // last sighting, for evicting the least recently seen
}

type recentBlocked struct {
	mu  sync.Mutex
	seq uint64
	m   map[int][]*blockedEntry // per uid, in order of first sighting
}

func newRecentBlocked() *recentBlocked { return &recentBlocked{m: map[int][]*blockedEntry{}} }

// add notes one block of name for uid. The order shown is first sighting, so
// rows on the TV don't move while you scroll them; when an app's list is
// full, the name seen least recently makes room.
func (t *recentBlocked) add(uid int, name string) {
	if name == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.seq++
	l, known := t.m[uid]
	if !known && len(t.m) >= maxBlockedApps {
		return
	}
	for _, e := range l {
		if e.Name == name {
			e.Count++
			e.seen = t.seq
			return
		}
	}
	if len(l) >= maxBlockedPerApp {
		old := 0
		for i, e := range l {
			if e.seen < l[old].seen {
				old = i
			}
		}
		l = append(l[:old], l[old+1:]...)
	}
	t.m[uid] = append(l, &blockedEntry{BlockedName{name, 1}, t.seq})
}

func (t *recentBlocked) list(uid int) []BlockedName {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]BlockedName, 0, len(t.m[uid]))
	for _, e := range t.m[uid] {
		out = append(out, e.BlockedName)
	}
	return out
}

func (t *recentBlocked) clear() {
	t.mu.Lock()
	t.m = map[int][]*blockedEntry{}
	t.mu.Unlock()
}

// blockedName records a name the filter refused for uid, unless it is an
// encrypted-DNS server.
func (a *adblock) blockedName(c *abConfig, uid int, name string) {
	if _, isDoH := c.doh.Match(name); isDoH {
		return
	}
	a.blocked.add(uid, name)
}

// RecentBlockedJSON returns the names recently blocked for uid, in order of
// first sighting: [{"name":"…","count":3}, …]. Never fails; "[]" when none.
func (r *Router) RecentBlockedJSON(uid int64) (out string) {
	defer func() {
		if recover() != nil {
			out = "[]"
		}
	}()
	b, err := json.Marshal(r.ab.blocked.list(int(uid)))
	if err != nil {
		return "[]"
	}
	return string(b)
}

// SetAllowList replaces the allow list with names (one per line, the same
// forms as the list files; each also allows its subdomains) without
// reloading the block lists. It applies to every app at once. Lines that
// aren't a domain are skipped. Blocking stays as it was if anything fails.
func (r *Router) SetAllowList(names string) (err error) {
	defer recoverTo(&err)
	return r.setNames("allow list", names, func(c *abConfig, l *filter.List) { c.allow = l })
}

// SetBlockedSites replaces the sites you block yourself, in the same form and
// with the same effect at once as SetAllowList. They count for every app that
// is filtered at all, and the block lists can be reloaded without them.
func (r *Router) SetBlockedSites(names string) (err error) {
	defer recoverTo(&err)
	return r.setNames("your blocked sites", names, func(c *abConfig, l *filter.List) { c.mine = l })
}

func (r *Router) setNames(what, names string, set func(*abConfig, *filter.List)) error {
	l, _, _, err := filter.ParseList(names)
	if err != nil {
		return err
	}
	if l.Len() == 0 {
		l = nil
	}
	r.ab.cfgMu.Lock()
	defer r.ab.cfgMu.Unlock()
	c := *r.ab.cfg.Load()
	set(&c, l)
	r.ab.cfg.Store(finish(&c))
	r.logf("%s: %d names", what, l.Len())
	return nil
}

// SiteName is the site in what someone typed or pasted, such as
// "https://www.Example.com/page", as the lists hold it ("www.example.com");
// "" when there is none. A registry's ending, such as com or co.uk, is none: it
// would block a whole country's or kind of sites. One company's, such as
// github.io, is a site, though others have pages under it.
func SiteName(text string) string {
	s := strings.TrimSpace(text)
	if _, rest, ok := strings.Cut(s, "://"); ok {
		s = rest
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	s, _, _ = strings.Cut(s, ":")
	s = strings.TrimPrefix(s, "*.")
	n, ok := filter.Normalize(s)
	if !ok || !strings.Contains(n, ".") {
		return ""
	}
	if _, err := netip.ParseAddr(n); err == nil {
		return "" // the lists hold names; an address is not looked up
	}
	if suffix, registry := publicsuffix.PublicSuffix(n); registry && suffix == n {
		return ""
	}
	return n
}
