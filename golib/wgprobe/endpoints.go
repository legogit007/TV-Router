package wgprobe

import (
	"context"
	"net/netip"
	"strings"
	"time"

	"github.com/legogit007/tv-router/golib/internal/wgconf"
	"github.com/legogit007/tv-router/golib/internal/wgengine"
)

var resolveAll = wgconf.ResolveAllOnHostNetwork // tests replace it

const (
	addressWait  = 3 * time.Second // for one address of a server to answer, if it has others
	addressCheck = 50 * time.Millisecond
)

// addresses are those of the servers that have a name.
type addresses map[string][]netip.Addr

func (a addresses) most() int {
	n := 0
	for _, l := range a {
		n = max(n, len(l))
	}
	return n
}

// answered reports whether the peer with this public key has answered.
func answered(dev wgengine.Device, peer string) bool {
	dump, err := dev.IpcGet()
	if err != nil {
		return false
	}
	ours := false
	for line := range strings.SplitSeq(dump, "\n") {
		switch k, v, _ := strings.Cut(line, "="); k {
		case "public_key":
			ours = v == peer
		case "last_handshake_time_sec":
			if ours && v != "0" {
				return true
			}
		}
	}
	return false
}

// tryAddresses goes through the servers' addresses until one answers, or ctx
// ends. The device runs with the first of each.
func tryAddresses(ctx context.Context, dev wgengine.Device, cfg *wgconf.Config, servers addresses) {
	peer := cfg.InternetPeer()
	for i := 1; ; i++ {
		dev.AskPeer(peer)
		for end := time.Now().Add(addressWait); time.Now().Before(end); {
			if answered(dev, peer) {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(addressCheck):
			}
		}
		uapi, err := cfg.UAPI(func(host string) (netip.Addr, error) { return servers[host][i%len(servers[host])], nil })
		if err != nil {
			return
		}
		// New peers instead of a new address for these: the engine would wait
		// before it sends the same peer another handshake.
		if _, peers, ok := strings.Cut(uapi, "\npublic_key="); !ok || dev.IpcSet("replace_peers=true\npublic_key="+peers) != nil {
			return
		}
	}
}
