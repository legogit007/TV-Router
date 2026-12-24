package wgprobe

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"sort"
	"time"

	"github.com/legogit007/tv-router/golib/internal/geocheck"
)

// locationResult is one tunnel's location check (docs/location-check.md).
type locationResult struct {
	Name string `json:"country"`
	geocheck.Result
}

// CheckLocations asks public IP-location services, through each running
// tunnel, where they place its exit IP, and returns []locationResult as JSON
// sorted by name. Names are resolved with DNS over HTTPS through the same
// tunnel. proxycheckKey is optional. Slow: call off the main thread.
func (s *Prober) CheckLocations(proxycheckKey string, timeoutSec int) (out string, err error) {
	defer recoverTo(&err)
	if !geocheck.ValidKey(proxycheckKey) {
		return "", errors.New("that isn't a proxycheck.io key (letters, digits and hyphens only)")
	}
	if timeoutSec <= 0 {
		timeoutSec = 45
	}
	s.mu.Lock()
	list := make([]*tunnel, 0, len(s.tunnels))
	for _, t := range s.tunnels {
		list = append(list, t)
	}
	s.mu.Unlock()
	sort.Slice(list, func(a, b int) bool { return list[a].name < list[b].name })
	res := make([]locationResult, 0, len(list))
	for _, t := range list {
		ctx, cancel := context.WithTimeout(s.ctx, time.Duration(timeoutSec)*time.Second)
		dial := func(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
			return t.dial(ctx, "tcp", ap.String())
		}
		res = append(res, locationResult{Name: t.name, Result: geocheck.Check(ctx, geocheck.DoHDial(dial), proxycheckKey)})
		cancel()
	}
	if s.ctx.Err() != nil {
		return "", errStopped
	}
	b, _ := json.Marshal(res)
	return string(b), nil
}
