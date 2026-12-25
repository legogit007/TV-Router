package tvroute

// Location check (docs/location-check.md): asks public IP-location services
// where they place each tunnel's exit IP, through that tunnel, on the check
// stack the exit-IP log uses. Only on request; nothing is kept.

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/legogit007/tv-router/golib/internal/geocheck"
)

const locationTimeout = 45 * time.Second

var errRoutingStopped = errors.New("routing stopped during the check")

var errBadKey = errors.New("that isn't a proxycheck.io key (letters, digits and hyphens only)")

// locationResult is one country's location check.
type locationResult struct {
	Country string `json:"country"`
	geocheck.Result
}

// CheckLocations runs the location check through every country's tunnel,
// one after another, and returns []locationResult as JSON. proxycheckKey is
// optional ("" for none). Slow (seconds per country): call off the main
// thread.
func (r *Router) CheckLocations(proxycheckKey string) (out string, err error) {
	defer recoverTo(&err)
	if !geocheck.ValidKey(proxycheckKey) {
		return "", errBadKey
	}
	life := r.lifetime()
	ts := r.countryTunnels()
	res := make([]locationResult, 0, len(ts))
	for _, t := range ts {
		lr := locationResult{Country: t.country}
		if e := r.withExitStack(life, t, locationTimeout, func(ctx context.Context, dial geocheck.DialIP) {
			lr.Result = geocheck.Check(ctx, geocheck.DoHDial(dial), proxycheckKey)
		}); e != nil {
			lr.Err = e.Error()
		}
		if life.Err() != nil {
			return "", errRoutingStopped
		}
		if lr.Sources == nil {
			lr.Sources = []geocheck.Source{}
		}
		res = append(res, lr)
	}
	b, _ := json.Marshal(res)
	return string(b), nil
}
