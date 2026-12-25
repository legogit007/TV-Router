package wgprobe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultSpeedURL is Cloudflare's speed-test download endpoint (the one its
// speed.cloudflare.com page uses); "bytes" sets the size. It needs no key.
const DefaultSpeedURL = "https://speed.cloudflare.com/__down?bytes=%d"

// One connection to a far server spends seconds getting up to speed, and a
// single lost packet slows it down again. Several together, timed once they
// are up to speed, show what the tunnel can carry.
const (
	speedConns   = 4
	maxSpeedSize = 100 << 20 // all connections together
)

// Package variables so tests can run quickly.
var (
	speedFor    = 8 * time.Second // from the first byte
	speedWarmUp = 2 * time.Second // left out of the speed
	speedLeast  = time.Second     // shorter than this says too little
	pingEvery   = 500 * time.Millisecond
)

// SpeedResult is one row of SpeedTestAll's JSON.
type SpeedResult struct {
	Name      string  `json:"name"`
	Mbps      float64 `json:"mbps,omitempty"`      // download speed once up to speed
	Bytes     int64   `json:"bytes,omitempty"`     // bytes actually received
	LatencyMs int64   `json:"latencyMs,omitempty"` // a small request's round trip on an open connection
	LoadedMs  int64   `json:"loadedMs,omitempty"`  // the same while the download runs; 0 if none was answered
	Error     string  `json:"error,omitempty"`
}

// SpeedTestAll measures each tunnel in turn (not in parallel, so they don't
// share the home connection) and returns []SpeedResult as JSON. Each downloads
// up to sizeBytes in all, for speedFor at most. urlFmt "" uses
// DefaultSpeedURL; it must contain one %d for the size. timeoutSec is how long
// a server has to start answering. The download goes through the tunnel's own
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
	if sizeBytes <= 0 || sizeBytes > maxSpeedSize {
		sizeBytes = maxSpeedSize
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
		r := measure(s.ctx, t.dial, urlFmt, sizeBytes, time.Duration(timeoutSec)*time.Second)
		r.Name = t.name
		results = append(results, r)
	}
	b, _ := json.Marshal(results)
	return string(b)
}

// measure times one tunnel: its round trip first, then a download over
// speedConns connections.
func measure(ctx context.Context, dial dialer, urlFmt string, size int64, timeout time.Duration) (r SpeedResult) {
	ctx, cancel := context.WithCancel(ctx)
	transport := &http.Transport{
		DialContext:         dial, // DNS + TCP both go through this tunnel
		TLSHandshakeTimeout: timeout,
		DisableCompression:  true,
		MaxIdleConnsPerHost: 1, // the round trips share one connection
	}
	client := &http.Client{Transport: transport}
	var wg sync.WaitGroup
	defer func() {
		cancel()
		wg.Wait()
		transport.CloseIdleConnections()
	}()

	ping := func() (time.Duration, error) {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		began := time.Now()
		err := fetch(ctx, client, fmt.Sprintf(urlFmt, 0), nil)
		return time.Since(began), err
	}
	// The first request also looks the name up and connects.
	if _, err := ping(); err != nil {
		r.Error = err.Error()
		return r
	}
	for range 3 {
		if d, err := ping(); err == nil {
			if ms := max(1, d.Milliseconds()); r.LatencyMs == 0 || ms < r.LatencyMs {
				r.LatencyMs = ms
			}
		}
	}

	var got atomic.Int64
	var began time.Time // the first byte; read only after a byte was counted
	var once sync.Once
	flowing := make(chan struct{})
	count := func(n int) {
		once.Do(func() { began = time.Now(); close(flowing) })
		got.Add(int64(n))
	}
	ended := make(chan error, speedConns)
	for range speedConns {
		wg.Go(func() { ended <- fetch(ctx, client, fmt.Sprintf(urlFmt, size/speedConns), count) })
	}

	// The speed is that of the bytes between from and to: from the end of the
	// warm-up until the first connection has all of its bytes, because the
	// others have the line to themselves after that.
	type mark struct {
		at    time.Time
		bytes int64
	}
	now := func() mark { return mark{time.Now(), got.Load()} }
	var from, to mark
	var failed error
	var warm, stop <-chan time.Time
	silent := time.NewTimer(timeout)
	defer silent.Stop()
	pings := make(chan time.Duration, 1)
	loaded := make([]time.Duration, 0, 16)
	for left := speedConns; left > 0; {
		select {
		case <-flowing:
			flowing = nil
			silent.Stop()
			warm, stop = time.After(speedWarmUp), time.After(speedFor)
		case <-warm:
			if to.at.IsZero() {
				from = now()
			}
			wg.Go(func() {
				for ctx.Err() == nil {
					if d, err := ping(); err == nil {
						select {
						case pings <- d:
						case <-ctx.Done():
						}
					}
					select {
					case <-time.After(pingEvery):
					case <-ctx.Done():
					}
				}
			})
		case d := <-pings:
			if to.at.IsZero() {
				loaded = append(loaded, d)
			}
		case err := <-ended:
			left--
			if err != nil {
				failed = err
			} else if to.at.IsZero() {
				to = now()
			}
		case <-stop:
			left = 0
		case <-silent.C:
			left, failed = 0, errors.New("no data arrived in time")
		}
	}
	r.Bytes = got.Load()
	if r.Bytes == 0 {
		if failed == nil {
			failed = errors.New("the server sent nothing")
		}
		r.Error = failed.Error()
		return r
	}
	if to.at.IsZero() {
		to = now()
	}
	// A line so fast that the first connection ended during the warm-up, or
	// just after it: too little is left to measure without the start.
	if from.at.IsZero() || to.at.Sub(from.at) < speedLeast {
		from = mark{at: began}
	}
	if d := to.at.Sub(from.at).Seconds(); d > 0 {
		r.Mbps = float64((to.bytes-from.bytes)*8) / d / 1e6
	}
	if len(loaded) > 0 {
		slices.Sort(loaded)
		r.LoadedMs = max(1, loaded[len(loaded)/2].Milliseconds())
	}
	return r
}

// fetch gets url and discards the body, telling count (which may be nil) of
// each part as it arrives.
func fetch(ctx context.Context, client *http.Client, url string, count func(n int)) (err error) {
	defer func() {
		// It runs on goroutines of its own, where a panic would end the app.
		if p := recover(); p != nil {
			err = fmt.Errorf("internal error: %v", p)
		}
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }() // read-only body: a close error changes nothing
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	buf := make([]byte, 32<<10)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 && count != nil {
			count(n)
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
