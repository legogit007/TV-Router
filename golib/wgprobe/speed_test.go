package wgprobe

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func quickSpeed(t *testing.T) {
	f, w, l, p := speedFor, speedWarmUp, speedLeast, pingEvery
	speedFor, speedWarmUp, speedLeast, pingEvery = time.Second, 400*time.Millisecond, 200*time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { speedFor, speedWarmUp, speedLeast, pingEvery = f, w, l, p })
}

// speedServer answers a small request at once, and hands each download, with
// its number from 1, to down.
func speedServer(t *testing.T, down func(n int64, w http.ResponseWriter, req *http.Request)) string {
	t.Helper()
	var n atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.RawQuery != "bytes=0" {
			down(n.Add(1), w, req)
		}
	}))
	t.Cleanup(s.Close)
	return s.URL + "/?bytes=%d"
}

func send(w http.ResponseWriter, req *http.Request, size int, every time.Duration, until time.Duration) {
	for began := time.Now(); time.Since(began) < until && req.Context().Err() == nil; time.Sleep(every) {
		if _, err := w.Write(make([]byte, size)); err != nil {
			return
		}
		_ = http.NewResponseController(w).Flush() // a closed connection ends the loop
	}
}

// The slow start says how far away the server is, not how fast the tunnel is.
func TestSpeedLeavesOutTheSlowStart(t *testing.T) {
	quickSpeed(t)
	url := speedServer(t, func(_ int64, w http.ResponseWriter, req *http.Request) {
		send(w, req, 1000, 20*time.Millisecond, 300*time.Millisecond)
		send(w, req, 50_000, 10*time.Millisecond, 5*time.Second)
	})
	r := measure(t.Context(), new(net.Dialer).DialContext, url, 100<<20, 5*time.Second)
	whole := float64(r.Bytes*8) / speedFor.Seconds() / 1e6
	if r.Error != "" || r.Mbps < whole*1.2 || r.LatencyMs < 1 || r.LoadedMs < 1 {
		t.Errorf("%+v, over the whole time %.1f Mbit/s", r, whole)
	}
}

// A fast line has everything just after the warm-up, when next to nothing is
// left to measure.
func TestSpeedOfAFastLine(t *testing.T) {
	quickSpeed(t)
	url := speedServer(t, func(_ int64, w http.ResponseWriter, req *http.Request) {
		send(w, req, 50_000, 10*time.Millisecond, speedWarmUp+5*time.Millisecond)
	})
	r := measure(t.Context(), new(net.Dialer).DialContext, url, 100<<20, 5*time.Second)
	if whole := float64(r.Bytes*8) / speedWarmUp.Seconds() / 1e6; r.Error != "" || r.Mbps < whole/2 || r.Mbps > whole*1.5 {
		t.Errorf("%+v, about %.1f Mbit/s", r, whole)
	}
}

// One connection that gets no answer, or breaks off, leaves the others' speed.
func TestSpeedWithOneBadConnection(t *testing.T) {
	quickSpeed(t)
	for name, bad := range map[string]func(http.ResponseWriter, *http.Request){
		"silent": func(_ http.ResponseWriter, req *http.Request) { <-req.Context().Done() },
		"broken": func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) },
		"429":    func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) },
	} {
		t.Run(name, func(t *testing.T) {
			url := speedServer(t, func(n int64, w http.ResponseWriter, req *http.Request) {
				if n == 2 {
					bad(w, req)
					return
				}
				send(w, req, 10_000, 10*time.Millisecond, 5*time.Second)
			})
			if r := measure(t.Context(), new(net.Dialer).DialContext, url, 100<<20, 5*time.Second); r.Error != "" || r.Mbps <= 0 {
				t.Errorf("%+v", r)
			}
		})
	}
}

func TestSpeedOfAServerThatSendsNothing(t *testing.T) {
	quickSpeed(t)
	for name, c := range map[string]struct {
		down http.HandlerFunc
		want string
	}{
		"silent":  {func(_ http.ResponseWriter, req *http.Request) { <-req.Context().Done() }, "no data arrived"},
		"refuses": {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) }, "HTTP 429"},
		"empty":   {func(http.ResponseWriter, *http.Request) {}, "sent nothing"},
	} {
		t.Run(name, func(t *testing.T) {
			url := speedServer(t, func(_ int64, w http.ResponseWriter, req *http.Request) { c.down(w, req) })
			if r := measure(t.Context(), new(net.Dialer).DialContext, url, 1<<20, time.Second); !strings.Contains(r.Error, c.want) || r.Mbps != 0 {
				t.Errorf("%+v", r)
			}
		})
	}
}

func TestSpeedStops(t *testing.T) {
	url := speedServer(t, func(_ int64, w http.ResponseWriter, req *http.Request) {
		send(w, req, 1000, 10*time.Millisecond, time.Minute)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	began := time.Now()
	measure(ctx, new(net.Dialer).DialContext, url, 100<<20, 20*time.Second)
	if d := time.Since(began); d > 2*time.Second {
		t.Errorf("went on for %v", d)
	}
}

// A country's spare can have the main config's key, which can't run twice.
func TestRemoveTunnelFreesItsName(t *testing.T) {
	s := NewProber(nil)
	defer s.StopAll()
	priv, _, _, _ := genKey(t)
	_, pub, _, _ := genKey(t)
	conf := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:9\n", priv, pub)
	for range 2 {
		if err := s.AddTunnel("GB", conf); err != nil {
			t.Fatal(err)
		}
		s.RemoveTunnel("GB")
	}
	s.RemoveTunnel("GB") // not running: nothing happens
	if s.runningCount() != 0 {
		t.Error("still running")
	}
}
