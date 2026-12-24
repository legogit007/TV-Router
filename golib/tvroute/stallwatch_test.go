package tvroute

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"

	"github.com/legogit007/tv-router/golib/internal/wgconf"
	"github.com/legogit007/tv-router/golib/internal/wgengine"
	"github.com/legogit007/tv-router/golib/internal/wgtest"
)

func TestStallRule(t *testing.T) {
	t0 := time.Unix(1_000_000, 0)
	at := func(ms int) time.Time { return t0.Add(time.Duration(ms) * time.Millisecond) }
	limit := int(stallAfter / time.Millisecond)
	recent := int(stallRecent / time.Millisecond)

	quiet := func(what string, s *stallWatch, ms int, asked, heard int64) {
		t.Helper()
		if began, lasted := s.sample(at(ms), asked, heard); began || lasted != 0 {
			t.Fatalf("%s: began %v, lasted %v", what, began, lasted)
		}
	}
	// Someone paused the film: nothing is asked, however long it takes.
	s := &stallWatch{}
	quiet("first data", s, 0, 1, 10)
	quiet("pause", s, 600_000, 1, 10)

	// Asked and answered in time.
	s = &stallWatch{}
	quiet("first data", s, 0, 1, 10)
	quiet("asked", s, 1000, 2, 10)
	quiet("not yet", s, 1000+limit-1, 3, 10)
	quiet("answered", s, 1000+limit, 3, 11)

	// Asked with no answer: one stall, timed from the first question.
	s = &stallWatch{}
	quiet("first data", s, 0, 1, 10)
	quiet("asked", s, 8000, 2, 10)
	if began, _ := s.sample(at(8000+limit), 3, 10); !began {
		t.Fatal("no stall")
	}
	quiet("goes on", s, 12_000, 9, 10)
	if _, lasted := s.sample(at(13_000), 9, 11); lasted != 5*time.Second {
		t.Fatalf("lasted %v", lasted)
	}
	quiet("over", s, 13_250, 9, 12)

	// A tunnel that had no data lately is the tunnel watch's business.
	s = &stallWatch{}
	quiet("asked, never any data", s, 0, 1, 0)
	quiet("asked, never any data", s, limit, 1, 0)
	s = &stallWatch{}
	quiet("first data", s, 0, 1, 10)
	quiet("asked much later", s, recent+1, 2, 10)
	quiet("asked much later", s, recent+1+limit, 2, 10)
}

func TestStallAsksTheServerSparingly(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	s := &stallWatch{}
	if s.ask(now, now.Add(-device.RekeyTimeout), device.RekeyTimeout) || s.silent(now.Add(time.Hour)) {
		t.Error("asked though the engine wouldn't send, or called that silence")
	}
	if !s.ask(now, now.Add(-time.Minute), device.RekeyTimeout) {
		t.Error("not asked")
	}
	if s.silent(now.Add(stallAnswer-1)) || !s.silent(now.Add(stallAnswer)) {
		t.Error("wrong time to answer")
	}
	if s.ask(now.Add(stallAskEvery-1), now.Add(-time.Minute), device.RekeyTimeout) || s.silent(now.Add(time.Hour)) {
		t.Error("asked again too soon, or an earlier question counts for this stall")
	}
	if !s.ask(now.Add(stallAskEvery), now, device.RekeyTimeout) {
		t.Error("never asked again")
	}
}

type fakeDevice struct {
	wgengine.Device
	handshake time.Time
}

func (d *fakeDevice) AskPeer(string) {}

func (d *fakeDevice) IpcGet() (string, error) {
	return fmt.Sprintf("last_handshake_time_sec=%d\nlast_handshake_time_nsec=%d\n", d.handshake.Unix(), d.handshake.Nanosecond()), nil
}

// The server's answer and the app's data can arrive between the same two samples.
func TestStallAnswerSeenWithTheData(t *testing.T) {
	t0 := time.Unix(1_000_000, 0)
	for name, c := range map[string]struct {
		answer time.Duration // after the watch asked
		silent int64
	}{
		"in time":  {stallAnswer - 100*time.Millisecond, 0},
		"too late": {stallAnswer + 100*time.Millisecond, 1},
	} {
		t.Run(name, func(t *testing.T) {
			dev := &fakeDevice{handshake: t0.Add(-time.Minute)}
			tun := &tunnel{country: "GB", dev: dev, cfg: &wgconf.Config{Peers: make([]wgconf.Peer, 1)}}
			r := NewRouter(&lineLog{}, fakeOwner{})
			s := &stallWatch{}
			tun.stalls.heard.Store(1)
			r.watchStall(tun, s, t0)
			tun.stalls.asked.Store(1)
			r.watchStall(tun, s, t0)
			asked := t0.Add(stallAfter)
			r.watchStall(tun, s, asked)
			dev.handshake = asked.Add(c.answer)
			tun.stalls.heard.Store(2)
			r.watchStall(tun, s, asked.Add(stallAnswer+150*time.Millisecond))
			if all, silent := tun.stalls.all.Load(), tun.stalls.silent.Load(); all != 1 || silent != c.silent {
				t.Errorf("all %d, silent %d, want 1, %d", all, silent, c.silent)
			}
		})
	}
}

func TestWantsAnswer(t *testing.T) {
	tcp := func(flags byte, data string) []byte {
		b := buildPacket(t, false, protoTCP, "10.0.0.2", "198.51.100.1", 1234, 443, []byte(data))
		b[20+13] = flags
		return b
	}
	for name, c := range map[string]struct {
		b    []byte
		want bool
	}{
		"SYN":         {tcp(tcpSYN, ""), true},
		"data":        {tcp(tcpACK, "GET"), true},
		"ACK":         {tcp(tcpACK, ""), false},
		"DNS":         {buildPacket(t, false, protoUDP, "10.0.0.2", "10.0.0.1", 1234, 53, []byte("query")), true},
		"other UDP":   {buildPacket(t, false, protoUDP, "10.0.0.2", "198.51.100.1", 1234, 443, []byte("quic")), false},
		"IPv6 data":   {buildPacket(t, true, protoTCP, "fd00::2", "2001:db8::1", 1234, 443, []byte("GET")), true},
		"IPv6 no DNS": {buildPacket(t, true, protoUDP, "fd00::2", "2001:db8::1", 1234, 443, []byte("quic")), false},
	} {
		p, ok := parse(c.b)
		if !ok || wantsAnswer(p) != c.want {
			t.Errorf("%s: parsed %v, want %v", name, ok, c.want)
		}
	}
}

// On both engines: a website that is silent is not a stall of the server, a
// server that is silent is, and the watch leaves the tunnel as it is.
func TestStallWatchTellsServerFromWebsite(t *testing.T) {
	ask := stallAskEvery
	stallAskEvery = 0
	t.Cleanup(func() { stallAskEvery = ask })
	for name, c := range map[string]struct{ settings, iface string }{
		"WireGuard": {},
		"AmneziaWG": {"jc=2\njmin=10\njmax=50\n", "Jc = 2\nJmin = 10\nJmax = 50\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			conf, port := wgtest.Conf(t, "x", c.settings, c.iface, "")
			relay := wgtest.NewRelay(t, port)
			conf = strings.ReplaceAll(conf, "127.0.0.1:"+port, "127.0.0.1:"+relay.Port)
			lines := &lineLog{}
			r := NewRouter(lines, fakeOwner{80: 10001, 9: 10001})
			defer r.Stop()
			if err := r.AddTunnel("GB", conf); err != nil {
				t.Fatal(err)
			}
			if err := r.SetUidMap("10001=GB"); err != nil {
				t.Fatal(err)
			}
			apps := startRouter(t, r)
			dial := func(to string, wait time.Duration) (net.Conn, error) {
				ctx, cancel := context.WithTimeout(t.Context(), wait)
				defer cancel()
				return apps.DialContext(ctx, "tcp4", to)
			}
			get := func() {
				t.Helper()
				c, err := dial("10.0.0.1:80", 15*time.Second)
				if err != nil {
					t.Fatalf("%v; log %q", err, lines.all())
				}
				_ = c.Close()
			}
			get()
			time.Sleep(device.RekeyTimeout + 500*time.Millisecond) // the engine sends no handshake before
			before := lastHandshake(r.tuns["GB"].dev)
			portBefore := listenPort(t, r.tuns["GB"])
			get()
			if c, err := dial("198.51.100.1:9", 4*time.Second); err == nil {
				_ = c.Close()
				t.Fatal("the silent website answered")
			}
			get()
			waitFor(t, "the website's stall", lines, func() bool { return tunnelStatus(t, r, "GB").Stalls == 1 })
			if s := tunnelStatus(t, r, "GB"); s.StallsSilent != 0 || !lastHandshake(r.tuns["GB"].dev).After(before) {
				t.Fatalf("%+v; the server's answer wasn't seen", s)
			}

			time.Sleep(device.RekeyTimeout + 500*time.Millisecond)
			get()
			relay.Mute.Store(true)
			// Longer than the engine waits before its own next handshake.
			if c, err := dial("10.0.0.1:80", 8*time.Second); err == nil {
				_ = c.Close()
				t.Fatal("a muted server answered")
			}
			relay.Mute.Store(false)
			get()
			waitFor(t, "the server's stall", lines, func() bool { return tunnelStatus(t, r, "GB").StallsSilent == 1 })
			if s := tunnelStatus(t, r, "GB"); s.LongestStallMs < 2000 || !lines.has("VPN server didn't answer") {
				t.Errorf("%+v, log %q", s, lines.all())
			}
			if now := listenPort(t, r.tuns["GB"]); now != portBefore {
				t.Errorf("port moved from %s to %s", portBefore, now)
			}
		})
	}
}

func listenPort(t *testing.T, tn *tunnel) string {
	t.Helper()
	dump, err := tn.dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(dump, "listen_port=")
	port, _, _ := strings.Cut(rest, "\n")
	return port
}
