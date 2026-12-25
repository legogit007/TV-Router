package wgengine_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

	awgtun "github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/legogit007/tv-router/golib/internal/leakcheck"
	"github.com/legogit007/tv-router/golib/internal/testnet"
	"github.com/legogit007/tv-router/golib/internal/wgconf"
	"github.com/legogit007/tv-router/golib/internal/wgengine"
	"github.com/legogit007/tv-router/golib/internal/wgtest"
)

func TestMain(m *testing.M) { leakcheck.Main(m) }

// connect brings conf up the way the router does.
func connect(t *testing.T, conf string) (wgengine.Device, *wgconf.Config, *http.Client) {
	t.Helper()
	cfg, err := wgconf.Parse(conf)
	if err != nil {
		t.Fatal(err)
	}
	uapi, err := cfg.UAPI(nil)
	if err != nil {
		t.Fatal(err)
	}
	tunDev, tnet, err := testnet.CreateNetTUN(cfg.Addresses, nil, cfg.MTU)
	if err != nil {
		t.Fatal(err)
	}
	dev := wgengine.New(tunDev, cfg.AmneziaWG(), t.Logf)
	t.Cleanup(dev.Close)
	if err := dev.IpcSet(uapi); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	return dev, cfg, &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, n, a string) (net.Conn, error) {
			return tnet.DialContext(ctx, n, a)
		}},
	}
}

func fetch(t *testing.T, c *http.Client, path string) []byte {
	t.Helper()
	resp, err := c.Get("http://10.0.0.1" + path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const (
	hpKeyHex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	hpKeyB64 = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
)

// Every kind of setting carries traffic to a server that uses it too, and a
// large download and upload fit in packets of 1500 bytes with their IPv6 and
// UDP headers (48 bytes).
func TestTraffic(t *testing.T) {
	for name, c := range map[string]struct {
		server, iface, peer string
		amnezia             bool
	}{
		"plain": {"", "", "PersistentKeepalive = 25", false},
		"paddings, headers and packets first": {
			"s1=15\ns2=40\ns3=70\ns4=26\nh1=100-200\nh2=300-400\nh3=500\nh4=4000000000-4294967295\n",
			"S1=15\nS2=40\nS3=70\nS4=26\nH1=100-200\nH2=300-400\nH3=500\nH4=4000000000-4294967295\nJc=5\nJmin=40\nJmax=300\nI1=<b 0xc0ff><r 30><t>\nI2=<rc 9><rd 9>",
			"PersistentKeepalive = 20-30", true,
		},
		"header protection and random trailers": {
			"s1=16\ns2=16\ns3=16\ns4=16\nheader_protection_key=" + hpKeyHex + "\nrandom_trailers=1\ndisable_cookies=1\n",
			"S1=16\nS2=16\nS3=16\nS4=16\nHeaderProtectionKey=" + hpKeyB64 + "\nRandomTrailers=on\nDisableCookies=on", "", true,
		},
		"content padding": {
			"s4=100\ncontent_padding_addition=100-900\n",
			"S4=100\nContentPaddingAddition=100-900\nRekeyTimeout=4-6\nKeepaliveTimeout=8-12\nMaxHandshakeAttempts=15-20", "", true,
		},
		"client-only settings and a plain server": {
			"", "Jc=4\nJmin=40\nJmax=70\nI1=<b 0xc0ff><r 30>\nRekeyAfterTime=100-120\nRekeyTimeout=4-6\nRejectAfterTime=170-190\nKeepaliveTimeout=8-12\nMaxHandshakeAttempts=15-20\nDisableCookies=on\nContentPaddingAddition=1-50", "", true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			conf, port := wgtest.Conf(t, "203.0.113.10", c.server, c.iface, c.peer)
			relay := wgtest.NewRelay(t, port)
			dev, cfg, web := connect(t, strings.Replace(conf, "127.0.0.1:"+port, "127.0.0.1:"+relay.Port, 1))
			if _, plain := dev.(interface {
				LookupPeer(device.NoisePublicKey) *device.Peer
			}); plain == c.amnezia {
				t.Errorf("runs on %T", dev)
			}
			if got := string(fetch(t, web, "/")); got != "203.0.113.10" {
				t.Fatalf("got %q", got)
			}
			const size = 3 << 20
			if got := len(fetch(t, web, fmt.Sprintf("/down?bytes=%d", size))); got != size {
				t.Fatalf("downloaded %d of %d bytes", got, size)
			}
			resp, err := web.Post("http://10.0.0.1/", "application/octet-stream", bytes.NewReader(make([]byte, 200_000)))
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			up, down := relay.Up.Load(), relay.Down.Load()
			if full := int64(cfg.MTU); up <= full || down <= full {
				t.Errorf("no full packet seen: up to %d and %d bytes", up, down)
			}
			if up > 1452 || down > 1452 {
				t.Errorf("packets of up to %d and %d bytes don't fit", up, down)
			}
		})
	}
}

// What goes out first is what the config asks for: I1, the junk, then a
// handshake with its padding and its own type number.
func TestHandshakeLooksAsConfigured(t *testing.T) {
	conf, port := wgtest.Conf(t, "x", "s1=20\nh1=1000-2000\n", "S1=20\nH1=1000-2000\nJc=3\nJmin=50\nJmax=60\nI1=<b 0xc0ffee><r 10>", "")
	relay := wgtest.NewRelay(t, port)
	_, _, web := connect(t, strings.Replace(conf, "127.0.0.1:"+port, "127.0.0.1:"+relay.Port, 1))
	fetch(t, web, "/")
	p := relay.First()
	if len(p) < 5 || len(p[0]) != 13 || !bytes.HasPrefix(p[0], []byte{0xc0, 0xff, 0xee}) {
		t.Fatalf("I1 not sent first: %d packets", len(p))
	}
	for _, junk := range p[1:4] {
		if len(junk) < 50 || len(junk) > 60 {
			t.Errorf("junk of %d bytes", len(junk))
		}
	}
	if len(p[4]) != 20+148 {
		t.Fatalf("handshake of %d bytes", len(p[4]))
	}
	if typ := binary.LittleEndian.Uint32(p[4][20:]); typ < 1000 || typ > 2000 {
		t.Errorf("handshake type %d", typ)
	}
}

// The tunnel keeps working when Android's network changes.
func TestRebind(t *testing.T) {
	conf, _ := wgtest.Conf(t, "203.0.113.10", "s1=20\ns4=20\n", "S1=20\nS4=20\nJc=2\nJmax=50", "")
	dev, _, web := connect(t, conf)
	for range 3 {
		if got := string(fetch(t, web, "/")); got != "203.0.113.10" {
			t.Fatalf("got %q", got)
		}
		if err := dev.BindUpdate(); err != nil {
			t.Fatal(err)
		}
	}
}

// The largest values the parser lets through don't crash the engine.
func TestLimits(t *testing.T) {
	conf, _ := wgtest.Conf(t, "x", "", "Jc=122\nJmin=1\nJmax=1000\nI1=<t>\nI2=<t>\nI3=<t>\nI4=<t>\nI5=<r 1000>", "")
	_, _, web := connect(t, conf)
	if got := string(fetch(t, web, "/")); got != "x" {
		t.Fatalf("got %q", got)
	}

	// Junk with no size given, and the tags that stand for data there is none of.
	conf, _ = wgtest.Conf(t, "x", "", "Jc=3\nI1=<d><t>\nI2=<ds>\nI3=<dz 2><r 0>\nI4=<b 01>", "")
	_, _, web = connect(t, conf)
	if got := string(fetch(t, web, "/")); got != "x" {
		t.Fatalf("got %q", got)
	}

	// Paddings this large fit no packet that gets through; sending has to
	// fail quietly.
	conf, _ = wgtest.Conf(t, "x", "", "S1=65359\nS2=65415\nS3=65443\nS4=64195\nContentPaddingAddition=65535\nRandomTrailers=on", "PersistentKeepalive=1-65535")
	_, _, web = connect(t, conf)
	web.Timeout = time.Second
	if resp, err := web.Get("http://10.0.0.1/"); err == nil {
		_ = resp.Body.Close()
		t.Fatal("a plain server understood it")
	}
}

func TestCloseEndsEveryGoroutine(t *testing.T) {
	before := runtime.NumGoroutine()
	for range 5 {
		for _, amnezia := range []bool{false, true} {
			tunDev, _, err := testnet.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.0.0.2")}, nil, 1420)
			if err != nil {
				t.Fatal(err)
			}
			dev := wgengine.New(tunDev, amnezia, t.Logf)
			if err := dev.Up(); err != nil {
				t.Fatal(err)
			}
			dev.Close()
			dev.Close() // harmless
		}
	}
	deadline := time.Now().Add(10 * time.Second)
	for runtime.NumGoroutine() > before {
		if time.Now().After(deadline) {
			b := make([]byte, 1<<20)
			t.Fatalf("%d goroutines, %d before:\n%s", runtime.NumGoroutine(), before, b[:runtime.Stack(b, true)])
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// The adapter passes events on by number.
func TestEventsMatch(t *testing.T) {
	if int(tun.EventUp) != int(awgtun.EventUp) || int(tun.EventDown) != int(awgtun.EventDown) || int(tun.EventMTUUpdate) != int(awgtun.EventMTUUpdate) {
		t.Fatal("the two libraries number TUN events differently")
	}
}
