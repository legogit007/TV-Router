package wgprobe

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/legogit007/tv-router/golib/internal/wgconf"
	"github.com/legogit007/tv-router/golib/internal/wgtest"
	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func genKey(t *testing.T) (privB64, pubB64 string, privHex, pubHex string) {
	t.Helper()
	priv := make([]byte, 32)
	if _, err := rand.Read(priv); err != nil {
		t.Fatal(err)
	}
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(priv), base64.StdEncoding.EncodeToString(pub),
		hex.EncodeToString(priv), hex.EncodeToString(pub)
}

// startFakeServer runs a WireGuard peer on localhost whose netstack serves
// HTTP at 10.0.0.1:80, answering {"ip": exitIP}. It stands in for one
// country's WireGuard server.
func startFakeServer(t *testing.T, exitIP, clientPubHex string) (serverPubB64 string, port string) {
	t.Helper()
	_, pubB64, privHex, _ := genKey(t)
	tunDev, tnet, err := netstack.CreateNetTUN(
		[]netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil, wgconf.DefaultMTU)
	if err != nil {
		t.Fatal(err)
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "server: "))
	uapi := fmt.Sprintf("private_key=%s\nlisten_port=0\npublic_key=%s\nallowed_ip=10.0.0.2/32\n", privHex, clientPubHex)
	if err := dev.IpcSet(uapi); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dev.Close)

	dump, _ := dev.IpcGet()
	for line := range strings.SplitSeq(dump, "\n") {
		if v, ok := strings.CutPrefix(line, "listen_port="); ok {
			port = v
		}
	}
	if port == "" || port == "0" {
		t.Fatal("server has no listen port")
	}

	ln, err := tnet.ListenTCP(&net.TCPAddr{Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	go func() { // returns when the listener closes at cleanup
		_ = http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.URL.Path == "/down" { // speed test: N zero bytes, like Cloudflare's __down
				n, _ := strconv.Atoi(req.URL.Query().Get("bytes"))
				_, _ = w.Write(make([]byte, n)) // a short body shows up in the test's byte count
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"ip": exitIP}) // a bad body fails the probe
		}))
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return pubB64, port
}

// TestSpeedTestThroughTunnel: the download goes through the tunnel and
// counts every byte; a failing server gives an error, not a speed.
func TestSpeedTestThroughTunnel(t *testing.T) {
	s := NewProber(nil)
	defer s.StopAll()
	cPriv, _, _, cPubHex := genKey(t)
	sPub, port := startFakeServer(t, "203.0.113.10", cPubHex)
	conf := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.0.0.0/24\nEndpoint = 127.0.0.1:%s\n",
		cPriv, sPub, port)
	if err := s.AddTunnel("UK", conf); err != nil {
		t.Fatal(err)
	}
	const size = 1 << 20
	var res []SpeedResult
	if err := json.Unmarshal([]byte(s.SpeedTestAll("http://10.0.0.1/down?bytes=%d", size, 20)), &res); err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || res[0].Name != "UK" || res[0].Error != "" || res[0].Bytes != size || res[0].Mbps <= 0 {
		t.Fatalf("speed result = %+v", res)
	}
	// Nothing listens on 10.0.0.1:81: an error and no speed figure.
	res = nil // fresh slice: Unmarshal would keep fields the second result omits
	if err := json.Unmarshal([]byte(s.SpeedTestAll("http://10.0.0.1:81/down?bytes=%d", size, 3)), &res); err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || res[0].Error == "" || res[0].Mbps != 0 {
		t.Fatalf("failing server result = %+v", res)
	}
}

// TestTwoTunnelsAtOnce is the core of per-app routing in miniature: two
// WireGuard tunnels in one process, both up at the same time, each reaching its
// own server. Both clients deliberately use the same interface address
// (10.0.0.2), the case we must handle if every WireGuard config has the same
// Address.
func TestTwoTunnelsAtOnce(t *testing.T) {
	s := NewProber(nil)
	defer s.StopAll()

	for _, c := range []struct{ name, exit string }{{"US", "203.0.113.10"}, {"IN", "203.0.113.20"}} {
		cPriv, _, _, cPubHex := genKey(t)
		sPub, port := startFakeServer(t, c.exit, cPubHex)
		conf := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.0.0.0/24\nEndpoint = 127.0.0.1:%s\n",
			cPriv, sPub, port)
		if err := s.AddTunnel(c.name, conf); err != nil {
			t.Fatal(err)
		}
	}
	if s.runningCount() != 2 {
		t.Fatalf("running = %d, want 2", s.runningCount())
	}

	var results []ProbeResult
	if err := json.Unmarshal([]byte(s.ProbeAll("http://10.0.0.1/", 10)), &results); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"IN": "203.0.113.20", "US": "203.0.113.10"}
	for _, r := range results {
		if r.Error != "" {
			t.Fatalf("%s: %s", r.Name, r.Error)
		}
		if r.ExitIP != want[r.Name] {
			t.Errorf("%s exit = %s, want %s", r.Name, r.ExitIP, want[r.Name])
		}
		if r.HandshakeAgeSec < 0 {
			t.Errorf("%s: no handshake recorded", r.Name)
		}
	}
	if len(results) != 2 {
		t.Fatalf("got %d results", len(results))
	}
}

// Routing is about to start with the same keys: a check that waits for a dead
// server ends now, and nothing starts after it.
func TestStopAllEndsRunningChecks(t *testing.T) {
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = silent.Close() }()
	priv, _, _, _ := genKey(t)
	_, pub, _, _ := genKey(t)
	conf := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\nDNS = 10.0.0.1\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = %s\n", priv, pub, silent.LocalAddr())
	for name, check := range map[string]func(*Prober){
		"exit IPs":  func(p *Prober) { p.ProbeAll("http://10.0.0.1/", 20) },
		"speed":     func(p *Prober) { p.SpeedTestAll("http://10.0.0.1/?bytes=%d", 1<<20, 20) },
		"locations": func(p *Prober) { _, _ = p.CheckLocations("", 20) },
	} {
		t.Run(name, func(t *testing.T) {
			p := NewProber(nil)
			for _, cc := range []string{"NZ", "UK"} {
				if err := p.AddTunnel(cc, conf); err != nil {
					t.Fatal(err)
				}
			}
			done := make(chan struct{})
			go func() { defer close(done); check(p) }()
			time.Sleep(200 * time.Millisecond)
			began := time.Now()
			p.StopAll()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Errorf("still running %v after StopAll", time.Since(began))
				<-done
			}
			if err := p.AddTunnel("IE", conf); err == nil {
				t.Error("a tunnel started after StopAll")
				p.StopAll()
			}
		})
	}
}

// The app logs the error, and the log must not name the server.
func TestLookupErrorDoesNotNameTheServer(t *testing.T) {
	priv, _, _, _ := genKey(t)
	_, pub, _, _ := genKey(t)
	p := NewProber(nil)
	defer p.StopAll()
	err := p.AddTunnel("NZ", fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = myserver.invalid:51820\n", priv, pub))
	if err == nil || strings.Contains(err.Error(), "myserver") {
		t.Errorf("%v", err)
	}
}

// Stopping a check while data flows must not end the process.
func TestStopInMidDownload(t *testing.T) {
	conf, _ := wgtest.Conf(t, "x", "", "", "")
	for i := range 60 {
		p := NewProber(nil)
		if err := p.AddTunnel("a", conf); err != nil {
			t.Fatal(err)
		}
		dial := p.tunnels["a"].dial
		var downloads sync.WaitGroup
		for range 4 {
			downloads.Go(func() {
				_, _, _, _ = download(p.ctx, dial, "http://10.0.0.1/down?bytes=16000000", 16000000, 5*time.Second)
			})
		}
		time.Sleep(time.Duration(40+i) * time.Millisecond)
		p.StopAll()
		downloads.Wait()
	}
}
