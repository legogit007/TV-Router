package wgprobe

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/legogit007/tv-router/golib/internal/wgengine"
	"net/netip"
	"testing"
	"time"
)

// A server's name may have an address that this network can't reach, such as
// an IPv6 one. Another of its addresses then has to be tried.
func TestEveryAddressOfTheServerIsTried(t *testing.T) {
	was := resolveAll
	t.Cleanup(func() { resolveAll = was })
	resolveAll = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("240.0.0.1"), netip.MustParseAddr("240.0.0.2"), netip.MustParseAddr("127.0.0.1")}, nil
	}
	s := NewProber(nil)
	defer s.StopAll()
	cPriv, _, _, cPubHex := genKey(t)
	sPub, port := startFakeServer(t, "203.0.113.10", cPubHex)
	if err := s.AddTunnel("UK", fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.0.0.0/24\nEndpoint = vpn.example:%s\n",
		cPriv, sPub, port)); err != nil {
		t.Fatal(err)
	}
	var res []SpeedResult
	if err := json.Unmarshal([]byte(s.SpeedTestAll("http://10.0.0.1/down?bytes=%d", 1<<10, 12)), &res); err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || res[0].Error != "" {
		t.Fatalf("%+v", res)
	}
}

// Stopping doesn't wait for the addresses that are left.
func TestStopWhileAddressesAreTried(t *testing.T) {
	was := resolveAll
	t.Cleanup(func() { resolveAll = was })
	resolveAll = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("240.0.0.1"), netip.MustParseAddr("240.0.0.2")}, nil
	}
	s := NewProber(nil)
	cPriv, _, _, _ := genKey(t)
	_, sPub, _, _ := genKey(t)
	if err := s.AddTunnel("UK", fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.0.0.0/24\nEndpoint = vpn.example:51820\n", cPriv, sPub)); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	s.StopAll()
	if d := time.Since(began); d > time.Second {
		t.Errorf("stopping took %v", d)
	}
}

// A second peer that answers says nothing about the one that carries internet.
func TestOtherPeerDoesNotEndTheSearch(t *testing.T) {
	for _, keep := range []string{"PersistentKeepalive = 1\n"} {
		was := resolveAll
		resolveAll = func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("240.0.0.1"), netip.MustParseAddr("127.0.0.1")}, nil
		}
		s := NewProber(nil)
		cPriv, _, _, cPubHex := genKey(t)
		sPub, port := startFakeServer(t, "203.0.113.10", cPubHex)
		sPub2, port2 := startFakeServer(t, "203.0.113.11", cPubHex)
		if err := s.AddTunnel("UK", fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.0.0.0/24\nEndpoint = vpn.example:%s\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.9.0.1/32\nEndpoint = 127.0.0.1:%s\n%s",
			cPriv, sPub, port, sPub2, port2, keep)); err != nil {
			t.Fatal(err)
		}
		var res []SpeedResult
		if err := json.Unmarshal([]byte(s.SpeedTestAll("http://10.0.0.1/down?bytes=%d", 1<<10, 12)), &res); err != nil {
			t.Fatal(err)
		}
		if res[0].Error != "" {
			t.Errorf("keepalive %q: %+v", keep, res)
		}
		s.StopAll()
		resolveAll = was
	}
}

type dumpDev struct {
	wgengine.Device
	dump string
}

func (d dumpDev) IpcGet() (string, error) { return d.dump, nil }

func TestHandshakeIsThatOfTheInternetPeer(t *testing.T) {
	inet, lan := "public_key=aa\nlast_handshake_time_sec=1766700000\nrx_bytes=1\n", "public_key=bb\nlast_handshake_time_sec=0\nrx_bytes=2\n"
	for _, dump := range []string{inet + lan, lan + inet} {
		if age, rx, _ := stats(dumpDev{dump: dump}, "aa"); age < 0 || rx != 3 {
			t.Errorf("age %d, %d bytes", age, rx)
		}
		if age, _, _ := stats(dumpDev{dump: dump}, "bb"); age >= 0 {
			t.Errorf("age %d of the peer that never answered", age)
		}
	}
}
