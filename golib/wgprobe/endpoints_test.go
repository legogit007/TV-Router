package wgprobe

import (
	"context"
	"encoding/json"
	"fmt"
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
