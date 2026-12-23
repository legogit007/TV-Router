package wgconf

import (
	"errors"
	"net/netip"
	"testing"
)

// FuzzParse: config files come from outside the app, so the parser and
// UAPI renderer must never panic on any input.
func FuzzParse(f *testing.F) {
	f.Add("[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0\n")
	f.Add("[Peer]\nEndpoint=[::1]:1\n")
	f.Add("=\n[\n]")
	f.Add("[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.2.0.2/32\nJc = 4\nJmin = 40\nJmax = 70\nS1 = 15\nS2 = 15\nS3 = 15\nS4 = 15\nH1 = 5-9\nH2 = 10\nH3 = 11\nH4 = 12-99\nI1 = <b 0xc0ff><r 16><rc 4><rd 5><t>\nHeaderProtectionKey = AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nContentPaddingAddition = 1-9\nRejectAfterTime = 170-190\nRandomTrailers = on\n[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nEndpoint = 1.2.3.4:51820\nPersistentKeepalive = 22-30\n")
	noNetwork := func(string) (netip.Addr, error) { return netip.Addr{}, errors.New("no network in fuzz") }
	f.Fuzz(func(t *testing.T, s string) {
		if cfg, err := Parse(s); err == nil {
			_, _ = cfg.UAPI(noNetwork)
			if stored, err := ParseStored(s); err != nil || stored.AmneziaWG() != cfg.AmneziaWG() || stored.MTU != cfg.MTU {
				t.Fatalf("read differently once stored: %v", err)
			}
		}
	})
}
