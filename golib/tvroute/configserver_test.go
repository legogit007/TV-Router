package tvroute

import (
	"strings"
	"testing"
)

func TestConfigServer(t *testing.T) {
	key := strings.Repeat("A", 42) + "E="
	wg := "[Interface]\nPrivateKey = " + key + "\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = " + key +
		"\nAllowedIPs = 0.0.0.0/0\nEndpoint = nz.vpn.example:51820\n"
	for conf, want := range map[string]string{
		wg:                                    "nz.vpn.example:51820",
		"socks5://user:secret@192.0.2.7:1080": "192.0.2.7:1080",
		"hysteria2://secret@proxy.example:443/?sni=x": "proxy.example:443",
	} {
		got, err := ConfigServer(conf)
		if err != nil || got != want {
			t.Errorf("got %q, %v; want %q", got, err, want)
		}
	}
	_, err := ConfigServer(strings.Replace(wg, "Address", "Bogus", 1))
	if err == nil || strings.Contains(err.Error(), key) {
		t.Errorf("bad config: %v", err)
	}
}
