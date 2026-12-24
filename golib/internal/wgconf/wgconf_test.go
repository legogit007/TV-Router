package wgconf

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/crypto/curve25519"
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

// Some Windows programs start a UTF-8 file with a byte-order mark. The phone's
// browser drops it, but a file sent over adb still has it.
func TestParseByteOrderMark(t *testing.T) {
	priv, pub, _, _ := genKey(t)
	conf := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.2.0.2/32\nDNS = 10.2.0.1\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 198.51.100.7:51820\n", priv, pub)
	for _, text := range []string{conf, "\ufeff" + conf, "\ufeff# saved on Windows\r\n" + conf} {
		if _, err := Parse(text); err != nil {
			t.Errorf("%.12q…: %v", text, err)
		}
	}
}

func TestParseConfig(t *testing.T) {
	priv, pub, privHex, pubHex := genKey(t)
	conf := fmt.Sprintf(`# comment
[Interface]
PrivateKey = %s
Address = 10.2.0.2/32, fd00::2/128
DNS = 10.2.0.1, example.internal

[Peer]
PublicKey = %s
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 198.51.100.7:51820
PersistentKeepalive = 25
`, priv, pub)
	cfg, err := Parse(conf)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PrivateKeyHex != privHex || cfg.Peers[0].PublicKeyHex != pubHex {
		t.Fatal("keys not converted to hex correctly")
	}
	if got := fmt.Sprint(cfg.Addresses); got != "[10.2.0.2 fd00::2]" {
		t.Fatalf("addresses = %q", got)
	}
	if len(cfg.DNS) != 1 || cfg.DNS[0].String() != "10.2.0.1" {
		t.Fatalf("dns = %v", cfg.DNS)
	}
	uapi, err := cfg.UAPI(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"private_key=" + privHex, "public_key=" + pubHex,
		"endpoint=198.51.100.7:51820", "persistent_keepalive_interval=25",
		"allowed_ip=0.0.0.0/0", "allowed_ip=::/0",
	} {
		if !strings.Contains(uapi, want+"\n") {
			t.Errorf("UAPI missing %q", want)
		}
	}
}

func TestParseConfigErrorsDoNotLeakKeys(t *testing.T) {
	priv, _, _, _ := genKey(t)
	_, err := Parse("[Interface]\nPrivateKey = " + priv + "\n")
	if err == nil {
		t.Fatal("expected error for config without Address/Peer")
	}
	if strings.Contains(err.Error(), priv) {
		t.Fatal("error message contains the private key")
	}
	_, err = Parse("[Interface]\nPrivateKey = notbase64!!\n")
	if err == nil || strings.Contains(err.Error(), "notbase64") {
		t.Fatalf("bad key error should be generic, got %v", err)
	}
}

func TestResolveAllOnHostNetwork(t *testing.T) {
	addrs, err := ResolveAllOnHostNetwork(t.Context(), "localhost")
	if err != nil {
		t.Skipf("no resolver here: %v", err)
	}
	seen := map[netip.Addr]bool{}
	for _, a := range addrs {
		if seen[a] || a.Is4In6() || !a.IsLoopback() {
			t.Fatalf("addrs %v: repeated, mapped or not loopback", addrs)
		}
		seen[a] = true
	}
	first, err := ResolveOnHostNetwork(t.Context(), "localhost")
	if err != nil || first != addrs[0] {
		t.Fatalf("ResolveOnHostNetwork = %v, %v; want %v", first, err, addrs[0])
	}
	if _, err := ResolveAllOnHostNetwork(t.Context(), "name.invalid"); err == nil {
		t.Fatal(".invalid resolved")
	}
}

// Every way Parse turns a config down, and that none of its errors repeats a
// key (the text comes from a phone and errors are shown and logged).
func TestParseRejects(t *testing.T) {
	priv, pub, _, _ := genKey(t)
	psk, _, _, _ := genKey(t)
	iface := "[Interface]\nPrivateKey = " + priv + "\nAddress = 10.2.0.2/32\n"
	peer := "[Peer]\nPublicKey = " + pub + "\nPresharedKey = " + psk + "\nEndpoint = 198.51.100.7:51820\nAllowedIPs = 0.0.0.0/0\n"
	for name, conf := range map[string]string{
		"unknown section":        "[Wireguard]\n" + iface + peer,
		"line without =":         iface + "MTU\n" + peer,
		"value before a section": "PrivateKey = " + priv + "\n" + iface + peer,
		"short private key":      "[Interface]\nPrivateKey = AAAA\nAddress = 10.2.0.2/32\n" + peer,
		"bad address":            iface + "Address = 10.2.0.300\n" + peer,
		"MTU too small":          iface + "MTU = 575\n" + peer,
		"MTU too large":          iface + "MTU = 65536\n" + peer,
		"MTU not a number":       iface + "MTU = big\n" + peer,
		"bad public key":         iface + "[Peer]\nPublicKey = " + pub[:20] + "\nEndpoint = 198.51.100.7:51820\n",
		"bad preshared key":      iface + "[Peer]\nPublicKey = " + pub + "\nPresharedKey = x\nEndpoint = 198.51.100.7:51820\n",
		"endpoint without port":  iface + "[Peer]\nPublicKey = " + pub + "\nEndpoint = 198.51.100.7\n",
		"bad allowed IP":         iface + peer + "AllowedIPs = 10.0.0.1\n",
		"negative keepalive":     iface + peer + "PersistentKeepalive = -1\n",
		"keepalive too large":    iface + peer + "PersistentKeepalive = 65536\n",
		"no private key":         "[Interface]\nAddress = 10.2.0.2/32\n" + peer,
		"no address":             "[Interface]\nPrivateKey = " + priv + "\n" + peer,
		"no peer":                iface,
		"peer without endpoint":  iface + "[Peer]\nPublicKey = " + pub + "\n",
		"line over 64 KiB":       iface + "# " + strings.Repeat("x", 70_000) + "\n" + peer,
	} {
		_, err := Parse(conf)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		for _, key := range []string{priv, pub, psk} {
			if strings.Contains(err.Error(), key) {
				t.Errorf("%s: error %q contains a key", name, err)
			}
		}
	}
	// Accepted forms: a bare address, keepalive off, a preshared key, and
	// wg-quick host settings that a userspace client ignores.
	cfg, err := Parse(iface + "Address = fd00::2\nMTU = 1280\nListenPort = 51820\nPostUp = true\n" + peer + "PersistentKeepalive = off\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MTU != 1280 || len(cfg.Addresses) != 2 || cfg.Peers[0].Keepalive != (span{}) || cfg.Peers[0].PresharedKeyHex == "" {
		t.Fatalf("%+v", cfg)
	}
}

func TestUAPIResolvesAndChecksEndpoint(t *testing.T) {
	priv, pub, _, _ := genKey(t)
	psk, _, pskHex, _ := genKey(t)
	conf := func(endpoint string) *Config {
		t.Helper()
		cfg, err := Parse("[Interface]\nPrivateKey = " + priv + "\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = " + pub + "\nPresharedKey = " + psk + "\nEndpoint = " + endpoint + "\n")
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	resolve := func(host string) (netip.Addr, error) {
		if host == "vpn.example" {
			return netip.MustParseAddr("2001:db8::7"), nil
		}
		return netip.Addr{}, fmt.Errorf("no such host %s", host)
	}
	uapi, err := conf("vpn.example:51820").UAPI(resolve)
	if err != nil || !strings.Contains(uapi, "endpoint=[2001:db8::7]:51820\n") || !strings.Contains(uapi, "preshared_key="+pskHex+"\n") {
		t.Fatalf("%q %v", uapi, err)
	}
	uapi, err = conf("vpn.example:51820").UAPI(func(string) (netip.Addr, error) { return netip.Addr{}, nil })
	if err != nil || strings.Contains(uapi, "endpoint=") || !strings.Contains(uapi, "public_key=") {
		t.Fatalf("no address yet: %q %v", uapi, err)
	}
	for _, ep := range []string{"gone.example:51820", "198.51.100.7:0", "198.51.100.7:65536", "198.51.100.7:http"} {
		if _, err := conf(ep).UAPI(resolve); err == nil {
			t.Errorf("endpoint %s accepted", ep)
		}
	}
}

func TestAllPeersHavePSK(t *testing.T) {
	zero := strings.Repeat("0", 64)
	psk := strings.Repeat("ab", 32)
	cases := []struct {
		name string
		psks []string
		want bool
	}{
		{"no peers", nil, false},
		{"one peer with psk", []string{psk}, true},
		{"one peer without", []string{""}, false},
		{"all zeros", []string{zero}, false},
		{"two peers, one missing", []string{psk, ""}, false},
		{"two peers, one zeros", []string{psk, zero}, false},
		{"two peers with psk", []string{psk, psk}, true},
	}
	for _, c := range cases {
		cfg := &Config{}
		for _, k := range c.psks {
			cfg.Peers = append(cfg.Peers, Peer{PresharedKeyHex: k})
		}
		if got := cfg.AllPeersHavePSK(); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
