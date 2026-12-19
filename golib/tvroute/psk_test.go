package tvroute

import (
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
)

func TestConfigHasPSK(t *testing.T) {
	b64 := func() string {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(b)
	}
	priv, pub := b64(), b64()
	zero := base64.StdEncoding.EncodeToString(make([]byte, 32))
	iface := "[Interface]\nPrivateKey = " + priv + "\nAddress = 10.2.0.2/32\n"
	peer := func(psk string) string {
		s := "[Peer]\nPublicKey = " + pub + "\n"
		if psk != "" {
			s += "PresharedKey = " + psk + "\n"
		}
		return s + "Endpoint = 198.51.100.7:51820\nAllowedIPs = 0.0.0.0/0\n"
	}
	cases := []struct {
		name string
		conf string
		want bool
	}{
		{"one peer with psk", iface + peer(b64()), true},
		{"one peer without", iface + peer(""), false},
		{"two peers, one without", iface + peer(b64()) + peer(""), false},
		{"all-zero psk", iface + peer(zero), false},
	}
	for _, c := range cases {
		got, err := ConfigHasPSK(c.conf)
		if err != nil || got != c.want {
			t.Errorf("%s: got %v, %v; want %v", c.name, got, err, c.want)
		}
	}

	_, err := ConfigHasPSK("[Interface]\nPrivateKey = " + priv + "\nBogus = 1\n[Peer]\nPublicKey = x\n")
	if err == nil {
		t.Fatal("invalid config accepted")
	}
	if strings.Contains(err.Error(), priv) {
		t.Fatal("error leaks the private key")
	}
}
