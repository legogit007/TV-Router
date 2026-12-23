package proxylink

import (
	"encoding/base64"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

const (
	key16 = "AQIDBAUGBwgJCgsMDQ4PEA=="
	pin   = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" // SHA-256 of "abc"
	key32 = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
)

func b64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func pct(s string) string { return strings.NewReplacer("+", "%2B", "/", "%2F", "=", "%3D").Replace(s) }

func TestParse(t *testing.T) {
	ss := func(host string, port uint16, method, pass string) Link {
		return Link{Kind: Shadowsocks, Host: host, Port: port, Method: method, Password: pass}
	}
	socks := func(host string, port uint16, user, pass string) Link {
		return Link{Kind: SOCKS5, Host: host, Port: port, Username: user, Password: pass}
	}
	for text, want := range map[string]Link{
		// SIP002's examples, the second without its plugin.
		"ss://YWVzLTEyOC1nY206dGVzdA@192.168.100.1:8888#Example1":                                                         ss("192.168.100.1", 8888, "aes-128-gcm", "test"),
		"ss://2022-blake3-aes-256-gcm:YctPZ6U7xPPcU%2Bgp3u%2B0tx%2FtRizJN9K8y%2BuKlW2qjlI%3D@192.168.100.1:8888#Example3": ss("192.168.100.1", 8888, "2022-blake3-aes-256-gcm", "YctPZ6U7xPPcU+gp3u+0tx/tRizJN9K8y+uKlW2qjlI="),

		"ss://YWVzLTEyOC1nY206dGVzdA==@a.example:1":                                                                    ss("a.example", 1, "aes-128-gcm", "test"),
		"ss://YWVzLTEyOC1nY206dGVzdA%3D%3D@a.example:1":                                                                ss("a.example", 1, "aes-128-gcm", "test"),
		"SS://" + b64("AES-256-GCM:p:w@/?#") + "@a.example:65535":                                                      ss("a.example", 65535, "aes-256-gcm", "p:w@/?#"),
		"ss://chacha20-ietf-poly1305:p%40ss%3Aword@[2001:db8::1]:443/":                                                 ss("2001:db8::1", 443, "chacha20-ietf-poly1305", "p@ss:word"),
		"ss://chacha20-ietf-poly1305%3Apw@a.example:443":                                                               ss("a.example", 443, "chacha20-ietf-poly1305", "pw"),
		"ss://" + base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:~~~???>>>")) + "@a.example:443/?x=y&plugin=#t": ss("a.example", 443, "aes-128-gcm", "~~~???>>>"),
		"ss://2022-blake3-aes-128-gcm:" + pct(key16) + "@a.example:8":                                                  ss("a.example", 8, "2022-blake3-aes-128-gcm", key16),
		"ss://2022-blake3-aes-128-gcm:" + pct(key16+":"+key16) + "@a.example:8":                                        ss("a.example", 8, "2022-blake3-aes-128-gcm", key16+":"+key16),
		"ss://2022-blake3-aes-256-gcm:" + key32 + ":" + key32 + "@a.example:8":                                         ss("a.example", 8, "2022-blake3-aes-256-gcm", key32+":"+key32),
		"ss://2022-blake3-chacha20-poly1305:" + pct(key32) + "@a.example:8":                                            ss("a.example", 8, "2022-blake3-chacha20-poly1305", key32),

		"socks5://a.example:1080":                        socks("a.example", 1080, "", ""),
		"socks5://192.168.1.5:1080/#home":                socks("192.168.1.5", 1080, "", ""),
		"socks5://[fd00::1]:1080":                        socks("fd00::1", 1080, "", ""),
		"socks5://us%20er:p%3A%40ss@a.example:1080/?":    socks("a.example", 1080, "us er", "p:@ss"),
		"socks5://user@a.example:1080":                   socks("a.example", 1080, "user", ""),
		"socks5://user:@a.example:1080":                  socks("a.example", 1080, "user", ""),
		"socks5://u:p+q@my_host.a-b.example.:1080":       socks("my_host.a-b.example.", 1080, "u", "p+q"),
		"\ufeff  socks5://a.example:1080 \r\n\n":         socks("a.example", 1080, "", ""),
		"socks5://a.example:1080#from https://b.example": socks("a.example", 1080, "", ""),
		"socks5://" + strings.Repeat("u", 255) + ":" + strings.Repeat("p", 255) + "@a.example:1080": socks("a.example", 1080, strings.Repeat("u", 255), strings.Repeat("p", 255)),
	} {
		got, err := Parse(text)
		if err != nil {
			t.Errorf("%q: %v", text, err)
			continue
		}
		if *got != want {
			t.Errorf("%q: got %+v", text, struct{ A, B, C, D, E, F any }{got.Kind, got.Host, got.Port, got.Method, got.Password, got.Username})
		}
		if !Is(text) {
			t.Errorf("Is(%q) = false", text)
		}
	}
}

// Every refusal says what is wrong and repeats nothing secret.
func TestParseRefuses(t *testing.T) {
	const pass, user, tag = "hunter2pass", "secretuser", "privatetag"
	ssWith := func(method string) string { return "ss://" + b64(method+":"+pass) + "@a.example:8388#" + tag }
	good := b64("aes-128-gcm:" + pass)
	for text, want := range map[string]string{
		"":                                  "no link",
		"[Interface]\nPrivateKey = " + pass: "only ss://, socks5:// and hysteria2:// links work",
		"http://" + user + ":" + pass + "@a.example:80":                                "only ss://, socks5:// and hysteria2:// links work",
		"https://a.example/" + pass:                                                    "only ss://, socks5:// and hysteria2:// links work",
		"socks4://a.example:1080":                                                      "only ss://, socks5:// and hysteria2:// links work",
		"socks5h://" + user + ":" + pass + "@a.example:1080":                           "only ss://, socks5:// and hysteria2:// links work",
		"vmess://" + b64(pass):                                                         "only ss://, socks5:// and hysteria2:// links work",
		"ss://" + good + "@a.example:1\nss://" + good + "@b.example:1":                 "one link at a time",
		"ss://" + good + "@a.example:1 ss://" + good + "@b.example:1":                  "one link at a time",
		"ss://" + good + "@a.example:1#x socks5://" + pass + "@b.example:1":            "one link at a time",
		"ss://" + good + "@a.example:1#" + tag + "\nmore":                              "one line",
		"ss://" + good + "@a.example:1#" + tag + "\x00":                                "control characters",
		"ss://" + good + "@a.example:1#" + strings.Repeat("x", 64<<10):                 "too long",
		"ss://" + good + "@a.example:1/?plugin=v2ray-plugin%3Btls#" + tag:              "plugins aren't supported",
		"ss://" + good + "@a.example:1/?a=b&plugin=" + pass:                            "plugins aren't supported",
		"ss://" + good + "@a.example:1/" + pass:                                        "path",
		"ss://" + b64("aes-128-gcm:"+pass+"@a.example:8388"):                           "server address",
		"ss://" + good + "@a.example":                                                  "port",
		"ss://" + good + "@a.example:0":                                                "port",
		"ss://" + good + "@a.example:65536":                                            "port",
		"ss://" + good + "@a.example:+80":                                              "port",
		"ss://" + good + "@:80":                                                        "server address",
		"ss://" + good + "@2001:db8::1:80":                                             "server address",
		"ss://" + good + "@[2001:db8::1:80":                                            "server address",
		"ss://" + good + "@[a.example]:80":                                             "server address",
		"ss://" + good + "@[fe80::1%25eth0]:80":                                        "server address",
		"ss://" + good + "@1.2.3:80":                                                   "server address",
		"ss://" + good + "@1.2.3.400:80":                                               "server address",
		"ss://" + good + "@0.0.0.0:80":                                                 "server address",
		"ss://" + good + "@224.0.0.1:80":                                               "server address",
		"ss://" + good + "@a..example:80":                                              "server address",
		"ss://" + good + "@a%20b.example:80":                                           "server address",
		"ss://" + good + "@" + strings.Repeat("a", 64) + ".example:80":                 "server address",
		"ss://" + good + "@" + strings.Repeat("abcdefg.", 32) + "example:80":           "server address",
		"ss://@a.example:80":                                                           "cipher and password",
		"ss://!!!@a.example:80":                                                        "cipher and password",
		"ss://%zz:" + pass + "@a.example:80":                                           "cipher and password",
		"ss://" + b64(pass) + "@a.example:80":                                          "cipher and password",
		"ss://aes-128-gcm:@a.example:80":                                               "password",
		"ss://" + b64("aes-128-gcm:") + "@a.example:80":                                "password",
		ssWith("rc4-md5"):                                                              "doesn't protect",
		ssWith("aes-256-cfb"):                                                          "doesn't protect",
		ssWith("aes-256-ctr"):                                                          "doesn't protect",
		ssWith("chacha20-ietf"):                                                        "doesn't protect",
		ssWith("xchacha20"):                                                            "doesn't protect",
		ssWith("salsa20"):                                                              "doesn't protect",
		ssWith("none"):                                                                 "doesn't protect",
		ssWith("PLAIN"):                                                                "doesn't protect",
		ssWith("aes-192-gcm"):                                                          "2022-blake3-chacha20-poly1305",
		ssWith(user):                                                                   "2022-blake3-chacha20-poly1305",
		"ss://" + b64("2022-blake3-aes-128-gcm:"+key16) + "@a.example:80":              "base64",
		"ss://2022-blake3-aes-128-gcm:" + pass + "@a.example:80":                       "16-byte key",
		"ss://2022-blake3-aes-128-gcm:" + pct(key32) + "@a.example:80":                 "16-byte key",
		"ss://2022-blake3-aes-256-gcm:" + pct(key16) + "@a.example:80":                 "32-byte key",
		"ss://2022-blake3-aes-256-gcm:" + pct(key32) + ":@a.example:80":                "32-byte key",
		"ss://2022-blake3-chacha20-poly1305:" + pct(key32+":"+key32) + "@a.example:80": "one key",
		"ss://2022-blake3-aes-128-gcm:" + strings.Repeat(key16+":", maxKeys) + key16 + "@a.example:80": "keys",
		"socks5://" + user + ":" + pass + "@a.example:1080/" + pass:                                    "path",
		"socks5://:" + pass + "@a.example:1080":                                                        "username",
		"socks5://%zz:" + pass + "@a.example:1080":                                                     "username",
		"socks5://" + user + ":%zz@a.example:1080":                                                     "password",
		"socks5://" + strings.Repeat("u", 256) + "@a.example:1080":                                     "255",
		"socks5://u:" + strings.Repeat("p", 256) + "@a.example:1080":                                   "255",
		"socks5://" + user + ":" + pass + "@a.example":                                                 "port",
	} {
		l, err := Parse(text)
		if err == nil {
			t.Errorf("%q accepted", text)
			continue
		}
		if l != nil {
			t.Errorf("%q: a link with an error", text)
		}
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %q doesn't say %q", text, err, want)
		}
		for _, s := range []string{pass, user, tag, b64(pass), good, key16, key32, "uuuu", "pppp", "a.example"} {
			if strings.Contains(fmt.Sprintf("%v %+v %#v", err, err, err), s) {
				t.Errorf("%q: %q repeats %q", text, err, s)
			}
		}
	}
}

// Links of every kind take the same dns setting.
var dnsLinks = []string{
	"ss://" + b64("aes-128-gcm:hunter2pass") + "@a.example:8388",
	"socks5://secretuser:hunter2pass@a.example:1080",
	"hy2://hunter2pass@a.example",
}

func TestParseDNS(t *testing.T) {
	for _, link := range dnsLinks {
		plain, err := Parse(link)
		if err != nil || plain.DNS.IsValid() {
			t.Fatalf("%q: %v, %v", link, plain, err)
		}
		for query, want := range map[string]string{
			"?dns=192.168.1.5":              "192.168.1.5",
			"/?dns=9.9.9.9#my%20proxy":      "9.9.9.9",
			"?DNS=10.0.0.1":                 "10.0.0.1",
			"?%64ns=10.0.0.1":               "10.0.0.1",
			"?dns=127.0.0.1":                "127.0.0.1", // the proxy's own machine
			"?dns=fd00::5":                  "fd00::5",
			"?dns=fd00%3A%3A5":              "fd00::5",
			"?dns=::ffff:192.168.1.5":       "192.168.1.5",
			"?dns=192.168.1.5#dns=10.0.0.1": "192.168.1.5",
			"?dns=192.168.1.5&":             "192.168.1.5",
			"?&dns=192.168.1.5&&#name":      "192.168.1.5",
		} {
			got, err := Parse(link + query)
			if err != nil {
				t.Errorf("%q: %v", link+query, err)
				continue
			}
			if got.DNS.String() != want {
				t.Errorf("%q: DNS %v", link+query, got.DNS)
			}
			got.DNS = netip.Addr{}
			if *got != *plain {
				t.Errorf("%q: something else changed", link+query)
			}
		}
	}
}

func TestParseDNSRefuses(t *testing.T) {
	const one, twice, name = "one IP address", "only one DNS server", "before the #"
	for _, link := range dnsLinks {
		for query, want := range map[string]string{
			"?dns=":                              one,
			"?dns":                               one,
			"?dns=secret.example":                one,
			"?dns=192.168.1":                     one,
			"?dns=192.168.77.300":                one,
			"?dns=192.168.77.5:53":               one,
			"?dns=[fd00::77]":                    one,
			"?dns=192.168.77.5,192.168.77.6":     one,
			"?dns=192.168.77.5%20":               one,
			"?dns=192.168.77.5%zz":               one,
			"?dns=0.0.0.0":                       one,
			"?dns=::":                            one,
			"?dns=224.0.0.77":                    one,
			"?dns=ff02::77":                      one,
			"?dns=255.255.255.255":               one,
			"?dns=fe80::77":                      one,
			"?dns=fe80::77%25wlan0":              one,
			"?dns=192.168.77.5&dns=192.168.77.5": twice,
			"?dns=192.168.77.5&DNS=192.168.77.6": twice,
			"?dns=192.168.77.5&dns=":             twice,
			"#secretname?dns=192.168.77.5":       name,
			"#secretname?a=b&DNS=192.168.77.5":   name,
		} {
			l, err := Parse(link + query)
			if err == nil || l != nil {
				t.Errorf("%q accepted", link+query)
				continue
			}
			if !strings.Contains(err.Error(), want) || !slices.Contains(messages, err) {
				t.Errorf("%q: %q doesn't say %q", link+query, err, want)
			}
			for _, s := range []string{"77", "secret", "hunter2", "wlan0", "a.example"} {
				if strings.Contains(err.Error(), s) {
					t.Errorf("%q: %q repeats %q", link+query, err, s)
				}
			}
		}
	}
}

// A mistyped dns must not go unnoticed. Shadowsocks and Hysteria 2 links come
// with settings of other apps, so only SOCKS5 can be strict.
func TestOtherSettings(t *testing.T) {
	for _, query := range []string{"?dsn=192.168.77.5", "?dns=192.168.77.5&secret=1", "?udp=true", "?%zz=1", "?x"} {
		for i, link := range dnsLinks {
			_, err := Parse(link + query)
			switch {
			case i == 1 && (err == nil || !strings.Contains(err.Error(), "only the dns setting") || !slices.Contains(messages, err)):
				t.Errorf("%q: %v", link+query, err)
			case i != 1 && err != nil && query != "?%zz=1":
				t.Errorf("%q: %v", link+query, err)
			}
		}
	}
}

func TestIs(t *testing.T) {
	for text, want := range map[string]bool{
		"":                                     false,
		"[Interface]\nPrivateKey = x":          false,
		"# ss://a\n[Interface]":                false,
		"\n\n# from https://a.example\n[Peer]": false,
		"PostUp = curl https://a.example":      false,
		"://x":                                 false,
		"\ufeff\n ss://x":                      true,
		"SOCKS5://x":                           true,
		"vmess://x":                            true,
	} {
		if got := Is(text); got != want {
			t.Errorf("Is(%q) = %v", text, got)
		}
	}
}

func TestServerAndPrinting(t *testing.T) {
	l, err := Parse("socks5://secretuser:hunter2pass@[2001:db8::1]:1080")
	if err != nil {
		t.Fatal(err)
	}
	if got := l.Server(); got != "[2001:db8::1]:1080" {
		t.Errorf("Server() = %q", got)
	}
	for _, f := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		for _, v := range []any{l, *l, []*Link{l}, struct{ L Link }{*l}} {
			if s := fmt.Sprintf(f, v); strings.Contains(s, "secretuser") || strings.Contains(s, "hunter2pass") {
				t.Errorf("%s of %T prints %s", f, v, s)
			}
		}
	}
}

func TestKeys(t *testing.T) {
	l, err := Parse("ss://2022-blake3-aes-128-gcm:" + pct(key16+":"+key16) + "@a.example:8")
	if err != nil {
		t.Fatal(err)
	}
	if k := l.Keys(); len(k) != 2 || len(k[0]) != 16 || k[1][15] != 16 {
		t.Errorf("Keys() = %v", k)
	}
	l, err = Parse("ss://" + b64("aes-128-gcm:x") + "@a.example:8")
	if err != nil {
		t.Fatal(err)
	}
	if k := l.Keys(); k != nil {
		t.Errorf("Keys() of a password cipher = %v", k)
	}
}

func FuzzProxyLink(f *testing.F) {
	for _, s := range []string{
		"ss://YWVzLTEyOC1nY206dGVzdA@192.168.100.1:8888#Example1",
		"ss://2022-blake3-aes-128-gcm:" + pct(key16) + "@[::1]:8/?plugin=x",
		"socks5://user:pass@a.example:1080/", "socks5://a.example:1080?dns=192.168.1.5#x", "ss://YTpi@a:1/?plugin=&dns=fd00::1&dns=",
		"hysteria2://us%20er:p@a.example:443,5000-6000/?insecure=1&obfs=gecko&obfs-password=pass&pinSHA256=" + pin + "&sni=b.example#x",
		"hy2://[::1]", "hy2://a.example:1-/?ech=x", "hysteria://a.example:1",
		"\ufeffsocks5://a.example:1\n", "ss://@:", "socks5://[", "ss://%:%@%:1",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		l, err := Parse(s)
		if err != nil {
			// The messages are fixed text: nothing of the input is in them.
			if !slices.Contains(messages, err) {
				t.Fatalf("an error that isn't fixed text: %q", err)
			}
			return
		}
		if !Is(s) || l.Port == 0 || l.Host == "" || strings.ContainsAny(l.Host, "@/?# []%") {
			t.Fatalf("host %q port %d", l.Host, l.Port)
		}
		if a, err := netip.ParseAddr(l.Host); err == nil && l.Server() != netip.AddrPortFrom(a, l.Port).String() && a.String() == l.Host {
			t.Fatalf("Server() = %q", l.Server())
		} else if err != nil && l.Server() != l.Host+":"+strconv.Itoa(int(l.Port)) {
			t.Fatalf("Server() = %q", l.Server())
		}
		if d := l.DNS; d != (netip.Addr{}) && (!usable(d) || d.Zone() != "" || d.Is4In6()) {
			t.Fatalf("DNS server %v", d)
		}
		switch l.Kind {
		case Shadowsocks:
			if !slices.Contains(Methods, l.Method) || l.Password == "" || l.Username != "" {
				t.Fatalf("method %q", l.Method)
			}
			if strings.HasPrefix(l.Method, "2022-") != (l.Keys() != nil) {
				t.Fatal("keys")
			}
		case Hysteria2:
			if l.Method != "" || l.Username != "" || l.SNI == "" || len(l.Pin) != 0 && len(l.Pin) != 32 || l.PinOnly && l.Pin == "" ||
				(l.Obfs == "") != (l.ObfsPassword == "") || l.AnyPort() == 0 || strings.ContainsFunc(l.Password, unicode.IsControl) {
				t.Fatal("bad Hysteria 2 settings")
			}
		case SOCKS5:
			if l.Method != "" || len(l.Username) > 255 || len(l.Password) > 255 || l.Username == "" && l.Password != "" {
				t.Fatal("bad user or password")
			}
		default:
			t.Fatalf("kind %q", l.Kind)
		}
	})
}
