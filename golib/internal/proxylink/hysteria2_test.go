package proxylink

import (
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestParseHysteria2(t *testing.T) {
	raw, _ := hex.DecodeString(pin)
	colons := strings.ToUpper(strings.Join(slices.Collect(func(yield func(string) bool) {
		for i := 0; i < len(pin); i += 2 {
			if !yield(pin[i : i+2]) {
				return
			}
		}
	}), ":"))
	// link fills in what a link without settings has.
	link := func(l Link) Link {
		l.Kind = Hysteria2
		if l.Host == "" {
			l.Host = "a.example"
		}
		if l.Port == 0 {
			l.Port = 443
		}
		if l.SNI == "" {
			l.SNI = l.Host
		}
		return l
	}
	for text, want := range map[string]Link{
		"hysteria2://pass@a.example:8443/":                            link(Link{Port: 8443, Password: "pass"}),
		"hy2://pass@a.example:8443":                                   link(Link{Port: 8443, Password: "pass"}),
		"HY2://a.example":                                             link(Link{}),
		"Hysteria2://@a.example/?#name":                               link(Link{}),
		"hy2://pass@a.example/?sni=":                                  link(Link{Password: "pass"}),
		"hy2://us%20er:p%40%3Ass@a.example":                           link(Link{Password: "us er:p@:ss"}),
		"hy2://us%3Aer@a.example":                                     link(Link{Password: "us:er"}),
		"hy2://p+w@a.example":                                         link(Link{Password: "p+w"}),
		"hy2://p@ss@a.example":                                        link(Link{Password: "p@ss"}),
		"hy2://p@192.0.2.1":                                           link(Link{Host: "192.0.2.1", Password: "p"}),
		"hy2://p@[2001:db8::1]":                                       link(Link{Host: "2001:db8::1", Password: "p"}),
		"hy2://p@[2001:db8::1]:1,2/":                                  link(Link{Host: "2001:db8::1", Port: 1, Ports: "1,2", Password: "p"}),
		"hy2://p@a.example:123,5000-6000":                             link(Link{Port: 123, Ports: "123,5000-6000", Password: "p"}),
		"hy2://p@a.example:5000-5000":                                 link(Link{Port: 5000, Ports: "5000-5000", Password: "p"}),
		"hy2://p@a.example/?sni=b.example":                            link(Link{Password: "p", SNI: "b.example"}),
		"hy2://p@a.example?sni=2001:db8::2":                           link(Link{Password: "p", SNI: "2001:db8::2"}),
		"\ufeff hy2://p@a.example#a b\r\n":                            link(Link{Password: "p"}),
		"hy2://p@a.example/?obfs-password=secret":                     link(Link{Password: "p"}),
		"hy2://p@a.example/?obfs=salamander&obfs-password=p%26ss%20w": link(Link{Password: "p", Obfs: "salamander", ObfsPassword: "p&ss w"}),
		"hy2://p@a.example/?obfs=Gecko&obfs-password=pass":            link(Link{Password: "p", Obfs: "gecko", ObfsPassword: "pass"}),
		"hy2://p@a.example/?pinSHA256=" + pin:                         link(Link{Password: "p", Pin: string(raw)}),
		"hy2://p@a.example/?pinSHA256=" + colons + "&insecure=0":      link(Link{Password: "p", Pin: string(raw)}),
		"hy2://p@a.example/?pinsha256=" + pin[:8] + "-" + pin[8:]:     link(Link{Password: "p", Pin: string(raw)}),
		"hy2://p@a.example/?insecure=1&pinSHA256=" + pin:              link(Link{Password: "p", Pin: string(raw), PinOnly: true}),
		"hy2://p@a.example/?insecure=true&pinSHA256=" + pin:           link(Link{Password: "p", Pin: string(raw), PinOnly: true}),
		"hy2://p@a.example/?insecure=yes&ech=&upmbps=50&down=%zz&x":   link(Link{Password: "p"}),
	} {
		got, err := Parse(text)
		if err != nil {
			t.Errorf("%q: %v", text, err)
			continue
		}
		if *got != want {
			t.Errorf("%q: got %q", text, fields(got))
		}
		if !Is(text) {
			t.Errorf("Is(%q) = false", text)
		}
	}
}

func fields(l *Link) []string {
	return []string{l.Kind, l.Server(), l.Password, l.SNI, l.Obfs, l.ObfsPassword, hex.EncodeToString([]byte(l.Pin)), l.Ports, strconv.FormatBool(l.PinOnly)}
}

func TestParseHysteria2Refuses(t *testing.T) {
	const pass, name = "hunter2pass", "private.example"
	at := "hy2://" + pass + "@a.example"
	for text, want := range map[string]string{
		"hysteria://a.example:443?auth=" + pass:                 "version 1",
		"hysteria2+realm://" + pass + "@a.example/" + name:      "realm",
		"hysteria2+realm+http://" + pass + "@a.example/" + name: "realm",
		"hy://" + pass + "@a.example":                           "only ss://, socks5:// and hysteria2:// links work",
		at + "\nhysteria2://b.example":                          "one link at a time",
		at + " ss://" + pass:                                    "one link at a time",
		at + "\n" + name:                                        "one line",
		at + "/" + name:                                         "path",
		"hy2://":                                                "server address",
		"hy2://" + pass + "@2001:db8::1":                        "server address",
		at + ":":                                                "port",
		at + ":0":                                               "port",
		at + ":65536":                                           "port",
		at + ":1,":                                              "port",
		at + ":1,,2":                                            "port",
		at + ":6000-5000":                                       "port",
		at + ":0-5":                                             "port",
		at + ":5-":                                              "port",
		at + ":1-2-3":                                           "port",
		at + ":*":                                               "port",
		"hy2://%zz" + pass + "@a.example":                       "password",
		"hy2://" + pass + "%0d%0a@a.example":                    "password",
		at + "/?sni=a%20" + name:                                "server name",
		at + "/?sni=" + name + "%":                              "settings",
		at + "/?%zz=" + name:                                    "settings",
		at + "/?obfs=" + name + "&obfs-password=" + pass:                   "salamander and gecko",
		at + "/?obfs=salamander":                                           "obfuscation password",
		at + "/?obfs=salamander&obfs-password=abc":                         "obfuscation password",
		at + "/?obfs=gecko&obfs-password=":                                 "obfuscation password",
		at + "/?pinSHA256=deadbeef":                                        "certificate pin",
		at + "/?pinSHA256=" + pin + "00":                                   "certificate pin",
		at + "/?pinSHA256=" + strings.Repeat("zz", 32):                     "certificate pin",
		at + "/?insecure=1&sni=" + name:                                    "turns off the certificate check",
		at + "/?insecure=TRUE&pinSHA256=":                                  "turns off the certificate check",
		at + "/?ech=" + pass:                                               "ECH",
		at + "/?insecure=1&ech=" + pass + "&pinSHA256=" + pin + "#" + name: "ECH",
	} {
		l, err := Parse(text)
		if err == nil || l != nil {
			t.Errorf("%q accepted", text)
			continue
		}
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %q doesn't say %q", text, err, want)
		}
		if !slices.Contains(messages, err) {
			t.Errorf("%q: an error that isn't fixed text", text)
		}
		for _, s := range []string{pass, name, pin, "a.example", "deadbeef"} {
			if strings.Contains(fmt.Sprintf("%v %+v %#v", err, err, err), s) {
				t.Errorf("%q: %q repeats %q", text, err, s)
			}
		}
	}
}

func TestAnyPort(t *testing.T) {
	for text, want := range map[string][]uint16{
		"hy2://a.example":               {443},
		"hy2://a.example:7":             {7},
		"hy2://a.example:7,20-22,65535": {7, 20, 21, 22, 65535},
		"socks5://a.example:1080":       {1080},
	} {
		l, err := Parse(text)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[uint16]bool{}
		for range 500 {
			p := l.AnyPort()
			if !slices.Contains(want, p) {
				t.Fatalf("%s: port %d", text, p)
			}
			seen[p] = true
		}
		if len(seen) != len(want) {
			t.Errorf("%s: only %v used", text, seen)
		}
	}
}

func TestHysteria2Printing(t *testing.T) {
	l, err := Parse("hy2://hunter2pass@a.example/?obfs=gecko&obfs-password=hiddenpass&sni=private.example&pinSHA256=" + pin)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		for _, v := range []any{l, *l, []*Link{l}, struct{ L Link }{*l}} {
			if s := fmt.Sprintf(f, v); !strings.Contains(s, "hysteria2 link") || strings.Contains(s, "pass") || strings.Contains(s, "example") {
				t.Errorf("%s of %T prints %s", f, v, s)
			}
		}
	}
}
