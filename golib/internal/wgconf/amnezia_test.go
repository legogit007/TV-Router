package wgconf

import (
	"slices"
	"strings"
	"testing"
)

// amneziaConf returns a valid config with extra lines in [Interface] and
// [Peer], and the line number of the first extra [Interface] line.
func amneziaConf(t *testing.T, iface, peer string) (conf string, line int) {
	t.Helper()
	priv, pub, _, _ := genKey(t)
	return "[Interface]\nPrivateKey = " + priv + "\nAddress = 10.2.0.2/32\n" + iface +
		"\n[Peer]\nPublicKey = " + pub + "\nEndpoint = 198.51.100.7:51820\nAllowedIPs = 0.0.0.0/0\n" + peer + "\n", 4
}

// deviceLines returns the UAPI lines between the private key and the first
// peer, where the AmneziaWG settings go.
func deviceLines(t *testing.T, c *Config) []string {
	t.Helper()
	uapi, err := c.UAPI(nil)
	if err != nil {
		t.Fatal(err)
	}
	dev, _, _ := strings.Cut(uapi, "public_key=")
	return slices.DeleteFunc(strings.Split(strings.TrimSpace(dev), "\n"), func(l string) bool {
		return strings.HasPrefix(l, "private_key=") || l == "replace_peers=true"
	})
}

func TestAmneziaSettings(t *testing.T) {
	key, _, keyHex, _ := genKey(t)
	for name, c := range map[string]struct {
		iface string
		want  []string
	}{
		"junk":            {"Jc = 4\nJmin = 40\nJmax = 70", []string{"jc=4", "jmin=40", "jmax=70"}},
		"paddings":        {"S1 = 15\nS2 = 20\nS3 = 25\nS4 = 30", []string{"s1=15", "s2=20", "s3=25", "s4=30"}},
		"headers":         {"H1 = 100-200\nH2 = 300\nH3 = 400 - 500\nH4 = 4294967295", []string{"h1=100-200", "h2=300", "h3=400-500", "h4=4294967295"}},
		"one header":      {"H1 = 1234567", []string{"h1=1234567"}},
		"packets":         {"I1 = <b 0xc0ff><r 16> <rc 4><rd 5><t>\nI3 = <b 01>\nI5 = <t>", []string{"i1=<b 0xc0ff><r 16> <rc 4><rd 5><t>", "i3=<b 01>", "i5=<t>"}},
		"key":             {"S1=12\nS2=12\nS3=12\nS4=12\nHeaderProtectionKey = " + key, []string{"s1=12", "s2=12", "s3=12", "s4=12", "header_protection_key=" + keyHex}},
		"content padding": {"ContentPaddingAddition = 10-100", []string{"content_padding_addition=10-100"}},
		"times": {"RekeyAfterTime = 100-120\nRekeyTimeout = 4-6\nRejectAfterTime = 170-190\nKeepaliveTimeout = 9\nMaxHandshakeAttempts = 10-20",
			[]string{"rekey_after_time=100-120", "rekey_timeout=4-6", "reject_after_time=170-190", "keepalive_timeout=9", "max_handshake_attempts=10-20"}},
		"switches":                {"RandomTrailers = on\nDisableCookies = 1", []string{"random_trailers=1", "disable_cookies=1"}},
		"any case":                {"jC = 3\nJMAX = 9\nrandomTRAILERS = ON", []string{"jc=3", "jmax=9", "random_trailers=1"}},
		"last one wins":           {"S1 = 5\nS1 = 6", []string{"s1=6"}},
		"some of them off":        {"Jc = 0\nJmin = 40\nJmax = 70\nS1 = 7\nI1 =\nDisableCookies = off", []string{"s1=7"}},
		"headers changing places": {"H1 = 2\nH2 = 1", []string{"h1=2", "h2=1"}},
	} {
		t.Run(name, func(t *testing.T) {
			conf, _ := amneziaConf(t, c.iface, "")
			cfg, err := Parse(conf)
			if err != nil {
				t.Fatal(err)
			}
			if !cfg.AmneziaWG() {
				t.Error("not taken as AmneziaWG")
			}
			if got := deviceLines(t, cfg); !slices.Equal(got, c.want) {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// Settings that change nothing leave a config on plain WireGuard, with the
// same UAPI text as a config without them.
func TestAmneziaSettingsOff(t *testing.T) {
	for name, iface := range map[string]string{
		"none":         "",
		"zero":         "Jc=0\nJmin=0\nJmax=0\nS1=0\nS2=0\nS3=0\nS4=0\nContentPaddingAddition=0-0\nRekeyAfterTime=0\nRekeyTimeout=0-0\nRejectAfterTime=0\nKeepaliveTimeout=0\nMaxHandshakeAttempts=0\nRandomTrailers=0\nDisableCookies=0\nI1=0",
		"off":          "Jc=off\nS1=OFF\nH1=off\nContentPaddingAddition=off\nRekeyAfterTime=off\nRandomTrailers=off\nDisableCookies=false\nI1=off\nHeaderProtectionKey=off",
		"empty":        "Jc=\nS4=\nH1=\nI1=\nI2=\nHeaderProtectionKey=\nRandomTrailers=\nRejectAfterTime=",
		"own headers":  "H1=1\nH2=2-2\nH3=3\nH4=4",
		"zero key":     "HeaderProtectionKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"junk sizes":   "Jmin=40\nJmax=70",
		"zero headers": "H1=0\nH2=0-0",
	} {
		t.Run(name, func(t *testing.T) {
			conf, _ := amneziaConf(t, iface, "PersistentKeepalive = 25-25")
			cfg, err := Parse(conf)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.AmneziaWG() || cfg.MTU != DefaultMTU || cfg.RejectAfter() != 0 {
				t.Errorf("AmneziaWG %v, MTU %d, reject after %v", cfg.AmneziaWG(), cfg.MTU, cfg.RejectAfter())
			}
			if got := deviceLines(t, cfg); len(got) != 0 {
				t.Errorf("extra UAPI lines %q", got)
			}
			if uapi, _ := cfg.UAPI(nil); !strings.Contains(uapi, "persistent_keepalive_interval=25\n") {
				t.Error("keepalive not kept")
			}
		})
	}
}

// Each bad value is refused with its line and key, and without the value.
func TestAmneziaRejects(t *testing.T) {
	const twelve = "S1=12\nS2=12\nS3=12\nS4=12\n"
	for _, c := range []struct{ iface, key string }{
		{"Jc = many", "jc"},
		{"Jc = 65536", "jc"},
		{"Jc = 1-2", "jc"},
		{"Jc = -1", "jc"},
		{"Jc = 123", "jc"}, // more than the engine can send in one go
		{"Jmin = 0x10", "jmin"},
		{"Jmin = 80\nJmax = 70", "jmin"},
		{"Jc = 1\nJmin = 80", "jmin"},
		{"Jmax = 65508", "jmax"},
		{"S1 = 65360", "s1"},
		{"S2 = 65416", "s2"},
		{"S3 = 65444", "s3"},
		{"S4 = 1.5", "s4"},
		{"S4 = 65535", "s4"},
		{"H1 = 4294967296", "h1"},
		{"H1 = 20-10", "h1"},
		{"H1 = 10-", "h1"},
		{"H1 = 1-2-3", "h1"},
		{"H1 = 0xff", "h1"},
		{"H2 = 1", "h2"}, // H1's default
		{"H1 = 10-20\nH4 = 20-30", "h4"},
		{"I1 = hello", "i1"},
		{"I1 = <b 0xabc>", "i1"},
		{"I1 = <b>", "i1"},
		{"I1 = <b 0xzz>", "i1"},
		{"I2 = <r>", "i2"},
		{"I2 = <r -1>", "i2"},
		{"I3 = <r 99999999999>", "i3"},
		{"I3 = <r 40000><r 40000>", "i3"},
		{"I3 = <r 9223372036854775807><r 9223372036854775807>", "i3"},
		{"I4 = <q 1>", "i4"},
		{"I4 = <r 1", "i4"},
		{"I4 = <>", "i4"},
		{"I5 = <t> and <t>", "i5"},
		{"HeaderProtectionKey = c2VjcmV0", "headerprotectionkey"},
		{"ContentPaddingAddition = 65536", "contentpaddingaddition"},
		{"RekeyAfterTime = 2m", "rekeyaftertime"},
		{"RekeyTimeout = 5-4", "rekeytimeout"},
		{"RejectAfterTime = 1-70000", "rejectaftertime"},
		// 0 is "off" alone, but picked from a range it means at once, or never.
		{"RekeyAfterTime = 0-120", "rekeyaftertime"},
		{"RekeyTimeout = 0-5", "rekeytimeout"},
		{"RejectAfterTime = 0-180", "rejectaftertime"},
		{"KeepaliveTimeout = 0-10", "keepalivetimeout"},
		{"KeepaliveTimeout = x", "keepalivetimeout"},
		{"MaxHandshakeAttempts = x", "maxhandshakeattempts"},
		{"RandomTrailers = maybe", "randomtrailers"},
		{"DisableCookies = 2-3", "disablecookies"},
		{"MTU = 65400\nS4 = 200", "s4"},
	} {
		conf, line := amneziaConf(t, c.iface, "")
		_, err := Parse(conf)
		if err == nil {
			t.Errorf("%q: accepted", c.iface)
			continue
		}
		if i := strings.LastIndex(strings.ToLower("\n"+c.iface), "\n"+c.key); i > 0 {
			line += strings.Count(c.iface[:i], "\n")
		}
		want := "line " + string(rune('0'+line)) + " (" + c.key + "): "
		msg := err.Error()
		if !strings.HasPrefix(msg, want) {
			t.Errorf("%q: error %q doesn't start with %q", c.iface, msg, want)
		}
		for l := range strings.SplitSeq(c.iface, "\n") {
			if _, v, _ := strings.Cut(l, "= "); len(v) > 3 && strings.Contains(msg, v) {
				t.Errorf("%q: error %q repeats the value", c.iface, msg)
			}
		}
	}

	// The header key is a secret: no error may show it, whole or in part.
	key, _, keyHex, _ := genKey(t)
	for _, iface := range []string{
		"HeaderProtectionKey = " + key, // S1-S4 too small
		"S1=12\nS2=12\nS3=12\nS4=11\nHeaderProtectionKey = " + key,
		twelve + "HeaderProtectionKey = " + key[:40],
		twelve + "HeaderProtectionKey = " + key + "A",
		twelve + "HeaderProtectionKey = " + key + "\nJc = x",
	} {
		conf, _ := amneziaConf(t, iface, "")
		_, err := Parse(conf)
		if err == nil {
			t.Errorf("accepted a config with %d lines of settings", strings.Count(iface, "\n")+1)
			continue
		}
		if msg := err.Error(); strings.Contains(msg, key[:8]) || strings.Contains(msg, keyHex[:8]) {
			t.Error("error contains the header protection key")
		}
	}
}

func TestKeepaliveRange(t *testing.T) {
	conf, _ := amneziaConf(t, "", "PersistentKeepalive = 22 - 30")
	cfg, err := Parse(conf)
	if err != nil {
		t.Fatal(err)
	}
	uapi, err := cfg.UAPI(nil)
	if err != nil || !strings.Contains(uapi, "persistent_keepalive_interval=22-30\n") {
		t.Fatalf("%v", err)
	}
	if !cfg.AmneziaWG() {
		t.Error("only AmneziaWG can use a range")
	}
	for _, bad := range []string{"30-22", "1-65536", "5-", "a-b", "", "0-30", "-1", "65536"} {
		conf, _ := amneziaConf(t, "", "PersistentKeepalive = "+bad)
		if _, err := Parse(conf); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// Whatever strconv.Atoi reads was accepted before ranges were.
func TestKeepaliveNumberAsBefore(t *testing.T) {
	for val, want := range map[string]string{
		"+25": "persistent_keepalive_interval=25\n", "025": "persistent_keepalive_interval=25\n", "-0": "", "+0": "", "0": "", "off": "",
	} {
		conf, _ := amneziaConf(t, "", "PersistentKeepalive = "+val)
		cfg, err := Parse(conf)
		if err != nil {
			t.Errorf("%q: %v", val, err)
			continue
		}
		uapi, _ := cfg.UAPI(nil)
		_, got, _ := strings.Cut(uapi, "persistent_")
		if want == "" && got != "" || want != "" && !strings.HasPrefix("persistent_"+got, want) || cfg.AmneziaWG() {
			t.Errorf("%q: wrong keepalive", val)
		}
	}
}

func TestAmneziaMTU(t *testing.T) {
	for _, c := range []struct {
		iface string
		want  int
	}{
		{"Jc = 4\nJmax = 70\nS1 = 100", 1420}, // handshake settings don't touch data packets
		{"S4 = 32", 1388},
		{"MTU = 1420\nS4 = 32", 1420}, // as written
		{"S4 = 32\nMTU = 1300", 1300},
		{"S4 = 140", 1280},
		{"S4 = 900", 1280},                  // Android gives an interface with IPv6 no less
		{"ContentPaddingAddition=64", 1420}, // fills packets up, never past a full one
	} {
		conf, _ := amneziaConf(t, c.iface, "")
		cfg, err := Parse(conf)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.MTU != c.want {
			t.Errorf("%q: MTU %d, want %d", c.iface, cfg.MTU, c.want)
		}
	}
}

func TestMustMatchServer(t *testing.T) {
	for iface, want := range map[string]bool{
		"": false, "Jc = 4\nI1 = <t>\nRejectAfterTime = 200\nContentPaddingAddition = 9\nDisableCookies = on": false, "S1 = 0\nH1 = 1\nRandomTrailers = off": false,
		"S3 = 5": true, "H4 = 9": true, "RandomTrailers = on": true,
	} {
		conf, _ := amneziaConf(t, iface, "")
		cfg, err := Parse(conf)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.MustMatchServer() != want {
			t.Errorf("%q: %v", iface, !want)
		}
	}
}

func TestRejectAfter(t *testing.T) {
	conf, _ := amneziaConf(t, "RejectAfterTime = 300-400", "")
	cfg, err := Parse(conf)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.RejectAfter().Seconds(); got != 400 {
		t.Fatalf("%v s, want the longest a key can live", got)
	}
}

// A config stored before these settings were read may hold a value that is
// now refused at import. It keeps running as it did: on plain WireGuard.
func TestParseStored(t *testing.T) {
	for _, iface := range []string{"Jc = 4\nI1 = <c><t>", "Jc = 500", "Jmin = 9\nJmax = 5", "RekeyTimeout = 0-5", "HeaderProtectionKey = x\nS4 = 20"} {
		conf, _ := amneziaConf(t, iface, "")
		if _, err := Parse(conf); err == nil {
			t.Fatalf("%q: Parse accepted it", iface)
		}
		cfg, err := ParseStored(conf)
		if err != nil {
			t.Fatalf("%q: %v", iface, err)
		}
		if cfg.AmneziaWG() || len(deviceLines(t, cfg)) != 0 || cfg.MTU != DefaultMTU || cfg.AmneziaIgnored == nil {
			t.Errorf("%q: settings partly used", iface)
		}
	}
	good, _ := amneziaConf(t, "Jc = 4\nS4 = 20", "")
	cfg, err := ParseStored(good)
	if err != nil || !cfg.AmneziaWG() || cfg.MTU != 1400 {
		t.Fatalf("valid settings not used: %v", err)
	}
	for _, bad := range []string{"MTU = 5", "Address = x"} {
		conf, _ := amneziaConf(t, bad, "")
		if _, err := ParseStored(conf); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
