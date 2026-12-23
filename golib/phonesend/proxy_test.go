package phonesend

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
)

const (
	testSS        = "ss://YWVzLTI1Ni1nY206c2VjcmV0LXBhc3M@proxy.example:8388#my-tag"
	testSOCKS     = "socks5://secret-user:secret-pass@192.0.2.9:1080#my-tag"
	testSOCKSDNS  = "socks5://secret-user:secret-pass@192.0.2.9:1080?dns=192.168.77.5#my-tag"
	testSOCKSDNS6 = "socks5://secret-user:secret-pass@192.0.2.9:1080/?dns=fd00::5"
	testHy2       = "hysteria2://secret-user:secret-pass@proxy.example/?obfs=gecko&obfs-password=secret-obfs&sni=secret-name.example#my-tag"
)

// proxySecrets are parts of the links above that nothing may show.
var proxySecrets = []string{"YWVzLTI1Ni1nY206", "secret-", "my-tag"}

func checkNoSecret(t *testing.T, where, s string) {
	t.Helper()
	for _, x := range proxySecrets {
		if strings.Contains(s, x) {
			t.Errorf("%s has %q in it", where, x)
		}
	}
}

func TestProxyUpload(t *testing.T) {
	r, ev, info, c := startTest(t, 60)
	amnezia := strings.Replace(validConf(t), "[Interface]\n", "[Interface]\nJc = 4\nJmin = 40\nJmax = 70\n", 1)
	for i, tc := range []struct{ text, kind, endpoint string }{
		{testSS, "shadowsocks", "proxy.example:8388"},
		{"\ufeff " + testSOCKS + "\r\n", "socks5", "192.0.2.9:1080"},
		{testHy2, "hysteria2", "proxy.example:443"},
		{testSOCKSDNS, "socks5", "192.0.2.9:1080"},
		{validConf(t), "wireguard", ""},
		{amnezia, "amneziawg", ""},
	} {
		code, j := postJSON(t, c, info.URL, map[string]string{"country": "IN", "file": tc.text})
		if code != http.StatusAccepted || ev.count() != i+1 {
			t.Fatalf("%s: %d %v", tc.kind, code, j)
		}
		r.Answer(StateImported, "")
		ev.mu.Lock()
		raw, text := ev.sums[i], ev.texts[i]
		ev.mu.Unlock()
		var sum Summary
		if err := json.Unmarshal([]byte(raw), &sum); err != nil || sum.Kind != tc.kind {
			t.Fatalf("summary %s, want kind %s", raw, tc.kind)
		}
		if tc.endpoint == "" {
			continue
		}
		if len(sum.Endpoints) != 1 || sum.Endpoints[0] != tc.endpoint || len(sum.Addresses) != 0 || sum.PSK {
			t.Errorf("summary %s", raw)
		}
		checkNoSecret(t, "summary", raw)
		if trim := func(s string) string { return strings.Trim(s, "\ufeff \r\n") }; trim(text) != trim(tc.text) {
			t.Error("the app wasn't given the link as it was sent")
		}
	}
}

func TestProxyUploadRefused(t *testing.T) {
	_, ev, info, c := startTest(t, 60)
	for name, tc := range map[string]struct{ text, want string }{
		"other scheme":          {"vmess://secret-user@192.0.2.9:1080", "only ss://, socks5:// and hysteria2:// links work"},
		"unchecked certificate": {strings.Replace(testHy2, "?", "?insecure=1&", 1), "certificate pin (pinSHA256)"},
		"two links":             {testSS + "\n" + testSOCKS, "one link at a time"},
		"bad DNS server":        {strings.Replace(testSOCKSDNS, "192.168.77.5", "secret-dns", 1), "DNS server (dns) must be one IP address"},
		"mistyped DNS setting":  {strings.Replace(testSOCKSDNS, "dns=", "secret-dsn=", 1), "only the dns setting"},
		"plugin":                {strings.Replace(testSS, "#", "/?plugin=secret-plugin#", 1), "plugins aren't supported"},
	} {
		code, j := postJSON(t, c, info.URL, map[string]string{"country": "IN", "file": tc.text})
		msg, _ := j["message"].(string)
		if code != http.StatusUnprocessableEntity || !strings.HasPrefix(msg, "Not a usable proxy link: ") || !strings.Contains(msg, tc.want) {
			t.Errorf("%s: %d %q", name, code, msg)
		}
		checkNoSecret(t, name, msg)
	}
	if ev.count() != 0 {
		t.Error("offered a refused link")
	}
}

func TestProxyBackup(t *testing.T) {
	backup := func(confs map[string][]string) string {
		b, _ := json.Marshal(Backup{Format: BackupFormat, Version: BackupVersion, Created: "2026-12-11T10:00:00Z", AppVer: "0.20.0",
			Countries: confs})
		return string(b)
	}
	sum, err := CheckBackup(backup(map[string][]string{
		"UK": {validConf(t), testSOCKS}, "IN": {testSOCKSDNS, testSS}, "US": {testSS, testHy2}, "DE": {validConf(t)}}))
	if err != nil {
		t.Fatal(err)
	}
	var got BackupSummary
	if err := json.Unmarshal([]byte(sum), &got); err != nil || strings.Join(got.SOCKS5, " ") != "IN UK" || got.Countries["IN"] != 2 {
		t.Errorf("summary %s", sum)
	}
	checkNoSecret(t, "summary", sum)

	for bad, want := range map[string]string{
		strings.Replace(testSOCKS, ":1080", ":0", 1):                   "port",
		strings.Replace(testSOCKSDNS, "192.168.77.5", "secret-dns", 1): "DNS server",
	} {
		_, err = CheckBackup(backup(map[string][]string{"IN": {bad}}))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("bad link: %v", err)
		}
		checkNoSecret(t, "error", err.Error())
	}
}

// A link's DNS server is still there after a backup and a restore, for a
// country and for a spare.
func TestBackupKeepsDNSServer(t *testing.T) {
	_, ev, u, c := startBackupTest(t)
	links := map[string][]string{"IN": {testSOCKSDNS, strings.Replace(testSS, "#", "?dns=9.9.9.9#", 1), strings.Replace(testHy2, "#", "&dns=fd00::5#", 1)}}
	payload, err := json.Marshal(Backup{Format: BackupFormat, Version: BackupVersion, Created: "2026-12-24T10:00:00Z", AppVer: "0.24.0", Countries: links})
	if err != nil {
		t.Fatal(err)
	}
	sealed, _ := sealJSON(t, u, backupRequest{Action: "restore", Passphrase: testPass, File: base64.StdEncoding.EncodeToString(sealFile(t, string(payload), testPass))})
	if code, j := postSealed(t, c, u, sealed); code != http.StatusAccepted || len(ev.restores) != 1 {
		t.Fatalf("restore: %d %v", code, j)
	}
	var got Backup
	if err := json.Unmarshal([]byte(ev.restores[0]), &got); err != nil || !slices.Equal(got.Countries["IN"], links["IN"]) {
		t.Errorf("%v, %v", got.Countries, err)
	}
	checkNoSecret(t, "summary", ev.summaries[0])
}

// TestPageTakesLinks: the page sends a pasted link sealed, shows its server
// only, and warns about SOCKS5 only.
func TestPageTakesLinks(t *testing.T) {
	r, _, info, c := startTest(t, 60)
	scripts, key := pageScripts(t, c, info.URL)
	run := func(text string) map[string]string {
		return runPageScript(t, map[string]any{
			"mode": "page", "scripts": scripts, "key": key, "hash": "", "crypto": true, "cc": "GB", "conf": text,
		})
	}
	for _, tc := range []struct{ text, sub, warn string }{
		{testSS, "Shadowsocks proxy, server proxy.example:8388", ""},
		{" " + testSOCKS + "\n", "SOCKS5 proxy, server 192.0.2.9:1080", "shown"},
		{testSOCKSDNS, "SOCKS5 proxy, server 192.0.2.9:1080", "shown"},
		{testSOCKSDNS6, "SOCKS5 proxy, server 192.0.2.9:1080", "shown"},
		{"SOCKS5://[2001:db8::1]:1080/", "SOCKS5 proxy, server [2001:db8::1]:1080", "shown"},
		{"socks5://u:p@ss@h.example:1#a@b.example:2", "SOCKS5 proxy, server h.example:1", "shown"},
		{testHy2, "Hysteria 2 proxy, server proxy.example:443", ""},
		{"HY2://192.0.2.9:8443", "Hysteria 2 proxy, server 192.0.2.9:8443", ""},
		{"hy2://p@[2001:db8::1]/", "Hysteria 2 proxy, server [2001:db8::1]:443", ""},
		{"hy2://p@h.example:443,5000-6000/?insecure=0", "Hysteria 2 proxy, server h.example:443,5000-6000", ""},
		{validConf(t), "Server ", ""},
	} {
		res := run(tc.text)
		if !strings.HasPrefix(res["sub"], tc.sub) || res["warn"] != tc.warn || res["error"] != "" {
			t.Errorf("page says %q, warning %q, error %q; want %q", res["sub"], res["warn"], res["error"], tc.sub)
			continue
		}
		checkNoSecret(t, "page", res["title"]+res["sub"])
		_, text, err := unseal(decodeSealed(t, res["sealed"]), r.priv)
		if err != nil || text != strings.Trim(tc.text, " \n") {
			t.Errorf("the TV got something else: %v", err)
		}
	}
	for _, text := range []string{
		"http://secret-user:secret-pass@192.0.2.9:1080",
		testSS + "\n" + testSOCKS,
		"socks5://secret-user:secret-pass#x@192.0.2.9:1080",
		"socks5://192.0.2.9",
		"hy2://secret-pass@h.example:",
		"hy2://secret-pass@",
		"hysteria://h.example:443?auth=secret-pass",
		"ss://" + base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:secret-pass@192.0.2.9:1080")),
	} {
		res := run(text)
		if res["sealed"] != "" || res["error"] == "" || res["warn"] != "" {
			t.Errorf("sent %v, error %q, warning %q", res["sealed"] != "", res["error"], res["warn"])
		}
		checkNoSecret(t, "page", res["title"]+res["sub"]+res["error"])
	}
	if _, b, _ := get(t, c, info.URL); !strings.Contains(string(b), `id="socks-warn" role="status" hidden>SOCKS5 isn’t encrypted.`) {
		t.Error("the page has no SOCKS5 warning")
	}
}
