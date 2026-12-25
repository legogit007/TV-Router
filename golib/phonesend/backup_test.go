package phonesend

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
)

const testPass = "correct horse battery staple"

// The TV's real work factor takes seconds under -race; the format and the
// limit check are the same at any work factor.
func init() { scryptLogN = 12 }

func TestDefaultWorkFactor(t *testing.T) {
	// OWASP Password Storage Cheat Sheet: scrypt at least N=2^17, r=8, p=1.
	if defaultScryptLogN < 17 {
		t.Fatal("work factor below OWASP's minimum")
	}
}

func startBackupTest(t *testing.T) (*Receiver, *fakeEvents, string, *http.Client) {
	t.Helper()
	ev := newFake()
	r := NewReceiver(ev)
	out, err := r.start("127.0.0.1", 60, true, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Stop)
	var info Info
	if err := json.Unmarshal([]byte(out), &info); err != nil {
		t.Fatal(err)
	}
	base := checkKeyHash(t, r, info.URL)
	testKeys.Store(base, r.priv.PublicKey().Bytes())
	return r, ev, base, &http.Client{Timeout: 30 * time.Second}
}

// sealJSON does what page.js's backup page does; it returns the "sealed"
// field and the HPKE encapsulation (enc), for CompareCode.
func sealJSON(t *testing.T, u string, v any) (string, []byte) {
	t.Helper()
	k, _ := testKeys.Load(u)
	msg, _ := json.Marshal(v)
	sealed := sealForTest(t, k.([]byte), msg)
	raw, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil {
		t.Fatal(err)
	}
	return sealed, raw[:encLen]
}

// postSealed posts a sealed request and returns the status and the JSON answer.
func postSealed(t *testing.T, c *http.Client, u, sealed string) (int, map[string]any) {
	t.Helper()
	ct, body := form(t, map[string]string{"sealed": sealed})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, u, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", ct)
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer closeBody(t, resp)
	var j map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&j)
	return resp.StatusCode, j
}

func get(t *testing.T, c *http.Client, u string) (int, []byte, http.Header) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, u, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer closeBody(t, resp)
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, b, resp.Header
}

func testBackup(t *testing.T) string {
	t.Helper()
	b := Backup{
		Format: BackupFormat, Version: BackupVersion, Created: "2026-12-11T10:00:00Z", AppVer: "0.20.0",
		Countries: map[string][]string{"IN": {validConf(t), validConf(t)}, "UK": {validConf(t)}},
		Apps:      []string{"com.example.tv", "in.startv.hotstar"},
		Routes:    map[string]string{"in.startv.hotstar": "IN"},
		Settings:  map[string]bool{"blocking": true, "updateDaily": false, "exitLog": true},
		Levels:    map[string]int{"com.example.tv": 2},
		Home:      map[string]int{},
		Allowed:   []string{"example.com", "cdn.example.net"},
	}
	j, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return string(j)
}

func TestBackupNameUsesTheTVsDate(t *testing.T) {
	for made, want := range map[string]string{
		"2026-12-25T08:00:00+11:00": "tv-router-backup-2026-12-25.age", // still the 24th in UTC
		"2026-12-24T22:00:00Z":      "tv-router-backup-2026-12-24.age",
		"":                          "tv-router-backup.age",
		"\"\r\nX: y":                "tv-router-backup.age",
	} {
		if got := backupName(made); got != want {
			t.Errorf("%q: %s, want %s", made, got, want)
		}
	}
}

func TestBackupMadeAfterAllowAndDownloaded(t *testing.T) {
	r, ev, u, c := startBackupTest(t)
	payload := testBackup(t)

	// Not before the TV allowed it.
	if code, _, _ := get(t, c, u+"/backup?id=1"); code != http.StatusNotFound {
		t.Fatalf("download before Allow: %d", code)
	}
	sealed, eph := sealJSON(t, u, backupRequest{Action: "backup", Passphrase: testPass})
	code, j := postSealed(t, c, u, sealed)
	if code != http.StatusAccepted || j["code"] != CompareCode(eph) || len(ev.codes) != 1 || ev.codes[0] != CompareCode(eph) {
		t.Fatalf("request: %d %v %v", code, j, ev.codes)
	}
	// While the TV asks, a second request is busy.
	sealed2, _ := sealJSON(t, u, backupRequest{Action: "backup", Passphrase: testPass})
	if code, _ := postSealed(t, c, u, sealed2); code != http.StatusConflict {
		t.Fatalf("second request: %d", code)
	}
	if err := r.SealBackup(payload); err != nil {
		t.Fatal(err)
	}
	if code, b, _ := get(t, c, u+"/status?id=1"); code != 200 || !strings.Contains(string(b), StateReady) {
		t.Fatalf("status %d %s", code, b)
	}
	code, file, h := get(t, c, u+"/backup?id=1")
	if code != 200 || !strings.HasPrefix(h.Get("Content-Disposition"), "attachment;") || h.Get("Cache-Control") != "no-store" {
		t.Fatalf("download %d %v", code, h)
	}
	if !strings.Contains(h.Get("Content-Disposition"), `"tv-router-backup-2026-12-11.age"`) {
		t.Fatalf("file name: %s", h.Get("Content-Disposition"))
	}
	if bytes.Contains(file, []byte("PrivateKey")) {
		t.Fatal("backup file holds plain text")
	}
	// Opens with the age format's own reader and the passphrase only.
	plain, err := openBackup(file, testPass)
	if err != nil || string(plain) != payload {
		t.Fatalf("open: %v", err)
	}
	if _, err := openBackup(file, testPass+"x"); err == nil {
		t.Fatal("opened with a wrong passphrase")
	}
	// The passphrase is forgotten once used.
	if r.pass != "" {
		t.Fatal("passphrase kept")
	}
	for range maxDownloads - 1 {
		get(t, c, u+"/backup?id=1")
	}
	if code, _, _ := get(t, c, u+"/backup?id=1"); code != http.StatusNotFound {
		t.Fatalf("download over the limit: %d", code)
	}
}

func TestBackupDeclinedAndShortPassphrase(t *testing.T) {
	r, _, u, c := startBackupTest(t)
	short, _ := sealJSON(t, u, backupRequest{Action: "backup", Passphrase: "fourteen chars"})
	if code, j := postSealed(t, c, u, short); code != http.StatusUnprocessableEntity || !strings.Contains(j["message"].(string), "15") {
		t.Fatalf("short passphrase: %d %v", code, j)
	}
	// 15 code points (not bytes) is enough.
	ok, _ := sealJSON(t, u, backupRequest{Action: "backup", Passphrase: "ééééééééééééééé"})
	if code, _ := postSealed(t, c, u, ok); code != http.StatusAccepted {
		t.Fatalf("15 characters: %d", code)
	}
	r.Answer(StateDeclined, "")
	if err := r.SealBackup(testBackup(t)); err == nil {
		t.Fatal("sealed after Don't allow")
	}
	if _, b, _ := get(t, c, u+"/status?id=1"); !strings.Contains(string(b), StateDeclined) {
		t.Fatalf("status %s", b)
	}
}

func sealFile(t *testing.T, payload, pass string) []byte {
	t.Helper()
	file, err := sealBackup([]byte(payload), pass)
	if err != nil {
		t.Fatal(err)
	}
	return file
}

func TestRestoreOffered(t *testing.T) {
	_, ev, u, c := startBackupTest(t)
	payload := testBackup(t)
	file := sealFile(t, payload, testPass)
	sealed, _ := sealJSON(t, u, backupRequest{Action: "restore", Passphrase: testPass, File: base64.StdEncoding.EncodeToString(file)})
	if code, j := postSealed(t, c, u, sealed); code != http.StatusAccepted {
		t.Fatalf("restore: %d %v", code, j)
	}
	if len(ev.restores) != 1 || ev.restores[0] != payload {
		t.Fatal("restore not offered")
	}
	var sum BackupSummary
	if err := json.Unmarshal([]byte(ev.summaries[0]), &sum); err != nil || sum.Countries["IN"] != 2 || sum.Apps != 2 ||
		strings.Contains(ev.summaries[0], "PrivateKey") {
		t.Fatalf("summary %s", ev.summaries[0])
	}
}

func TestRestoreArmoredFromAgeTool(t *testing.T) {
	// A backup re-encrypted on a computer (age -p -a) restores too.
	payload := testBackup(t)
	rcp, err := age.NewScryptRecipient(testPass)
	if err != nil {
		t.Fatal(err)
	}
	rcp.SetWorkFactor(scryptLogN)
	var out bytes.Buffer
	aw := armor.NewWriter(&out)
	w, err := age.Encrypt(aw, rcp)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(w, payload); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := aw.Close(); err != nil {
		t.Fatal(err)
	}
	plain, err := openBackup(out.Bytes(), testPass)
	if err != nil || string(plain) != payload {
		t.Fatalf("armored: %v", err)
	}
	// A higher work factor than the TV accepts is refused (memory bound).
	rcp.SetWorkFactor(scryptLogN + 1)
	var hi bytes.Buffer
	w, _ = age.Encrypt(&hi, rcp)
	_, _ = io.WriteString(w, payload)
	_ = w.Close()
	if _, err := openBackup(hi.Bytes(), testPass); err == nil {
		t.Fatal("accepted a work factor above the limit")
	}
}

func TestRestoreWrongPassphraseStops(t *testing.T) {
	_, ev, u, c := startBackupTest(t)
	file := base64.StdEncoding.EncodeToString(sealFile(t, testBackup(t), testPass))
	for i := range maxWrongPassphrases {
		sealed, _ := sealJSON(t, u, backupRequest{Action: "restore", Passphrase: "wrong passphrase here", File: file})
		code, _ := postSealed(t, c, u, sealed)
		if code != http.StatusUnprocessableEntity {
			t.Fatalf("wrong passphrase %d: %d", i, code)
		}
	}
	select {
	case <-ev.stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("session not stopped after wrong passphrases")
	}
	if len(ev.restores) != 0 {
		t.Fatal("offered a restore")
	}
}

func TestCheckBackupRefuses(t *testing.T) {
	good := testBackup(t)
	if _, err := CheckBackup(good); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckBackup(strings.Replace(good, `"allowed":`, `"blocked":["ads.example.net"],"allowed":`, 1)); err != nil {
		t.Fatalf("sites blocked on the TV refused: %v", err)
	}
	conf := validConf(t)
	key := conf[strings.Index(conf, "PrivateKey = ")+13 : strings.Index(conf, "\nAddress")]
	bad := map[string]string{
		"not json":       "{",
		"other format":   strings.Replace(good, BackupFormat, "something-else", 1),
		"newer version":  strings.Replace(good, `"version":1`, `"version":2`, 1),
		"unknown field":  strings.Replace(good, `"format"`, `"extra":1,"format"`, 1),
		"other case":     strings.Replace(good, `"allowed":`, `"allowed":["x y"],"Allowed":`, 1),
		"bad country":    strings.Replace(good, `"UK":`, `"U1":`, 1),
		"route, no such": strings.Replace(good, `"in.startv.hotstar":"IN"`, `"in.startv.hotstar":"US"`, 1),
		"bad setting":    strings.Replace(good, `"blocking"`, `"somethingNew"`, 1),
		"bad app":        strings.Replace(good, `"in.startv.hotstar"]`, `"../etc"]`, 1),
		"bad site":       strings.Replace(good, `"example.com"`, `"Example .com"`, 1),
		"bad own site":   strings.Replace(good, `"allowed":`, `"blocked":["Example .com"],"allowed":`, 1),
		"bad level":      strings.Replace(good, `"com.example.tv":2`, `"com.example.tv":99`, 1),
		"broken config":  strings.Replace(good, "[Peer]", "[Nope]", 1),
		"no countries":   `{"format":"tv-router-backup","version":1,"countries":{}}`,
		"too many spare": strings.Replace(good, `"UK":[`, `"UK":["x","x","x","x","x",`, 1),
	}
	for name, p := range bad {
		_, err := CheckBackup(p)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), key) {
			t.Errorf("%s: error shows the key", name)
		}
	}
}

func TestConfigSessionHasNoBackup(t *testing.T) {
	_, _, info, c := startTest(t, 60)
	if code, _, _ := get(t, c, info.URL+"/backup?id=1"); code != http.StatusNotFound {
		t.Fatalf("config session served /backup: %d", code)
	}
}

func TestCompareCode(t *testing.T) {
	// Fixed vector shared with page.js's compareCode, fed an enc-sized
	// input: SHA-512 of 1120 zero bytes starts 1f099c1e → 520723486 %
	// 1000000 = 723486.
	if got := CompareCode(make([]byte, encLen)); got != "723 486" {
		t.Fatalf("CompareCode = %q", got)
	}
}

func TestBackupPage(t *testing.T) {
	_, _, u, c := startBackupTest(t)
	code, b, h := get(t, c, u)
	page := string(b)
	if code != 200 || !strings.Contains(page, `data-mode="backup"`) || !strings.Contains(page, `id="backup-form"`) ||
		strings.Contains(page, `id="form"`) || h.Get("Content-Security-Policy") != csp || strings.Contains(page, "style=") {
		t.Fatalf("backup page %d", code)
	}
	// Inputs have no name: without the script nothing readable is posted.
	if strings.Contains(strings.SplitN(page, "</head>", 2)[1], " name=") {
		t.Fatal("an input has a name")
	}
}
