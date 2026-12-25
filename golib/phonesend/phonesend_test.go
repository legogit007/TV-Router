package phonesend

import (
	"bytes"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
)

type fakeEvents struct {
	mu      sync.Mutex
	offers  []string // country
	texts   []string
	sums    []string // offer summaries
	busy    bool
	opened  []string
	stopped chan string
	// Backup sessions.
	codes     []string
	restores  []string
	summaries []string
}

func newFake() *fakeEvents { return &fakeEvents{stopped: make(chan string, 1)} }

func (f *fakeEvents) Offer(cc, summary, text, from string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.busy {
		return false
	}
	f.offers = append(f.offers, cc)
	f.texts = append(f.texts, text)
	f.sums = append(f.sums, summary)
	return true
}
func (f *fakeEvents) Log(string) {}
func (f *fakeEvents) BackupRequested(code, from string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.busy {
		return false
	}
	f.codes = append(f.codes, code)
	return true
}
func (f *fakeEvents) RestoreOffered(summary, payload, from string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.busy {
		return false
	}
	f.restores = append(f.restores, payload)
	f.summaries = append(f.summaries, summary)
	return true
}
func (f *fakeEvents) Opened(ip string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.opened = append(f.opened, ip)
}
func (f *fakeEvents) Countries() string  { return "IN,nz, UK+,+,../x" }
func (f *fakeEvents) Stopped(why string) { f.stopped <- why }
func (f *fakeEvents) count() int         { f.mu.Lock(); defer f.mu.Unlock(); return len(f.offers) }

func validConf(t testing.TB) string {
	priv := make([]byte, 32)
	if _, err := rand.Read(priv); err != nil {
		t.Fatal(err)
	}
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.2.0.2/32\nDNS = 10.2.0.1\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 198.51.100.7:51820\n",
		base64.StdEncoding.EncodeToString(priv), base64.StdEncoding.EncodeToString(pub))
}

func startTest(t *testing.T, ttl int) (*Receiver, *fakeEvents, Info, *http.Client) {
	t.Helper()
	ev := newFake()
	r := NewReceiver(ev)
	out, err := r.start("127.0.0.1", ttl, true, false)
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
	info.URL = base
	client := &http.Client{Timeout: 5 * time.Second}
	return r, ev, info, client
}

// checkKeyHash checks that the QR address ends in #h= and the SHA-256 of
// the session's public key, and returns the address before "#".
func checkKeyHash(t *testing.T, r *Receiver, u string) string {
	t.Helper()
	base, frag, ok := strings.Cut(u, "#h=")
	sum := sha256.Sum256(r.priv.PublicKey().Bytes())
	if !ok || frag != base64.RawURLEncoding.EncodeToString(sum[:]) || !strings.HasPrefix(base, "http://") {
		t.Fatalf("QR address %q", u)
	}
	return base
}

// testKeys: each test session's public key, by address (what the page's
// data-key gives the script).
var testKeys sync.Map

// sealForTest does what page.js does: single-shot HPKE (X-Wing,
// HKDF-SHA256, ChaCha20-Poly1305) of msg to pub; returns the "sealed" field.
func sealForTest(t testing.TB, pub, msg []byte) string {
	t.Helper()
	pk, err := hpke.MLKEM768X25519().NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	out, err := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte("tv-router phonesend v2"), msg)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(out)
}

// seal seals {"country","config"} for the session at u.
func seal(t testing.TB, u, cc, conf string) string {
	t.Helper()
	k, ok := testKeys.Load(u)
	if !ok {
		t.Fatalf("no key for %s", u)
	}
	msg, _ := json.Marshal(sealedPayload{Country: cc, Config: conf})
	return sealForTest(t, k.([]byte), msg)
}

// sealFields turns {"country", "file" or "text"} into the page's one
// "sealed" field; other field sets are posted as they are.
func sealFields(t testing.TB, u string, fields map[string]string) map[string]string {
	t.Helper()
	cc, hasCC := fields["country"]
	conf, hasFile := fields["file"]
	if !hasFile {
		conf = fields["text"]
	}
	if !hasCC && !hasFile && fields["text"] == "" {
		return fields
	}
	return map[string]string{"sealed": seal(t, u, cc, conf)}
}

func form(t testing.TB, fields map[string]string) (string, *bytes.Buffer) {
	t.Helper()
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	for k, v := range fields {
		var err error
		if k == "file" {
			var fw io.Writer
			if fw, err = w.CreateFormFile("file", "IN.conf"); err == nil {
				_, err = io.WriteString(fw, v)
			}
		} else {
			err = w.WriteField(k, v)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return w.FormDataContentType(), &b
}

// post uploads a form and returns the HTTP status code.
func post(t *testing.T, c *http.Client, u string, fields map[string]string, hdr map[string]string) int {
	t.Helper()
	ct, body := form(t, sealFields(t, u, fields))
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, u, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", ct)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer closeBody(t, resp)
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode
}

// closeBody closes a response body, failing the test on error.
func closeBody(t *testing.T, resp *http.Response) {
	t.Helper()
	if err := resp.Body.Close(); err != nil {
		t.Error(err)
	}
}

func TestStartRejectsPublicAddress(t *testing.T) {
	for _, ip := range []string{"8.8.8.8", "0.0.0.0", "127.0.0.1", "not-an-ip"} {
		if _, err := NewReceiver(newFake()).Start(ip, 60); err == nil {
			t.Errorf("Start(%s) should fail", ip)
		}
	}
}

func TestPageAndHeaders(t *testing.T) {
	_, _, info, c := startTest(t, 60)
	resp, err := c.Get(info.URL)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	closeBody(t, resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "<form") {
		t.Fatalf("status %d", resp.StatusCode)
	}
	for _, h := range []string{"Content-Security-Policy", "Referrer-Policy", "Cache-Control", "X-Content-Type-Options", "X-Frame-Options"} {
		if resp.Header.Get(h) == "" {
			t.Errorf("missing %s", h)
		}
	}
	if got := resp.Header.Get("Referrer-Policy"); got != "same-origin" {
		t.Errorf("Referrer-Policy %q (no-referrer makes browsers send Origin: null)", got)
	}
	// The only scripts and style are the embedded ones, allowed by hash.
	cspHdr := resp.Header.Get("Content-Security-Policy")
	page := string(body)
	if strings.Count(page, "<script>") != 2 || strings.Count(page, "<style>") != 1 {
		t.Fatalf("want 2 scripts and 1 style")
	}
	for _, tag := range []string{"script", "style"} {
		for _, part := range strings.Split(page, "<"+tag+">")[1:] {
			inner, _, _ := strings.Cut(part, "</"+tag+">")
			if !strings.Contains(cspHdr, cspHash(inner)) || !strings.Contains(cspHdr, tag+"-src ") {
				t.Errorf("%s hash not in CSP", tag)
			}
		}
	}
	if strings.Contains(page, " style=") || regexp.MustCompile(`\son[a-z]+=`).MatchString(page) {
		t.Error("page must have no inline handlers or style attributes")
	}
	// The session key is in the page, and no input has a name, so the page
	// without its script posts nothing readable.
	if !strings.Contains(page, `data-key="`) || regexp.MustCompile(`<(input|textarea|select)[^>]* name=`).MatchString(page) {
		t.Error("key missing or a named input")
	}
	// Countries from the app, well-formed codes only.
	if !strings.Contains(string(body), `data-known="IN,UK&#43;"`) {
		t.Errorf("known countries not filtered: %s", body[strings.Index(string(body), "data-known"):][:40])
	}
}

// TestPlainFieldsRefused: the page without its script would post the
// config readable; such posts are refused with a sentence, never offered.
func TestPlainFieldsRefused(t *testing.T) {
	_, ev, info, c := startTest(t, 60)
	ct, buf := form(t, map[string]string{"country": "IN", "text": validConf(t)})
	resp, err := c.Post(info.URL, ct, buf)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	closeBody(t, resp)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(b), "JavaScript") || ev.count() != 0 {
		t.Fatalf("plain fields: %d, offers %d", resp.StatusCode, ev.count())
	}
	// Sealed to another key, or damaged: refused too.
	if code := post(t, c, info.URL, map[string]string{"sealed": base64.StdEncoding.EncodeToString(make([]byte, 100))}, nil); code != http.StatusBadRequest {
		t.Fatalf("wrong key: %d", code)
	}
	if code := post(t, c, info.URL, map[string]string{"sealed": "%%%"}, nil); code != http.StatusBadRequest {
		t.Fatalf("bad base64: %d", code)
	}
	if ev.count() != 0 {
		t.Fatal("offered")
	}
}

// TestTLSRefusedFast: a browser that tries https:// on this port first
// (HTTPS upgrades) must fail at once, with no certificate to warn about,
// so it falls back to http.
func TestTLSRefusedFast(t *testing.T) {
	_, _, info, _ := startTest(t, 60)
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	start := time.Now()
	resp, err := c.Get(strings.Replace(info.URL, "http://", "https://", 1))
	if err == nil {
		closeBody(t, resp)
		t.Fatal("https should fail")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("https failed only after %v", time.Since(start))
	}
}

func TestUploadOffered(t *testing.T) {
	r, ev, info, c := startTest(t, 60)
	conf := validConf(t)
	if code := post(t, c, info.URL, map[string]string{"country": "in", "file": conf}, nil); code != http.StatusAccepted {
		t.Fatalf("status %d", code)
	}
	if ev.count() != 1 || ev.offers[0] != "IN" || ev.texts[0] != strings.TrimSpace(conf) {
		t.Fatalf("offers %v", ev.offers)
	}
	r.Answer(StateImported, "")
	// Pasted text works too.
	if code := post(t, c, info.URL, map[string]string{"country": "UK", "text": conf}, nil); code != http.StatusAccepted || ev.count() != 2 {
		t.Fatalf("paste: status %d", code)
	}
}

func TestBusyGives409(t *testing.T) {
	_, ev, info, c := startTest(t, 60)
	ev.busy = true
	if code := post(t, c, info.URL, map[string]string{"country": "IN", "file": validConf(t)}, nil); code != http.StatusConflict {
		t.Fatalf("status %d", code)
	}
}

func TestInvalidInputsNotOffered(t *testing.T) {
	_, ev, info, c := startTest(t, 60)
	conf := validConf(t)
	cases := []map[string]string{
		{"country": "IND", "file": conf},
		{"country": "../", "file": conf},
		{"country": "IN"},
		{"country": "IN", "file": "hello"},
		{"country": "IN", "file": "[Interface]\nPrivateKey = \x00\n"},
		{"country": "IN", "file": strings.Repeat("A", MaxBody+10)},
	}
	for i, f := range cases {
		if code := post(t, c, info.URL, f, nil); code < http.StatusBadRequest {
			t.Errorf("case %d: status %d", i, code)
		}
	}
	if ev.count() != 0 {
		t.Fatalf("invalid input was offered: %v", ev.offers)
	}
}

func TestErrorsDoNotEchoKeys(t *testing.T) {
	_, _, info, c := startTest(t, 60)
	secret := "c2VjcmV0LWtleS1tYXRlcmlhbC1zaG91bGQtbm90LWxlYWs=" // gitleaks:allow (fake key: base64 of a test phrase)
	ct, body := form(t, sealFields(t, info.URL, map[string]string{"country": "IN", "file": "[Interface]\nPrivateKey = " + secret + "\nbroken line\n"}))
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, info.URL, body)
	req.Header.Set("Content-Type", ct)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	closeBody(t, resp)
	if strings.Contains(string(b), secret) {
		t.Fatal("response echoes key material")
	}
}

func TestWrongTokenHostOrigin(t *testing.T) {
	_, ev, info, c := startTest(t, 60)
	u, _ := url.Parse(info.URL)
	wrong := *u
	wrong.Path = "/AAAAAAAAAAAAAAAAAAAAAA"
	resp, err := c.Get(wrong.String())
	if err != nil {
		t.Fatal(err)
	}
	closeBody(t, resp)
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("wrong token: %d", resp.StatusCode)
	}

	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, info.URL, nil)
	req.Host = "evil.example:" + u.Port()
	resp, err = c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	closeBody(t, resp)
	if resp.StatusCode != http.StatusMisdirectedRequest {
		t.Errorf("wrong host: %d", resp.StatusCode)
	}

	code := post(t, c, info.URL, map[string]string{"country": "IN", "file": validConf(t)}, map[string]string{"Origin": "https://evil.example"})
	if code != http.StatusForbidden || ev.count() != 0 {
		t.Errorf("cross-origin: %d", code)
	}
	// Same origin is fine.
	code = post(t, c, info.URL, map[string]string{"country": "IN", "file": validConf(t)}, map[string]string{"Origin": "http://" + u.Host})
	if code != http.StatusAccepted {
		t.Errorf("same origin: %d", code)
	}
}

func TestStopsAfterTooManyBadRequests(t *testing.T) {
	_, ev, info, c := startTest(t, 60)
	u, _ := url.Parse(info.URL)
	u.Path = "/nope"
	// favicon doesn't count.
	fav := *u
	fav.Path = "/favicon.ico"
	for range 20 {
		if resp, err := c.Get(fav.String()); err == nil {
			closeBody(t, resp)
		}
	}
	for range maxBadRequests {
		if resp, err := c.Get(u.String()); err == nil {
			closeBody(t, resp)
		}
	}
	if why := waitStopped(t, ev); !strings.Contains(why, "wrong requests") {
		t.Fatalf("stopped for %q", why)
	}
	if resp, err := c.Get(info.URL); err == nil {
		closeBody(t, resp)
		if resp.StatusCode == http.StatusOK {
			t.Fatal("session still serving after too many bad requests")
		}
	}
}

// waitStopped returns the reason the session gave when it stopped. The stop
// runs on its own goroutine after the request that caused it, so tests wait
// for it instead of guessing how long it takes.
func waitStopped(t *testing.T, ev *fakeEvents) string {
	t.Helper()
	select {
	case why := <-ev.stopped:
		return why
	case <-time.After(10 * time.Second):
		t.Fatal("session did not stop")
		return ""
	}
}

func TestExpiry(t *testing.T) {
	_, ev, info, c := startTest(t, 1)
	select {
	case <-ev.stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("did not expire")
	}
	c.CloseIdleConnections()
	if resp, err := c.Get(info.URL); err == nil {
		closeBody(t, resp)
		t.Fatal("server still reachable after expiry")
	}
}

func TestStopIdempotentAndNoRestart(t *testing.T) {
	r, ev, _, _ := startTest(t, 60)
	r.Stop()
	r.Stop()
	if got := <-ev.stopped; got == "" {
		t.Fatal("no reason")
	}
	if _, err := r.start("127.0.0.1", 60, true, false); err == nil {
		t.Fatal("a stopped receiver must not start again")
	}
}

func TestMaxUploads(t *testing.T) {
	old := lastAnswerGrace
	lastAnswerGrace = 50 * time.Millisecond
	t.Cleanup(func() { lastAnswerGrace = old })
	r, ev, info, c := startTest(t, 60)
	for range maxUploads {
		post(t, c, info.URL, map[string]string{"country": "IN", "file": validConf(t)}, nil)
		r.Answer(StateDeclined, "")
	}
	if ev.count() != maxUploads {
		t.Fatalf("offers %d", ev.count())
	}
	if why := waitStopped(t, ev); !strings.Contains(why, "maximum") {
		t.Fatalf("stopped for %q", why)
	}
	c.CloseIdleConnections()
	if resp, err := c.Get(info.URL); err == nil {
		closeBody(t, resp)
		t.Fatal("server should stop after the maximum number of uploads")
	}
}

func FuzzReadForm(f *testing.F) {
	priv, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		f.Fatal(err)
	}
	k := "fuzz://key"
	testKeys.Store(k, priv.PublicKey().Bytes())
	ct, b := form(f, map[string]string{"sealed": seal(f, k, "IN", "[Interface]\nAddress = 10.0.0.1/32\n")})
	f.Add(ct, b.Bytes())
	f.Add("multipart/form-data; boundary=x", []byte("--x\r\nContent-Disposition: form-data; name=\"sealed\"\r\n\r\nAAAA\r\n--x--\r\n"))
	f.Fuzz(func(t *testing.T, ct string, body []byte) {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://h/", bytes.NewReader(body))
		req.Header.Set("Content-Type", ct)
		sealed, err := readForm(req, MaxBody)
		if err != nil {
			return
		}
		cc, text, err := unseal(sealed, priv)
		if err == nil && (!country.MatchString(cc) || text == "" || !isText([]byte(text))) {
			t.Fatalf("accepted bad input: %q %q", cc, text)
		}
	})
}

// FuzzUnseal: random sealed blobs never panic or pass.
func FuzzUnseal(f *testing.F) {
	priv, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(make([]byte, 100))
	f.Add(make([]byte, encLen+15))
	f.Add(make([]byte, encLen+16))
	f.Fuzz(func(t *testing.T, b []byte) {
		if _, _, err := unseal(b, priv); err == nil {
			t.Fatal("random blob opened")
		}
	})
}

// TestBrowserOrigins: what real browsers send must work, what another site
// can make a browser send must not. Chrome sends "Origin: null" for a form
// POST from a no-referrer page (seen in Chromium, 2026-12-01).
func TestBrowserOrigins(t *testing.T) {
	u := func(info Info) string { p, _ := url.Parse(info.URL); return "http://" + p.Host }
	cases := []struct {
		name string
		hdr  func(Info) map[string]string
		want int
	}{
		{"same origin", func(i Info) map[string]string {
			return map[string]string{"Origin": u(i), "Sec-Fetch-Site": "same-origin"}
		}, http.StatusAccepted},
		{"null origin, same-origin fetch", func(Info) map[string]string {
			return map[string]string{"Origin": "null", "Sec-Fetch-Site": "same-origin"}
		}, http.StatusAccepted},
		{"no headers (curl)", func(Info) map[string]string { return nil }, http.StatusAccepted},
		{"null origin alone", func(Info) map[string]string { return map[string]string{"Origin": "null"} }, http.StatusForbidden},
		{"cross-site", func(i Info) map[string]string {
			return map[string]string{"Origin": u(i), "Sec-Fetch-Site": "cross-site"}
		}, http.StatusForbidden},
		{"same-site", func(Info) map[string]string { return map[string]string{"Sec-Fetch-Site": "same-site"} }, http.StatusForbidden},
		{"typed POST", func(Info) map[string]string { return map[string]string{"Sec-Fetch-Site": "none"} }, http.StatusForbidden},
		{"other origin", func(Info) map[string]string {
			return map[string]string{"Origin": "https://evil.example", "Sec-Fetch-Site": "same-origin"}
		}, http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, info, c := startTest(t, 60)
			if got := post(t, c, info.URL, map[string]string{"country": "IN", "file": validConf(t)}, tc.hdr(info)); got != tc.want {
				t.Fatalf("got %d, want %d", got, tc.want)
			}
		})
	}
	// Opening the address from the QR code: Sec-Fetch-Site "none".
	_, ev, info, c := startTest(t, 60)
	for range 2 {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, info.URL, nil)
		req.Header.Set("Sec-Fetch-Site", "none")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		closeBody(t, resp)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("page from QR: %d", resp.StatusCode)
		}
	}
	ev.mu.Lock()
	defer ev.mu.Unlock()
	if len(ev.opened) != 1 || ev.opened[0] != "127.0.0.1" {
		t.Fatalf("Opened calls %v, want one", ev.opened)
	}
}

// postJSON posts as the page's script does and decodes the answer.
func postJSON(t *testing.T, c *http.Client, u string, fields map[string]string) (int, map[string]any) {
	t.Helper()
	ct, body := form(t, sealFields(t, u, fields))
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, u, body)
	req.Header.Set("Content-Type", ct)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer closeBody(t, resp)
	var m map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	return resp.StatusCode, m
}

func getStatus(t *testing.T, c *http.Client, u string, id any) (int, string, string) {
	t.Helper()
	resp, err := c.Get(fmt.Sprintf("%s/status?id=%v", u, id))
	if err != nil {
		t.Fatal(err)
	}
	defer closeBody(t, resp)
	var m struct{ State, Message string }
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m.State, m.Message
}

// TestStatusFollowsTheTV: the phone sees waiting, then the TV's answer;
// a second file while the TV is asking gets 409 with a sentence.
func TestStatusFollowsTheTV(t *testing.T) {
	r, _, info, c := startTest(t, 60)
	code, m := postJSON(t, c, info.URL, map[string]string{"country": "NZ", "file": validConf(t)})
	if code != http.StatusAccepted || m["ok"] != true {
		t.Fatalf("upload %d %v", code, m)
	}
	id := m["id"]
	if _, st, _ := getStatus(t, c, info.URL, id); st != StateWaiting {
		t.Fatalf("state %q", st)
	}
	code, m = postJSON(t, c, info.URL, map[string]string{"country": "IN", "file": validConf(t)})
	if code != http.StatusConflict || m["ok"] != false || m["message"] == "" {
		t.Fatalf("second while asking: %d %v", code, m)
	}
	r.Answer("bogus", "x")
	if _, st, _ := getStatus(t, c, info.URL, id); st != StateWaiting {
		t.Fatalf("bogus answer changed state to %q", st)
	}
	r.Answer(StateFailed, "Disk full")
	if _, st, msg := getStatus(t, c, info.URL, id); st != StateFailed || msg != "Disk full" {
		t.Fatalf("state %q %q", st, msg)
	}
	if code, st, _ := getStatus(t, c, info.URL, 99); code != http.StatusNotFound || st != "unknown" {
		t.Fatalf("unknown id: %d %q", code, st)
	}
	// Errors come back as JSON sentences, never key text.
	code, m = postJSON(t, c, info.URL, map[string]string{"country": "I1", "file": validConf(t)})
	if code != http.StatusBadRequest || !strings.Contains(m["message"].(string), "country") {
		t.Fatalf("bad country: %d %v", code, m)
	}
	// The status address only answers GET, and other sub-paths are wrong.
	resp, err := c.Post(info.URL+"/status", "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	closeBody(t, resp)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST status: %d", resp.StatusCode)
	}
	resp, err = c.Get(info.URL + "/other")
	if err != nil {
		t.Fatal(err)
	}
	closeBody(t, resp)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("other path: %d", resp.StatusCode)
	}
}

// TestURLCarriesKeyHash: the QR address carries only the SHA-256 of the
// key the page holds in data-key, which the page checks before sealing.
func TestURLCarriesKeyHash(t *testing.T) {
	ev := newFake()
	r := NewReceiver(ev)
	out, err := r.start("127.0.0.1", 60, true, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Stop)
	var info Info
	if err := json.Unmarshal([]byte(out), &info); err != nil {
		t.Fatal(err)
	}
	base, frag, ok := strings.Cut(info.URL, "#h=")
	if !ok || len(frag) != 43 {
		t.Fatalf("QR address %q", info.URL)
	}
	_, b, _ := get(t, &http.Client{Timeout: 5 * time.Second}, base)
	m := regexp.MustCompile(`data-key="([A-Za-z0-9_-]+)"`).FindSubmatch(b)
	if m == nil {
		t.Fatal("no data-key")
	}
	key, err := base64.RawURLEncoding.DecodeString(string(m[1]))
	if err != nil || len(key) != 1216 {
		t.Fatalf("data-key: %d bytes, %v", len(key), err)
	}
	if _, err := hpke.MLKEM768X25519().NewPublicKey(key); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(key)
	if frag != base64.RawURLEncoding.EncodeToString(sum[:]) {
		t.Fatal("#h= is not the SHA-256 of data-key")
	}
}

// TestShortSealedRefused: shorter than enc plus the AEAD tag is damaged;
// one byte more is a whole blob that only fails to open.
func TestShortSealedRefused(t *testing.T) {
	_, ev, info, c := startTest(t, 60)
	for _, tc := range []struct {
		n    int
		want string
	}{{encLen + 15, "arrived damaged"}, {encLen + 16, "couldn't decrypt"}} {
		code, j := postJSON(t, c, info.URL, map[string]string{"sealed": base64.StdEncoding.EncodeToString(make([]byte, tc.n))})
		if msg, _ := j["message"].(string); code != http.StatusBadRequest || !strings.Contains(msg, tc.want) {
			t.Fatalf("%d bytes: %d %q", tc.n, code, msg)
		}
	}
	if ev.count() != 0 {
		t.Fatal("offered")
	}
}

// TestSummaryPSK: the summary says whether every peer has a preshared key.
func TestSummaryPSK(t *testing.T) {
	r, ev, info, c := startTest(t, 60)
	conf := validConf(t)
	psk := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	withPSK := strings.Replace(conf, "AllowedIPs", "PresharedKey = "+psk+"\nAllowedIPs", 1)
	for i, tc := range []struct {
		conf string
		want bool
	}{{withPSK, true}, {conf, false}} {
		if code := post(t, c, info.URL, map[string]string{"country": "IN", "file": tc.conf}, nil); code != http.StatusAccepted {
			t.Fatalf("status %d", code)
		}
		r.Answer(StateImported, "")
		var sum struct {
			PSK *bool `json:"psk"`
		}
		ev.mu.Lock()
		raw := ev.sums[i]
		ev.mu.Unlock()
		if err := json.Unmarshal([]byte(raw), &sum); err != nil || sum.PSK == nil || *sum.PSK != tc.want {
			t.Fatalf("summary %s, want psk %v", raw, tc.want)
		}
	}
}

// runPageScript runs testdata/seal.mjs (the page's scripts in Node) with req
// on stdin and returns its JSON answer. Skips when Node isn't installed, except in CI.
func runPageScript(t *testing.T, req map[string]any) map[string]string {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		// A CI run that silently skips would stop checking the page's crypto.
		if os.Getenv("CI") != "" {
			t.Fatal("node not on PATH in CI")
		}
		t.Skip("node not on PATH")
	}
	in, _ := json.Marshal(req)
	cmd := exec.CommandContext(t.Context(), node, filepath.Join("testdata", "seal.mjs"))
	cmd.Stdin = bytes.NewReader(in)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := stderr.String()
		if len(msg) > 2000 {
			msg = msg[len(msg)-2000:]
		}
		t.Fatalf("node: %v\n%s", err, msg)
	}
	var res map[string]string
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("node output %q: %v", out, err)
	}
	return res
}

func decodeSealed(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) < encLen+tagLen {
		t.Fatalf("sealed: %d bytes, %v", len(b), err)
	}
	return b
}

// TestPageBundleInterop: the TV opens what the phone page's crypto bundle
// seals.
func TestPageBundleInterop(t *testing.T) {
	r, _, _, _ := startTest(t, 60)
	bundle, err := os.ReadFile("phonecrypto.min.js")
	if err != nil {
		t.Fatal(err)
	}
	conf := validConf(t)
	msg, _ := json.Marshal(sealedPayload{Country: "GB", Config: conf})
	res := runPageScript(t, map[string]any{
		"mode":   "bundle",
		"bundle": string(bundle),
		"key":    base64.RawURLEncoding.EncodeToString(r.priv.PublicKey().Bytes()),
		"info":   hpkeInfo,
		"msg":    string(msg),
	})
	cc, text, err := unseal(decodeSealed(t, res["sealed"]), r.priv)
	if err != nil || cc != "GB" || text != strings.TrimSpace(conf) {
		t.Fatalf("unseal: %q, %v", cc, err)
	}
}

// pageScripts fetches the page at u and returns its inline scripts and
// data-key, exactly as a browser gets them.
func pageScripts(t *testing.T, c *http.Client, u string) ([]string, string) {
	t.Helper()
	_, b, _ := get(t, c, u)
	var scripts []string
	for _, m := range regexp.MustCompile(`(?s)<script>(.*?)</script>`).FindAllSubmatch(b, -1) {
		scripts = append(scripts, string(m[1]))
	}
	k := regexp.MustCompile(`data-key="([A-Za-z0-9_-]+)"`).FindSubmatch(b)
	if len(scripts) == 0 || k == nil {
		t.Fatal("page has no scripts or key")
	}
	return scripts, string(k[1])
}

// TestPageSealsForTV runs the served page (bundle and page.js) in Node,
// fills in a config and sends it: from the QR code (#h=), from a typed
// address (no #h=), with a key that doesn't match #h=, and in a browser
// without crypto.getRandomValues.
func TestPageSealsForTV(t *testing.T) {
	r, _, info, c := startTest(t, 60)
	scripts, key := pageScripts(t, c, info.URL)
	sum := sha256.Sum256(r.priv.PublicKey().Bytes())
	good := "#h=" + base64.RawURLEncoding.EncodeToString(sum[:])
	other := sha256.Sum256([]byte("another key"))
	conf := validConf(t)
	for _, tc := range []struct {
		name, hash string
		crypto     bool
		wantErr    string // empty: sent, and the TV opens it
	}{
		{"qr", good, true, ""},
		{"typed address", "", true, ""},
		{"key mismatch", "#h=" + base64.RawURLEncoding.EncodeToString(other[:]), true, "doesn\u2019t match the code on the TV"},
		{"malformed hash", "#h=abc", true, "doesn\u2019t match the code on the TV"},
		{"empty hash", "#h=", true, "doesn\u2019t match the code on the TV"},
		{"no crypto", good, false, "can\u2019t encrypt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := runPageScript(t, map[string]any{
				"mode": "page", "scripts": scripts, "key": key, "hash": tc.hash,
				"crypto": tc.crypto, "cc": "GB", "conf": conf,
			})
			if tc.wantErr != "" {
				if res["sealed"] != "" || !strings.Contains(res["error"], tc.wantErr) {
					t.Fatalf("sent %v, error %q", res["sealed"] != "", res["error"])
				}
				return
			}
			if res["error"] != "" {
				t.Fatalf("page error %q", res["error"])
			}
			cc, text, err := unseal(decodeSealed(t, res["sealed"]), r.priv)
			if err != nil || cc != "GB" || text != strings.TrimSpace(conf) {
				t.Fatalf("unseal: %q, %v", cc, err)
			}
		})
	}
}

// TestBackupPageCode: the backup page's sealed request opens on the TV, and
// the code the phone shows is the TV's CompareCode of it.
func TestBackupPageCode(t *testing.T) {
	r, _, u, c := startBackupTest(t)
	scripts, key := pageScripts(t, c, u)
	sum := sha256.Sum256(r.priv.PublicKey().Bytes())
	res := runPageScript(t, map[string]any{
		"mode": "page", "scripts": scripts, "key": key, "backup": true, "crypto": true,
		"hash": "#h=" + base64.RawURLEncoding.EncodeToString(sum[:]), "pass": testPass,
	})
	req, enc, err := openBackupRequest(decodeSealed(t, res["sealed"]), r.priv)
	if err != nil || req.Action != "backup" || req.Passphrase != testPass {
		t.Fatalf("open: %q, %v (page error %q)", req.Action, err, res["error"])
	}
	if want := CompareCode(enc); res["code"] != want {
		t.Fatalf("phone shows %q, TV %q", res["code"], want)
	}
}
