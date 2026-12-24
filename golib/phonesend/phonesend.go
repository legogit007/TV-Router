// Package phonesend receives a config (WireGuard, AmneziaWG or a
// proxy link) from a phone browser over the
// local network (see docs/send-from-phone.md for the design and threat model).
//
// A Receiver runs a short-lived plain-http server on one private LAN address,
// so phones show no certificate warning. The address carries a 128-bit random
// token, and the address's fragment (never sent to the server) carries the
// SHA-256 of the session's public key, which the page holds in full. The page
// seals the config to that key with hybrid post-quantum HPKE (X-Wing) before
// sending, so someone only listening on the network can't read it, now or
// with a quantum computer later. A valid upload is only *offered* to the app
// through Events; nothing is stored until the user confirms on the TV.
//
// Exported for gomobile: only string/int/bool/error types and interfaces.
package phonesend

import (
	"bytes"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/legogit007/tv-router/golib/internal/proxylink"
	"github.com/legogit007/tv-router/golib/internal/wgconf"
)

// Limits (docs/send-from-phone.md, Implementation).
const (
	MaxBody        = 64 * 1024
	maxConfigBytes = 64 * 1024
	maxHeaderBytes = 8 * 1024
	maxConns       = 4
	maxUploads     = 10
	maxBadRequests = 10
	tokenBytes     = 16
)

// The HPKE suite both sides use, one message per context. A changed info
// string makes an old page's uploads fail to open rather than be misread.
const (
	hpkeInfo = "tv-router phonesend v2"
	// encLen is the X-Wing encapsulation that starts every sealed upload.
	encLen = 1120
	// tagLen is ChaCha20-Poly1305's tag; nothing shorter than encLen+tagLen
	// can be a sealed message.
	tagLen = 16
)

// lastAnswerGrace keeps the session open after the last allowed upload, so
// the phone can still see the TV's answer. A variable for tests.
var lastAnswerGrace = 2 * time.Minute

// Events is implemented by the Android app. All methods are called from
// server goroutines and must not throw.
type Events interface {
	// Offer hands a validated config to the app for confirmation on the TV.
	// summaryJSON never contains keys. Return false if the app is busy
	// (a previous confirmation is still open); the phone then gets HTTP 409.
	// The app reports the decision with Receiver.Answer.
	Offer(country, summaryJSON, confText, fromIP string) bool
	// Opened tells the app that a phone opened the page (once per phone
	// address), so the TV can say the phone is connected.
	Opened(fromIP string)
	// Countries returns the country codes already on the TV, comma-separated,
	// with a "+" after one that has all the spares it can hold ("UK,NZ+"), so
	// the phone page can say what the TV will offer for a file.
	Countries() string
	// Log reports a line for the in-app log. Never contains config text.
	Log(line string)
	// Stopped is called once when the server stops, with the reason.
	Stopped(reason string)
	// BackupRequested (backup sessions) asks the TV to allow a backup for
	// the phone at fromIP, which shows code (CompareCode). Return false if
	// busy. On Allow the app calls Receiver.SealBackup; on Don't, Answer
	// with StateDeclined.
	BackupRequested(code, fromIP string) bool
	// RestoreOffered (backup sessions) hands a decrypted, checked backup
	// (payloadJSON, a Backup) to the app for Restore on the TV, with its
	// summary (BackupSummary, no keys). Return false if busy. The app
	// reports the outcome with Receiver.Answer.
	RestoreOffered(summaryJSON, payloadJSON, fromIP string) bool
}

// Answer states, reported by the app with Receiver.Answer and shown on the
// phone through the status address.
const (
	StateWaiting  = "waiting"
	StateImported = "imported"
	StateDeclined = "declined"
	StateFailed   = "failed"
)

type answer struct{ state, msg string }

// Receiver is one sending session. Create with NewReceiver, then Start once.
type Receiver struct {
	ev Events

	mu       sync.Mutex
	srv      *http.Server
	ln       net.Listener
	token    string
	host     string // "ip:port", the only accepted Host header
	uploads  int
	bad      int
	stopped  bool
	stopOnce sync.Once
	timer    *time.Timer
	priv     hpke.PrivateKey // session key; the page seals uploads to its public key
	// Offers and the TV's answers, by offer number (at most maxUploads).
	answers map[int]answer
	open    int // the offer the TV is asking about, 0 for none
	opened  map[string]bool

	// Backup sessions (backup.go).
	backup     bool
	pass       string             // the passphrase of the backup request the TV is asking about
	files      map[int]backupFile // encrypted backups, by offer number
	downloads  int
	wrong      int  // wrong restore passphrases
	decrypting bool // a restore is being decrypted
}

func NewReceiver(ev Events) *Receiver {
	return &Receiver{ev: ev, answers: map[int]answer{}, opened: map[string]bool{}, files: map[int]backupFile{}}
}

func recoverTo(err *error) {
	if p := recover(); p != nil {
		*err = fmt.Errorf("internal error: %v", p)
	}
}

// Info is returned (as JSON) by Start. URL is what the QR code holds:
// http://ip:port/<token>#h=<SHA-256 of the public key>; the part before
// "#" is the address to type. The key itself (1216 bytes) is too long for a
// QR code that a TV screen shows well, so the page carries it and checks it
// against the hash.
type Info struct {
	URL        string `json:"url"`
	ExpiresSec int    `json:"expiresSec"`
}

// Start listens on lanIP (must be a private IPv4 or IPv6 unique-local address)
// on a random port for ttlSec seconds and returns Info as JSON.
func (r *Receiver) Start(lanIP string, ttlSec int) (out string, err error) {
	defer recoverTo(&err)
	return r.start(lanIP, ttlSec, false, false)
}

// StartBackup is Start for a backup session: the phone page makes a backup
// of the TV's setup or restores one (backup.go) instead of sending a config.
func (r *Receiver) StartBackup(lanIP string, ttlSec int) (out string, err error) {
	defer recoverTo(&err)
	return r.start(lanIP, ttlSec, false, true)
}

// start: tests pass allowLoopback to listen on 127.0.0.1.
func (r *Receiver) start(lanIP string, ttlSec int, allowLoopback, backup bool) (string, error) {
	ip, err := netip.ParseAddr(lanIP)
	if err != nil || (!ip.IsPrivate() && (!allowLoopback || !ip.IsLoopback())) {
		return "", errors.New("the TV has no private home-network address (connect it to Wi-Fi or Ethernet)")
	}
	if ttlSec <= 0 || ttlSec > 15*60 {
		return "", errors.New("bad session length")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.srv != nil || r.stopped {
		return "", errors.New("already started")
	}
	r.backup = backup

	tok := make([]byte, tokenBytes)
	if _, err := rand.Read(tok); err != nil {
		return "", err
	}
	r.token = base64.RawURLEncoding.EncodeToString(tok)

	ln, err := net.Listen("tcp", netip.AddrPortFrom(ip, 0).String())
	if err != nil {
		return "", fmt.Errorf("could not open a port: %w", err)
	}
	r.host = ln.Addr().String() // "ip:port" ("[ip]:port" for IPv6)

	priv, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		_ = ln.Close() // the error that matters is err
		return "", err
	}
	r.priv = priv
	keyHash := sha256.Sum256(priv.PublicKey().Bytes())
	r.ln = &limitListener{Listener: ln, sem: make(chan struct{}, maxConns)}
	r.srv = &http.Server{
		Handler:           http.HandlerFunc(r.serve),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	srv, l := r.srv, r.ln
	go func() { _ = srv.Serve(l) }()
	r.timer = time.AfterFunc(time.Duration(ttlSec)*time.Second, func() { r.stop("Time is up.") })

	b, _ := json.Marshal(Info{
		URL:        "http://" + r.host + "/" + r.token + "#h=" + base64.RawURLEncoding.EncodeToString(keyHash[:]),
		ExpiresSec: ttlSec,
	})
	return string(b), nil
}

// Stop closes the server (idempotent).
func (r *Receiver) Stop() { r.stop("Stopped.") }

func (r *Receiver) stop(reason string) {
	r.stopOnce.Do(func() {
		r.mu.Lock()
		r.stopped = true
		srv, t := r.srv, r.timer
		r.mu.Unlock()
		if t != nil {
			t.Stop()
		}
		if srv != nil {
			// Close (not Shutdown): drop in-flight connections at once.
			_ = srv.Close()
		}
		func() {
			defer func() { _ = recover() }()
			r.ev.Stopped(reason)
		}()
	})
}

func (r *Receiver) logf(format string, a ...any) {
	defer func() { _ = recover() }()
	r.ev.Log(fmt.Sprintf(format, a...))
}

// limitListener caps concurrent connections (like x/net/netutil.LimitListener).
type limitListener struct {
	net.Listener
	sem chan struct{}
}

func (l *limitListener) Accept() (net.Conn, error) {
	l.sem <- struct{}{}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &limitConn{Conn: c, release: func() { <-l.sem }}, nil
}

type limitConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

// ---- HTTP ----

var country = regexp.MustCompile(`^[A-Z]{2}$`)

// Answer reports the TV's decision on the offer it is asking about:
// StateImported, StateDeclined or StateFailed, with msg shown on the phone
// (a sentence; never config text). The phone sees it at the status address.
func (r *Receiver) Answer(state, msg string) {
	switch state {
	case StateImported, StateDeclined, StateFailed:
	default:
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.open != 0 {
		r.answers[r.open] = answer{state, msg}
		r.open = 0
		r.pass = ""
	}
}

func setPageHeaders(h http.Header) {
	h.Set("Content-Security-Policy", csp)
	h.Set("Referrer-Policy", referrerPolicy)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
}

func (r *Receiver) render(w http.ResponseWriter, status int, d pageData) {
	d.CSS = template.CSS(pageCSS)    // #nosec G203 -- embedded file, never input
	d.JS = template.JS(pageJS)       // #nosec G203 -- embedded file, never input
	d.Crypto = template.JS(cryptoJS) // #nosec G203 -- embedded file, never input
	d.Known = r.knownCountries()
	r.mu.Lock()
	d.Backup = r.backup
	if r.priv != nil {
		d.Key = base64.RawURLEncoding.EncodeToString(r.priv.PublicKey().Bytes())
	}
	r.mu.Unlock()
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	setPageHeaders(h)
	w.WriteHeader(status)
	_ = page.Execute(w, d)
}

// reply answers the page's script (Accept: application/json) or, without
// the script, renders the page with the message.
func (r *Receiver) reply(w http.ResponseWriter, req *http.Request, status int, id int, msg string, d pageData) {
	if !wantsJSON(req) {
		r.render(w, status, d)
		return
	}
	writeJSON(w, status, struct {
		OK      bool   `json:"ok"`
		ID      int    `json:"id,omitempty"`
		Message string `json:"message,omitempty"`
	}{status < 300, id, msg})
}

// replyMsg is reply with the page showing msg (as an error unless status < 300).
func (r *Receiver) replyMsg(w http.ResponseWriter, req *http.Request, status int, id int, msg string) {
	class := "err"
	if status < 300 {
		class = "ok"
	}
	r.reply(w, req, status, id, msg, pageData{Msg: msg, Class: class, Form: true})
}

// uploadError answers a form that couldn't be read or opened.
func (r *Receiver) uploadError(w http.ResponseWriter, req *http.Request, err error, tooLarge string) {
	if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
		r.replyMsg(w, req, http.StatusRequestEntityTooLarge, 0, tooLarge)
		return
	}
	msg := "The form didn't arrive complete. Try again."
	if _, ok := errors.AsType[formError](err); ok {
		msg = err.Error()
	}
	r.replyMsg(w, req, http.StatusBadRequest, 0, msg)
}

// reserve takes the next offer number for something the TV will be asked
// about, unless the session has had enough or the TV is still asking about
// another; then it answers the phone itself and returns false.
func (r *Receiver) reserve(w http.ResponseWriter, req *http.Request) (int, bool) {
	r.mu.Lock()
	if r.uploads >= maxUploads {
		r.mu.Unlock()
		msg := "This session has received enough. Start a new one on the TV."
		r.reply(w, req, http.StatusTooManyRequests, 0, msg, pageData{Msg: msg, Class: "err"})
		return 0, false
	}
	if r.open != 0 {
		r.mu.Unlock()
		r.busy(w, req)
		return 0, false
	}
	r.uploads++
	n := r.uploads
	r.open = n
	r.answers[n] = answer{state: StateWaiting}
	r.mu.Unlock()
	return n, true
}

// release undoes reserve when the app didn't take the offer.
func (r *Receiver) release(n int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.uploads--
	delete(r.answers, n)
	if r.open == n {
		r.open = 0
		r.pass = ""
	}
}

func wantsJSON(req *http.Request) bool {
	return strings.Contains(req.Header.Get("Accept"), "application/json")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	setPageHeaders(h)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// knownCountries asks the app for the countries already on the TV and keeps
// only well-formed codes.
func (r *Receiver) knownCountries() string {
	var raw string
	func() {
		defer func() { _ = recover() }()
		raw = r.ev.Countries()
	}()
	var out []string
	for c := range strings.SplitSeq(raw, ",") {
		if c = strings.TrimSpace(c); country.MatchString(strings.TrimSuffix(c, "+")) && len(out) < 300 {
			out = append(out, c)
		}
	}
	return strings.Join(out, ",")
}

func plain(w http.ResponseWriter, status int) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.Error(w, http.StatusText(status), status)
}

// badRequest counts a request that didn't carry the token (or was otherwise
// hostile) and stops the session after maxBadRequests.
func (r *Receiver) badRequest(w http.ResponseWriter, status int) {
	r.mu.Lock()
	r.bad++
	n := r.bad
	r.mu.Unlock()
	plain(w, status)
	if n >= maxBadRequests {
		r.logf("Phone sending stopped: too many wrong requests on the network.")
		go r.stop("Stopped after too many wrong requests.")
	}
}

// sameOrigin is the CSRF check. Browsers send Origin on POST
// ("http://ip:port" from this page, whose referrer policy is
// same-origin). Sec-Fetch-Site (Fetch Metadata) is only sent to secure
// origins, so over http it is usually absent; when present it must agree.
// Origin "null" is accepted only together with Sec-Fetch-Site
// "same-origin", which a page can't fake. Clients without these headers
// (curl, old browsers) still need the token in the path, and an upload
// still has to be sealed to this session's key.
func sameOrigin(req *http.Request, host string, navigation bool) bool {
	site := req.Header.Get("Sec-Fetch-Site")
	switch site {
	case "", "same-origin":
	case "none":
		if !navigation {
			return false
		}
	default: // "same-site", "cross-site"
		return false
	}
	switch req.Header.Get("Origin") {
	case "", "http://" + host:
		return true
	case "null":
		return site == "same-origin"
	}
	return false
}

func (r *Receiver) serve(w http.ResponseWriter, req *http.Request) {
	defer func() {
		if p := recover(); p != nil {
			plain(w, http.StatusInternalServerError)
		}
	}()
	// Browsers fetch this on their own; not an attack.
	if req.URL.Path == "/favicon.ico" || req.URL.Path == "/apple-touch-icon.png" || req.URL.Path == "/apple-touch-icon-precomposed.png" {
		plain(w, http.StatusNotFound)
		return
	}
	r.mu.Lock()
	host, token, stopped, backup := r.host, r.token, r.stopped, r.backup
	r.mu.Unlock()
	if stopped {
		plain(w, http.StatusGone)
		return
	}
	// DNS rebinding / proxies: only the exact address in the QR code.
	if req.Host != host {
		r.badRequest(w, http.StatusMisdirectedRequest)
		return
	}
	got, sub, _ := strings.Cut(strings.TrimPrefix(req.URL.Path, "/"), "/")
	if subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 || (sub != "" && sub != "status" && (!backup || sub != "backup")) {
		r.badRequest(w, http.StatusNotFound)
		return
	}
	isPage := sub == "" && (req.Method == http.MethodGet || req.Method == http.MethodHead)
	// The backup download is a navigation from the page (a link).
	isDownload := sub == "backup" && req.Method == http.MethodGet
	if !sameOrigin(req, host, isPage || isDownload) {
		r.logf("Phone request refused: it came from another site (Origin %q, Sec-Fetch-Site %q).",
			truncate(req.Header.Get("Origin"), 80), truncate(req.Header.Get("Sec-Fetch-Site"), 20))
		r.badRequest(w, http.StatusForbidden)
		return
	}
	from, _, _ := net.SplitHostPort(req.RemoteAddr)
	switch {
	case sub == "status" && req.Method == http.MethodGet:
		r.status(w, req)
	case isDownload:
		r.download(w, req)
	case sub == "status" || sub == "backup":
		w.Header().Set("Allow", "GET")
		plain(w, http.StatusMethodNotAllowed)
	case isPage:
		if req.Method == http.MethodGet {
			r.noteOpened(from)
		}
		r.render(w, http.StatusOK, pageData{Form: true})
	case req.Method == http.MethodPost && backup:
		r.backupUpload(w, req, from)
	case req.Method == http.MethodPost:
		r.upload(w, req, from)
	default:
		w.Header().Set("Allow", "GET, POST")
		plain(w, http.StatusMethodNotAllowed)
	}
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// noteOpened tells the app once per phone address that the page was opened.
func (r *Receiver) noteOpened(from string) {
	r.mu.Lock()
	first := !r.opened[from] && len(r.opened) < 32
	if first {
		r.opened[from] = true
	}
	page := "Send from phone"
	if r.backup {
		page = "Back up with phone"
	}
	r.mu.Unlock()
	if !first {
		return
	}
	r.logf("Phone %s opened the %s page.", from, page)
	func() {
		defer func() { _ = recover() }()
		r.ev.Opened(from)
	}()
}

// status tells the page whether the TV has answered offer ?id=N.
func (r *Receiver) status(w http.ResponseWriter, req *http.Request) {
	id, err := strconv.Atoi(req.URL.Query().Get("id"))
	r.mu.Lock()
	a, ok := r.answers[id]
	r.mu.Unlock()
	if err != nil || !ok {
		writeJSON(w, http.StatusNotFound, struct {
			State string `json:"state"`
		}{"unknown"})
		return
	}
	writeJSON(w, http.StatusOK, struct {
		State   string `json:"state"`
		Message string `json:"message,omitempty"`
	}{a.state, a.msg})
}

// Summary is shown on the TV for confirmation. No key material.
type Summary struct {
	Country string `json:"country"`
	// Kind: "wireguard", "amneziawg", "shadowsocks", "socks5" or "hysteria2".
	Kind      string   `json:"kind"`
	Endpoints []string `json:"endpoints"`
	Addresses []string `json:"addresses"`
	// PSK: every peer has a preshared key, which keeps the tunnel's traffic
	// safe from a later quantum computer even though WireGuard's handshake
	// alone is not. It helps only if the key reached the user safely.
	PSK bool `json:"psk"`
}

// summarize checks a config or proxy link. Its errors never contain key
// text, a password or a username.
func summarize(cc, text string) (Summary, error) {
	if proxylink.Is(text) {
		l, err := proxylink.Parse(text)
		if err != nil {
			return Summary{}, formError("Not a usable proxy link: " + err.Error())
		}
		return Summary{Country: cc, Kind: l.Kind, Endpoints: []string{l.Server()}, Addresses: []string{}}, nil
	}
	cfg, err := wgconf.Parse(text)
	if err != nil {
		return Summary{}, formError("Not a usable WireGuard or AmneziaWG config: " + err.Error())
	}
	sum := Summary{Country: cc, Kind: "wireguard", PSK: cfg.AllPeersHavePSK()}
	if cfg.AmneziaWG() {
		sum.Kind = "amneziawg"
	}
	for _, p := range cfg.Peers {
		sum.Endpoints = append(sum.Endpoints, p.Endpoint)
	}
	for _, a := range cfg.Addresses {
		sum.Addresses = append(sum.Addresses, a.String())
	}
	return sum, nil
}

func (r *Receiver) upload(w http.ResponseWriter, req *http.Request, from string) {
	req.Body = http.MaxBytesReader(w, req.Body, MaxBody)
	sealed, err := readForm(req, MaxBody)
	var cc, text string
	if err == nil {
		r.mu.Lock()
		priv := r.priv
		r.mu.Unlock()
		cc, text, err = unseal(sealed, priv)
	}
	if err != nil {
		r.uploadError(w, req, err, "That file is too large for a WireGuard or AmneziaWG config or a proxy link.")
		return
	}
	sum, err := summarize(cc, text)
	if err != nil {
		msg := err.Error()
		r.reply(w, req, http.StatusUnprocessableEntity, 0, msg, pageData{Msg: msg, Class: "err", Form: true})
		return
	}
	sj, _ := json.Marshal(sum)

	// Reserve a slot first so concurrent uploads can't exceed maxUploads,
	// and register the offer before the app can answer it.
	n, ok := r.reserve(w, req)
	if !ok {
		return
	}
	accepted := false
	func() {
		defer func() { _ = recover() }()
		accepted = r.ev.Offer(cc, string(sj), text, from)
	}()
	if !accepted {
		r.release(n)
		r.busy(w, req)
		return
	}
	r.logf("Phone %s sent a config for %s; waiting for confirmation on the TV.", from, cc)
	msg := "Sent. Now choose Import on the TV. You can send another country below."
	r.reply(w, req, http.StatusAccepted, n, msg, pageData{Msg: msg, Class: "ok", Form: n < maxUploads})
	if n >= maxUploads {
		// Leave time for the phone to see the TV's answer.
		time.AfterFunc(lastAnswerGrace, func() { r.stop("Received the maximum number of configs.") })
	}
}

func (r *Receiver) busy(w http.ResponseWriter, req *http.Request) {
	msg := "The TV is still asking about the previous file. Answer it on the TV, then send again."
	r.reply(w, req, http.StatusConflict, 0, msg, pageData{Msg: msg, Class: "err", Form: true})
}

// formError is a message for the person at the phone, shown on the upload
// page as written (so it is a sentence, unlike a Go error string).
type formError string

func (e formError) Error() string { return string(e) }

// readForm reads the multipart form fully in memory (never to temp files)
// and returns the sealed upload. Plain "file", "text" or "country" fields
// (the page without its script) are refused: the config would cross the
// network readable.
func readForm(req *http.Request, maxBody int) (sealed []byte, err error) {
	mt, params, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/form-data" || params["boundary"] == "" {
		return nil, formError("Unexpected form encoding.")
	}
	mr := multipart.NewReader(req.Body, params["boundary"])
	var b64 []byte
	for parts := 0; ; parts++ {
		if parts > 8 {
			return nil, formError("Too many form fields.")
		}
		p, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(p, int64(maxBody)+1))
		_ = p.Close() // in-memory part: nothing to report
		if err != nil {
			return nil, err
		}
		if len(b) > maxBody {
			return nil, &http.MaxBytesError{Limit: int64(maxBody)}
		}
		if p.FormName() == "sealed" {
			b64 = b
		}
	}
	if len(b64) == 0 {
		return nil, formError("This page needs JavaScript to encrypt the file before sending. Turn JavaScript on in the browser and open the address again.")
	}
	sealed = make([]byte, base64.StdEncoding.DecodedLen(len(b64)))
	n, err := base64.StdEncoding.Decode(sealed, bytes.TrimSpace(b64))
	if err != nil {
		return nil, formError("The encrypted file arrived damaged. Try again.")
	}
	return sealed[:n], nil
}

// sealedPayload is what the page seals: the country and the config text.
type sealedPayload struct {
	Country string `json:"country"`
	Config  string `json:"config"`
}

// unseal opens an upload the page sealed to this session's public key.
func unseal(sealed []byte, priv hpke.PrivateKey) (cc, text string, err error) {
	plain, err := openHPKE(sealed, priv)
	if err != nil {
		return "", "", err
	}
	var p sealedPayload
	if err := json.Unmarshal(plain, &p); err != nil {
		return "", "", formError("The encrypted file arrived damaged. Try again.")
	}
	if len(p.Config) > maxConfigBytes {
		return "", "", &http.MaxBytesError{Limit: maxConfigBytes}
	}
	cc = strings.ToUpper(strings.TrimSpace(p.Country))
	if !country.MatchString(cc) {
		return "", "", formError("Choose the country this is for.")
	}
	body := strings.TrimSpace(p.Config)
	if body == "" {
		return "", "", formError("Choose the .conf file, or paste its contents or a proxy link.")
	}
	if !isText([]byte(body)) {
		return "", "", formError("That isn't a text WireGuard or AmneziaWG config or proxy link.")
	}
	return cc, body, nil
}

// openHPKE opens enc (encLen) || ciphertext, single-shot HPKE with empty
// AAD. The length is checked first so a short blob is reported as damaged,
// not as made for another session.
func openHPKE(sealed []byte, priv hpke.PrivateKey) ([]byte, error) {
	if priv == nil || len(sealed) < encLen+tagLen {
		return nil, formError("The encrypted file arrived damaged. Try again.")
	}
	plain, err := hpke.Open(priv, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte(hpkeInfo), sealed)
	if err != nil {
		return nil, formError("The TV couldn't decrypt the file: the page was made for another session. Scan the code on the TV again.")
	}
	return plain, nil
}

func isText(b []byte) bool {
	for _, c := range b {
		if c == 0 || (c < 0x20 && c != '\n' && c != '\r' && c != '\t') {
			return false
		}
	}
	return true
}
