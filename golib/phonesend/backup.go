package phonesend

// Back up and restore through the phone (docs/send-from-phone.md, "Backup
// and restore"). The TV encrypts the backup itself, with age's passphrase
// (scrypt) recipient (age-encryption.org/v1, filippo.io/age), so the file the
// phone downloads can only be opened with the passphrase: by TV Router, or
// with the age tool on a computer. The passphrase is typed on the phone and
// reaches the TV sealed to the session key, like a config upload.

import (
	"bytes"
	"crypto/hpke"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"filippo.io/age"
	"filippo.io/age/armor"

	"github.com/legogit007/tv-router/golib/internal/proxylink"
	"github.com/legogit007/tv-router/golib/internal/wgconf"
)

const (
	// MaxBackupBody: a sealed restore upload (base64 of a backup file of at
	// most maxBackupFile bytes, plus the passphrase and the HPKE enc and tag).
	MaxBackupBody = 3 << 20
	// maxBackupFile fits any backup of at most maxBackupPlain, also armoured
	// (age -a: base64 adds a third, plus line ends and the header).
	maxBackupFile = 3 << 19
	// maxBackupPlain bounds the decrypted backup (a real one is a few KB).
	maxBackupPlain = 1 << 20

	// scryptLogN: age's default work factor (2^18, scrypt.go in
	// filippo.io/age v1.4.0), above OWASP's minimum for scrypt (2^17,
	// Password Storage Cheat Sheet). Measured on a Google TV Streamer
	// (32-bit ARM): 3.5 s. Restores accept no more than this, which also
	// bounds the memory a file can make the TV use (128 * 2^18 * 8 = 256 MiB).
	defaultScryptLogN = 18

	// Passphrase length in characters (Unicode code points): at least 15, as
	// NIST SP 800-63B-4 requires for a password that is the only protection;
	// the upper bound only stops absurd input (NIST: allow at least 64).
	minPassphrase = 15
	maxPassphrase = 1024

	// maxWrongPassphrases ends the session: guessing the passphrase through
	// the TV is far slower than offline, but there's no reason to allow it.
	maxWrongPassphrases = 5
	maxDownloads        = 5

	// BackupFormat and BackupVersion identify the decrypted JSON.
	BackupFormat  = "tv-router-backup"
	BackupVersion = 1
	maxSpares     = 4 // golib/tvroute.MaxSpares
	maxLevel      = 2 // Blocking.Level in the app: 0 off, 1 trackers, 2 ads
)

// scryptLogN is defaultScryptLogN; tests lower it so they run quickly.
var scryptLogN = defaultScryptLogN

// StateReady: the backup the phone asked for is encrypted and can be
// downloaded (status address), after Allow on the TV.
const StateReady = "ready"

// Backup is the decrypted backup: everything needed to set TV Router up
// again. Made by the app (Kotlin, Backup.kt) and checked here before the
// app is offered a restore.
type Backup struct {
	Format    string              `json:"format"`
	Version   int                 `json:"version"`
	Created   string              `json:"created"`
	AppVer    string              `json:"appVersion"`
	Countries map[string][]string `json:"countries"` // main config first, then spares
	Apps      []string            `json:"apps"`
	Routes    map[string]string   `json:"routes"`
	Settings  map[string]bool     `json:"settings"`
	Levels    map[string]int      `json:"blockLevels"`
	Home      map[string]int      `json:"homeLevels"`
	Allowed   []string            `json:"allowed"`
	Blocked   []string            `json:"blocked,omitempty"` // left out while empty, so that an older TV Router can restore it
}

// BackupSummary is shown on the TV before a restore. No key material.
type BackupSummary struct {
	Created   string         `json:"created"`
	AppVer    string         `json:"appVersion"`
	Countries map[string]int `json:"countries"` // configs per country
	SOCKS5    []string       `json:"socks5"`    // countries with a SOCKS5 link, in order
	Apps      int            `json:"apps"`
	Routes    int            `json:"routes"`
	Allowed   int            `json:"allowed"`
}

// backupFields are Backup's JSON names, exactly.
var backupFields = map[string]bool{
	"format": true, "version": true, "created": true, "appVersion": true, "countries": true, "apps": true,
	"routes": true, "settings": true, "blockLevels": true, "homeLevels": true, "allowed": true,
	"blocked": true,
}

// Settings a backup may carry (Backup.kt writes the same names).
var backupSettings = map[string]bool{
	"blocking": true, "findTrackers": true, "listAutoUpdate": true, "adJump": true,
	"strictLocation": true, "localDevices": true, "showAllApps": true, "updateDaily": true,
	"locationCheck": true, "exitLog": true,
}

var (
	pkgName  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`)
	siteName = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_]([a-z0-9_-]{0,62}))*$`)
)

// CheckBackup parses and checks a decrypted backup and returns its summary
// as JSON. Every config is checked by the same parser as the other imports;
// errors never contain key text.
func CheckBackup(payload string) (string, error) {
	_, sum, err := checkBackup([]byte(payload))
	if err != nil {
		return "", err
	}
	b, _ := json.Marshal(sum)
	return string(b), nil
}

func checkBackup(payload []byte) (*Backup, *BackupSummary, error) {
	// Go matches field names regardless of case, but the app reads only the
	// exact names: refuse any other spelling, so both read the same fields.
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(payload, &keys); err != nil {
		return nil, nil, formError("This isn't a TV Router backup.")
	}
	for k := range keys {
		if !backupFields[k] {
			return nil, nil, formError("This isn't a TV Router backup.")
		}
	}
	var b Backup
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return nil, nil, formError("This isn't a TV Router backup.")
	}
	if b.Format != BackupFormat {
		return nil, nil, formError("This isn't a TV Router backup.")
	}
	if b.Version != BackupVersion {
		return nil, nil, formError("This backup was made by a newer TV Router. Update TV Router on the TV first.")
	}
	if len(b.Countries) == 0 || len(b.Countries) > 300 || len(b.Apps) > 500 || len(b.Routes) > 500 ||
		len(b.Allowed) > 5000 || len(b.Blocked) > 5000 || len(b.Levels) > 1000 || len(b.Home) > 1000 || len(b.Created) > 40 || len(b.AppVer) > 40 {
		return nil, nil, formError("This backup has nothing to restore, or more than TV Router keeps.")
	}
	sum := &BackupSummary{Created: b.Created, AppVer: b.AppVer, Countries: map[string]int{}, SOCKS5: []string{}}
	for cc, confs := range b.Countries {
		if !country.MatchString(cc) {
			return nil, nil, formError("The backup has an unknown country code.")
		}
		if len(confs) == 0 || len(confs) > 1+maxSpares {
			return nil, nil, formError(fmt.Sprintf("The backup has a wrong number of configs for %s.", cc))
		}
		for _, c := range confs {
			if len(c) > maxConfigBytes || !isText([]byte(c)) {
				return nil, nil, formError(fmt.Sprintf("A %s config in the backup isn't a text WireGuard or AmneziaWG config or proxy link.", cc))
			}
			if proxylink.Is(c) {
				l, err := proxylink.Parse(c)
				if err != nil {
					return nil, nil, formError(fmt.Sprintf("A %s proxy link in the backup isn't usable: %v", cc, err))
				}
				if l.Kind == proxylink.SOCKS5 && !slices.Contains(sum.SOCKS5, cc) {
					sum.SOCKS5 = append(sum.SOCKS5, cc)
				}
				continue
			}
			if _, err := wgconf.ParseStored(c); err != nil {
				return nil, nil, formError(fmt.Sprintf("A %s config in the backup isn't usable: %v", cc, err))
			}
		}
		sum.Countries[cc] = len(confs)
	}
	slices.Sort(sum.SOCKS5)
	for _, p := range b.Apps {
		if len(p) > 255 || !pkgName.MatchString(p) {
			return nil, nil, formError("The backup has an app name TV Router doesn't accept.")
		}
	}
	for p, cc := range b.Routes {
		if len(p) > 255 || !pkgName.MatchString(p) || len(b.Countries[cc]) == 0 {
			return nil, nil, formError("The backup has an app route TV Router doesn't accept.")
		}
	}
	for k := range b.Settings {
		if !backupSettings[k] {
			return nil, nil, formError("The backup has a setting this TV Router doesn't know. Update TV Router on the TV first.")
		}
	}
	for _, m := range []map[string]int{b.Levels, b.Home} {
		for p, l := range m {
			if len(p) > 255 || !pkgName.MatchString(p) || l < 0 || l > maxLevel {
				return nil, nil, formError("The backup has a blocking level TV Router doesn't accept.")
			}
		}
	}
	for _, s := range slices.Concat(b.Allowed, b.Blocked) {
		if len(s) > 253 || !siteName.MatchString(s) {
			return nil, nil, formError("The backup has a site name TV Router doesn't accept.")
		}
	}
	sum.Apps, sum.Routes, sum.Allowed = len(b.Apps), len(b.Routes), len(b.Allowed)
	return &b, sum, nil
}

// backupRequest is what the backup page seals: make a backup, or restore one.
type backupRequest struct {
	Action     string `json:"action"` // "backup" or "restore"
	Passphrase string `json:"passphrase"`
	File       string `json:"file,omitempty"` // restore: the backup file, base64
}

// CompareCode is the code the TV and the phone both show for a backup
// request: from SHA-512 of the upload's HPKE encapsulation (enc, the first
// encLen bytes of the sealed upload), which is fresh for every upload, so a
// request sent from another device shows a different code. page.js computes
// the same.
func CompareCode(enc []byte) string {
	h := sha512.Sum512(enc)
	n := binary.BigEndian.Uint32(h[:4]) % 1000000
	s := fmt.Sprintf("%06d", n)
	return s[:3] + " " + s[3:]
}

func checkPassphrase(p string) error {
	if !utf8.ValidString(p) {
		return formError("The passphrase has characters the TV can't read.")
	}
	n := utf8.RuneCountInString(p)
	if n < minPassphrase {
		return formError(fmt.Sprintf("Use a passphrase of at least %d characters.", minPassphrase))
	}
	if n > maxPassphrase || strings.TrimSpace(p) == "" {
		return formError("That passphrase can't be used.")
	}
	return nil
}

// openBackupRequest unseals a backup page upload; enc is its HPKE
// encapsulation, for CompareCode.
func openBackupRequest(sealed []byte, priv hpke.PrivateKey) (req backupRequest, enc []byte, err error) {
	plain, err := openHPKE(sealed, priv)
	if err != nil {
		return req, nil, err
	}
	if err := json.Unmarshal(plain, &req); err != nil {
		return req, nil, formError("The request arrived damaged. Try again.")
	}
	return req, sealed[:encLen], nil
}

// backupUpload handles the backup page's POST: a backup request (offered to
// the app for Allow on the TV) or a restore (decrypted here, checked, then
// offered to the app for Restore on the TV).
func (r *Receiver) backupUpload(w http.ResponseWriter, req *http.Request, from string) {
	req.Body = http.MaxBytesReader(w, req.Body, MaxBackupBody)
	sealed, err := readForm(req, MaxBackupBody)
	var br backupRequest
	var enc []byte
	if err == nil {
		r.mu.Lock()
		priv := r.priv
		r.mu.Unlock()
		br, enc, err = openBackupRequest(sealed, priv)
	}
	if err != nil {
		r.uploadError(w, req, err, "That backup file is too large.")
		return
	}
	switch br.Action {
	case "backup":
		r.backupRequested(w, req, br, enc, from)
	case "restore":
		r.restore(w, req, br, from)
	default:
		r.replyMsg(w, req, http.StatusBadRequest, 0, "The request arrived damaged. Try again.")
	}
}

func (r *Receiver) backupRequested(w http.ResponseWriter, req *http.Request, br backupRequest, enc []byte, from string) {
	if err := checkPassphrase(br.Passphrase); err != nil {
		r.replyMsg(w, req, http.StatusUnprocessableEntity, 0, err.Error())
		return
	}
	code := CompareCode(enc)
	n, ok := r.reserve(w, req)
	if !ok {
		return
	}
	r.mu.Lock()
	r.pass = br.Passphrase
	r.mu.Unlock()
	accepted := false
	func() {
		defer func() { _ = recover() }()
		accepted = r.ev.BackupRequested(code, from)
	}()
	if !accepted {
		r.release(n)
		r.busy(w, req)
		return
	}
	r.logf("Phone %s asked for a backup; waiting for Allow on the TV.", from)
	writeJSON(w, http.StatusAccepted, struct {
		OK   bool   `json:"ok"`
		ID   int    `json:"id"`
		Code string `json:"code"`
	}{true, n, code})
}

// SealBackup encrypts payloadJSON (a Backup, made by the app after Allow on
// the TV) with the passphrase from the phone's request, so the phone can
// download it. Slow (scrypt): call it off the main thread. The passphrase
// is forgotten afterwards either way.
func (r *Receiver) SealBackup(payloadJSON string) (err error) {
	defer recoverTo(&err)
	r.mu.Lock()
	n, pass := r.open, r.pass
	r.pass = ""
	r.mu.Unlock()
	if n == 0 || pass == "" {
		return errors.New("no backup was asked for")
	}
	file, err := sealBackup([]byte(payloadJSON), pass)
	var made struct {
		Created string `json:"created"`
	}
	if err == nil {
		err = json.Unmarshal([]byte(payloadJSON), &made)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.open != n {
		return errors.New("the request was answered already")
	}
	r.open = 0
	if err != nil {
		r.answers[n] = answer{StateFailed, "The TV couldn't make the backup."}
		return err
	}
	r.files[n] = backupFile{backupName(made.Created), file}
	r.answers[n] = answer{StateReady, ""}
	return nil
}

// backupFile is an encrypted backup and the name the phone saves it under.
type backupFile struct {
	name string
	data []byte
}

// backupName names a backup after the day in its own time stamp, which the
// app writes in the TV's time zone: Go has no local time zone on Android.
func backupName(created string) string {
	t, err := time.Parse(time.RFC3339, created)
	if err != nil {
		return "tv-router-backup.age"
	}
	return "tv-router-backup-" + t.Format(time.DateOnly) + ".age"
}

func sealBackup(payload []byte, pass string) ([]byte, error) {
	// Only what the TV can restore: the same checks and limits.
	if len(payload) > maxBackupPlain {
		return nil, formError("This backup has nothing to restore, or more than TV Router keeps.")
	}
	if _, _, err := checkBackup(payload); err != nil {
		return nil, err
	}
	rcp, err := age.NewScryptRecipient(pass)
	if err != nil {
		return nil, err
	}
	rcp.SetWorkFactor(scryptLogN)
	var out bytes.Buffer
	w, err := age.Encrypt(&out, rcp)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(payload); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	if out.Len() > maxBackupFile {
		return nil, formError("This backup has nothing to restore, or more than TV Router keeps.")
	}
	return out.Bytes(), nil
}

// openBackup decrypts a backup file (binary or ASCII-armored age) with pass.
func openBackup(file []byte, pass string) ([]byte, error) {
	id, err := age.NewScryptIdentity(pass)
	if err != nil {
		return nil, err
	}
	id.SetMaxWorkFactor(scryptLogN)
	var src io.Reader = bytes.NewReader(file)
	if bytes.HasPrefix(bytes.TrimSpace(file), []byte(armor.Header)) {
		src = armor.NewReader(bytes.NewReader(bytes.TrimSpace(file)))
	}
	rd, err := age.Decrypt(src, id)
	if err != nil {
		return nil, err
	}
	plain, err := io.ReadAll(io.LimitReader(rd, maxBackupPlain+1))
	if err != nil {
		return nil, err
	}
	if len(plain) > maxBackupPlain {
		return nil, formError("This backup is larger than TV Router makes.")
	}
	return plain, nil
}

func (r *Receiver) restore(w http.ResponseWriter, req *http.Request, br backupRequest, from string) {
	file, err := base64.StdEncoding.DecodeString(br.File)
	if err != nil || len(file) == 0 {
		r.replyMsg(w, req, http.StatusBadRequest, 0, "Choose the backup file.")
		return
	}
	if len(file) > maxBackupFile {
		r.replyMsg(w, req, http.StatusRequestEntityTooLarge, 0, "That file is too large to be a TV Router backup.")
		return
	}
	if br.Passphrase == "" || len(br.Passphrase) > 4*maxPassphrase {
		r.replyMsg(w, req, http.StatusUnprocessableEntity, 0, "Type the backup's passphrase.")
		return
	}
	// One decryption at a time: each needs 256 MiB for scrypt.
	r.mu.Lock()
	if r.decrypting || r.open != 0 {
		r.mu.Unlock()
		r.busy(w, req)
		return
	}
	r.decrypting = true
	r.mu.Unlock()
	plain, err := openBackup(file, br.Passphrase)
	r.mu.Lock()
	r.decrypting = false
	r.mu.Unlock()
	if err != nil {
		if _, ok := errors.AsType[*age.NoIdentityMatchError](err); ok {
			r.mu.Lock()
			r.wrong++
			stop := r.wrong >= maxWrongPassphrases
			r.mu.Unlock()
			msg := "Wrong passphrase, or this file isn't a TV Router backup."
			if stop {
				msg = "Wrong passphrase again. The TV stopped this session; open Back up with phone on the TV to try again."
				r.logf("Phone restore stopped: too many wrong passphrases.")
				// After this answer has reached the phone.
				time.AfterFunc(time.Second, func() { r.stop("Stopped after too many wrong passphrases.") })
			}
			r.replyMsg(w, req, http.StatusUnprocessableEntity, 0, msg)
			return
		}
		msg := "This file isn't a TV Router backup, or it's damaged."
		if _, ok := errors.AsType[formError](err); ok {
			msg = err.Error()
		}
		r.replyMsg(w, req, http.StatusUnprocessableEntity, 0, msg)
		return
	}
	_, sum, err := checkBackup(plain)
	if err != nil {
		r.replyMsg(w, req, http.StatusUnprocessableEntity, 0, err.Error())
		return
	}
	sj, _ := json.Marshal(sum)
	n, ok := r.reserve(w, req)
	if !ok {
		return
	}
	accepted := false
	func() {
		defer func() { _ = recover() }()
		accepted = r.ev.RestoreOffered(string(sj), string(plain), from)
	}()
	if !accepted {
		r.release(n)
		r.busy(w, req)
		return
	}
	r.logf("Phone %s sent a backup (%s); waiting for Restore on the TV.", from, strings.Join(summaryCountries(sum), ", "))
	r.replyMsg(w, req, http.StatusAccepted, n, "Sent. Now choose Restore on the TV.")
}

// download serves a backup made for offer ?id=N (Allow on the TV, then
// SealBackup): only the encrypted file crosses the network.
func (r *Receiver) download(w http.ResponseWriter, req *http.Request) {
	id, err := strconv.Atoi(req.URL.Query().Get("id"))
	r.mu.Lock()
	file, ok := r.files[id]
	if ok && err == nil && r.downloads < maxDownloads {
		r.downloads++
	} else {
		ok = false
	}
	r.mu.Unlock()
	if !ok {
		plain(w, http.StatusNotFound)
		return
	}
	h := w.Header()
	setPageHeaders(h)
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", `attachment; filename="`+file.name+`"`)
	h.Set("Content-Length", strconv.Itoa(len(file.data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(file.data)
	r.logf("The phone downloaded the encrypted backup.")
}

// summaryCountries lists a summary's countries in order, for logs and tests.
func summaryCountries(s *BackupSummary) []string {
	out := make([]string, 0, len(s.Countries))
	for cc := range s.Countries {
		out = append(out, cc)
	}
	sort.Strings(out)
	return out
}
