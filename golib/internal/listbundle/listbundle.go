// Package listbundle builds and checks signed blocklist updates.
//
// A bundle is one file, made and signed on a computer (cmd/listsign) and
// sent to the TV over adb, or published for the TV to download (OwnURL). The
// TV checks it against the Ed25519 public key built into the APK. The download
// also fetches HaGeZi's lists (Sources), which get the same checks except the
// signature.
//
// Format (version 1), all text lines end in "\n":
//
//	TVROUTER-LISTS 1
//	file <name> <size> <sha256 hex>      one line per file, in body order
//	sig <base64 Ed25519 signature of every byte above this line>
//	<file bodies, concatenated, exactly <size> bytes each>
//
// The signature covers the header, and the header pins each body by size and
// SHA-256, so every byte is authenticated.
//
// A bundle may carry any of HaGeZi's three files and TV Router's own three
// lists (Names). Every list has its own version: the "# Version:" line at the
// top of the file (HaGeZi's lists and TV Router's own lists all carry one).
// HaGeZi's DoH IPv4 file has no header, so it takes the Pro list's version and
// must travel with it.
//
// Safety rules, so an update can only add to what the app does:
//   - bad signature or hash, unknown or duplicate name, a list without a
//     version, a list below its floor size, a list older than the one in
//     use, or nothing newer than what's in use: rejected, and nothing on disk
//     changes;
//   - the TV uses an updated file only while it is newer than the copy built
//     into the APK (FilePath), so a newer APK's lists win automatically;
//   - files are written to a new folder (keeping earlier updates of lists
//     this bundle doesn't carry) and swapped in by rename, so a crash
//     part-way leaves the old set in force, and written to the disk before
//     the swap, so a power cut can't leave a cut-off list.
package listbundle

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/legogit007/tv-router/golib/filter"
)

const (
	magic = "TVROUTER-LISTS 1"

	// Pro is HaGeZi's main list.
	Pro = "hagezi-pro.txt"
	// DoHIPs is HaGeZi's DoH IPv4 list; it has no version header of its own.
	DoHIPs = "hagezi-doh-ips.txt"

	// MaxBundle caps a bundle (Pro is ~5 MB today).
	MaxBundle = 32 << 20
	maxHeader = 4096
	// UpdatedDir is the folder (inside the blocklists folder) that holds
	// installed updates.
	UpdatedDir = "updated"
)

// floors are the minimum entries each file must parse to. They stop a
// truncated or emptied list from quietly weakening blocking. Counts on
// 2026-11-20: Pro 243k-253k, DoH names 3,570, DoH IPv4 1,476, tv-extras 18,
// tv-doh-ips 16, tv-ad-decision 7.
var floors = map[string]int{
	Pro:                  100_000,
	"hagezi-doh.txt":     1_000,
	DoHIPs:               200,
	"tv-extras.txt":      5,
	"tv-doh-ips.txt":     4,
	"tv-ad-decision.txt": 1,
}

// addrLists hold bare IP addresses rather than domains.
var addrLists = map[string]bool{DoHIPs: true, "tv-doh-ips.txt": true}

// Names are the files a bundle may carry, in body order.
func Names() []string {
	return []string{Pro, "hagezi-doh.txt", DoHIPs, "tv-extras.txt", "tv-doh-ips.txt", "tv-ad-decision.txt"}
}

type entry struct {
	name string
	size int64
	sum  [32]byte
}

// pairRule: the DoH IPv4 file borrows Pro's version, so the two must be
// installed together or the borrowed version would be wrong.
func pairRule(has func(string) bool) error {
	if has(Pro) != has(DoHIPs) {
		return fmt.Errorf("%s and %s must be in the same bundle", Pro, DoHIPs)
	}
	return nil
}

// Build writes a signed bundle of files (name → path) to w.
func Build(w io.Writer, priv ed25519.PrivateKey, files map[string]string) error {
	if len(files) == 0 {
		return errors.New("no files")
	}
	for n := range files {
		if !slices.Contains(Names(), n) {
			return errors.New("unknown file name " + n + " (allowed: " + strings.Join(Names(), ", ") + ")")
		}
	}
	if err := pairRule(func(n string) bool { _, ok := files[n]; return ok }); err != nil {
		return err
	}
	var hdr bytes.Buffer
	hdr.WriteString(magic + "\n")
	var order []string
	for _, n := range Names() {
		p, ok := files[n]
		if !ok {
			continue
		}
		b, err := os.ReadFile(p) // #nosec G304 -- desktop tool: files the user names on the command line
		if err != nil {
			return err
		}
		if err := checkList(n, bytes.NewReader(b)); err != nil {
			return err
		}
		if n != DoHIPs && headerVersion(bytes.NewReader(b)) == "" {
			return fmt.Errorf("%s has no \"# Version:\" line at the top", n)
		}
		sum := sha256.Sum256(b)
		fmt.Fprintf(&hdr, "file %s %d %s\n", n, len(b), hex.EncodeToString(sum[:]))
		order = append(order, p)
	}
	sig := ed25519.Sign(priv, hdr.Bytes())
	fmt.Fprintf(&hdr, "sig %s\n", base64.StdEncoding.EncodeToString(sig))
	if _, err := w.Write(hdr.Bytes()); err != nil {
		return err
	}
	for _, p := range order {
		f, err := os.Open(p) // #nosec G304 -- desktop tool: files the user names on the command line
		if err != nil {
			return err
		}
		_, err = io.Copy(w, f)
		_ = f.Close() // read-only, fully read
		if err != nil {
			return err
		}
	}
	return nil
}

// ParsePublicKey reads a base64 Ed25519 public key (the .pub file's text).
func ParsePublicKey(text string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("not an Ed25519 public key")
	}
	return ed25519.PublicKey(b), nil
}

// readHeader reads and authenticates the header.
func readHeader(br *bufio.Reader, pub ed25519.PublicKey) ([]entry, error) {
	var signed bytes.Buffer
	line := func() (string, error) {
		s, err := br.ReadString('\n')
		if err != nil {
			return "", errors.New("truncated header")
		}
		if signed.Len()+len(s) > maxHeader {
			return "", errors.New("header too long")
		}
		return s, nil
	}
	s, err := line()
	if err != nil {
		return nil, err
	}
	if s != magic+"\n" {
		return nil, errors.New("not a TV Router list bundle")
	}
	signed.WriteString(s)
	var es []entry
	seen := map[string]bool{}
	for {
		s, err := line()
		if err != nil {
			return nil, err
		}
		f := strings.Fields(s)
		if len(f) == 2 && f[0] == "sig" {
			sig, err := base64.StdEncoding.DecodeString(f[1])
			if err != nil || !ed25519.Verify(pub, signed.Bytes(), sig) {
				return nil, errors.New("signature check failed")
			}
			break
		}
		if len(f) != 4 || f[0] != "file" {
			return nil, errors.New("bad header line")
		}
		if _, ok := floors[f[1]]; !ok || seen[f[1]] {
			return nil, fmt.Errorf("file %q not allowed", f[1])
		}
		seen[f[1]] = true
		size, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil || size <= 0 || size > MaxBundle {
			return nil, errors.New("bad file size")
		}
		var e entry
		if h, err := hex.DecodeString(f[3]); err != nil || len(h) != 32 {
			return nil, errors.New("bad hash")
		} else {
			copy(e.sum[:], h)
		}
		e.name, e.size = f[1], size
		es = append(es, e)
		signed.WriteString(s)
	}
	if len(es) == 0 {
		return nil, errors.New("bundle has no files")
	}
	if err := pairRule(func(n string) bool { return seen[n] }); err != nil {
		return nil, err
	}
	return es, nil
}

// Install checks the bundle at path and, if it is valid and brings at least
// one list newer than the one in use (and none older), installs it into
// dir/updated. dir is the folder holding the APK's lists. It returns the
// lists that became newer, as "name version" lines. On any error nothing in
// dir changes.
func Install(path string, pub ed25519.PublicKey, dir string) (string, error) {
	return install(path, pub, dir, false)
}

// InstallFetched is Install for a bundle the TV downloaded from OwnURL. The
// same bundle is there every time until a newer one is published, so a list
// that isn't newer is left out rather than refused, and "" (no error) means
// nothing was newer.
func InstallFetched(path string, pub ed25519.PublicKey, dir string) (string, error) {
	return install(path, pub, dir, true)
}

func install(path string, pub ed25519.PublicKey, dir string, skipOlder bool) (string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if st.Size() > MaxBundle {
		return "", errors.New("bundle too large")
	}
	f, err := os.Open(path) // #nosec G304 -- the app's own temp file; contents are authenticated below
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }() // read-only
	br := bufio.NewReader(f)
	es, err := readHeader(br, pub)
	if err != nil {
		return "", err
	}

	staging := filepath.Join(dir, UpdatedDir+".new")
	if err := os.RemoveAll(staging); err != nil {
		return "", err
	}
	if err := os.MkdirAll(staging, 0o700); err != nil {
		return "", err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(staging) // best effort; the next Install clears it first
		}
	}()
	for _, e := range es {
		out, err := os.OpenFile(filepath.Join(staging, e.name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- allow-listed name in our own folder
		if err != nil {
			return "", err
		}
		h := sha256.New()
		n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(br, e.size))
		if err == nil {
			err = out.Sync()
		}
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return "", err
		}
		if n != e.size || !bytes.Equal(h.Sum(nil), e.sum[:]) {
			return "", fmt.Errorf("%s: contents don't match the signed hash", e.name)
		}
	}
	if _, err := br.ReadByte(); err != io.EOF {
		return "", errors.New("extra bytes after the last file")
	}
	names := make([]string, len(es))
	for i, e := range es {
		names[i] = e.name
	}
	out, err := commit(staging, dir, names, skipOlder)
	ok = err == nil && out != ""
	return out, err
}

// Sources are where HaGeZi's lists come from, in the format TV Router uses
// ("Domains (without subdomains)" and the DoH IPv4 list; checked 2026-11-20).
// jsDelivr serves HaGeZi's GitHub repository, which publishes once a day at
// 11:00 UTC (HaGeZi README, "Update Interval/Official Mirrors", read
// 2026-12-03). Used by listsign and by the TV's own downloads.
var Sources = map[string]string{
	Pro:              "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt",
	"hagezi-doh.txt": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/doh-onlydomains.txt",
	DoHIPs:           "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/ips/doh.txt",
}

// OwnURL is where the TV downloads TV Router's own lists: a signed bundle, so
// nobody but the holder of the signing key can change what it brings,
// whoever serves it.
const OwnURL = "https://raw.githubusercontent.com/legogit007/tv-router/lists/lists.tvrl"

// HaGeZi are the lists the TV downloads itself (InstallDownloaded).
func HaGeZi() []string { return []string{Pro, "hagezi-doh.txt", DoHIPs} }

// InstallDownloaded installs HaGeZi's three lists from folder src (fetched
// by the app over HTTPS, Blocking.kt) into dir's updates, with the same
// checks as a signed bundle except the signature: each must parse with at
// least its minimum entries and carry a version. A list that isn't newer
// than the one in use is left out rather than refused, and "" (no error)
// means nothing was newer. The lists in use stay as they were on any error.
func InstallDownloaded(src, dir string) (string, error) {
	staging := filepath.Join(dir, UpdatedDir+".new")
	if err := os.RemoveAll(staging); err != nil {
		return "", err
	}
	if err := os.MkdirAll(staging, 0o700); err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(staging) }() // gone after a commit; else best effort
	for _, n := range HaGeZi() {
		if err := copyFile(filepath.Join(src, n), filepath.Join(staging, n)); err != nil {
			return "", fmt.Errorf("%s: %w", n, err)
		}
		// Downloads carry no signature, and an update is used for as long
		// as its version is above the APK's: a copy dated in the future
		// would outrank every later list, downloaded or built in. HaGeZi's
		// version is the list's UTC time, YYYY.MMDD.HHMM.n (its header's
		// "Last modified" line says the same time).
		if n == DoHIPs {
			continue // takes Pro's version
		}
		v := FileVersion(staging, n)
		at, ok := versionTime(v)
		if !ok {
			return "", fmt.Errorf("%s: version %q is not a date", n, v)
		}
		if at.After(now().Add(maxAhead)) {
			return "", fmt.Errorf("%s: version %s is dated in the future", n, v)
		}
	}
	return commit(staging, dir, HaGeZi(), true)
}

// maxAhead is how far past the TV's clock a downloaded list's version may
// be dated: room for time zones and a TV clock a little behind.
const maxAhead = 36 * time.Hour

// now is the clock InstallDownloaded checks versions against (tests set it).
var now = time.Now

// versionTime reads the date and UTC time at the front of a version such
// as "2026.1118.1537.32" (YYYY.MMDD.HHMM.n).
func versionTime(v string) (time.Time, bool) {
	p := strings.Split(v, ".")
	if len(p) < 3 || len(p[0]) != 4 || len(p[1]) != 4 || len(p[2]) != 4 {
		return time.Time{}, false
	}
	t, err := time.Parse("2006.0102.1504", p[0]+"."+p[1]+"."+p[2])
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// commit checks the lists names in staging and, if any is newer than the
// one in use, makes staging the updates folder. skipOlder: leave out lists
// that aren't newer instead of refusing an older one (downloads).
func commit(staging, dir string, names []string, skipOlder bool) (string, error) {
	var newer, stale []string
	for _, name := range names {
		g, err := os.Open(filepath.Join(staging, name)) // #nosec G304 -- allow-listed name in our own folder
		if err != nil {
			return "", err
		}
		err = checkList(name, g)
		_ = g.Close() // read-only, fully read
		if err != nil {
			return "", err
		}
		v := FileVersion(staging, name)
		if v == "" {
			return "", fmt.Errorf("%s has no version", name)
		}
		use := InUseVersion(dir, name)
		switch c := CompareVersions(v, use); {
		case c > 0:
			newer = append(newer, name+" "+v)
		case skipOlder:
			stale = append(stale, name)
		case c < 0:
			return "", fmt.Errorf("%s %s is older than %s, which is in use", name, v, use)
		}
	}
	if len(newer) == 0 {
		if skipOlder {
			return "", nil
		}
		return "", errors.New("nothing in it is newer than the lists in use")
	}
	// Versions are decided above, before anything is removed: the DoH IPv4
	// file borrows Pro's version from the same folder.
	for _, name := range stale {
		if err := os.Remove(filepath.Join(staging, name)); err != nil {
			return "", err
		}
	}

	// Keep earlier updates of lists this bundle doesn't carry.
	cur := filepath.Join(dir, UpdatedDir)
	for _, n := range Names() {
		if _, err := os.Stat(filepath.Join(staging, n)); err == nil {
			continue
		}
		if err := copyFile(filepath.Join(cur, n), filepath.Join(staging, n)); err != nil && !os.IsNotExist(err) {
			return "", err
		}
	}

	syncDir(staging)

	old := filepath.Join(dir, UpdatedDir+".old")
	_ = os.RemoveAll(old)
	if _, err := os.Stat(cur); err == nil {
		if err := os.Rename(cur, old); err != nil {
			return "", err
		}
	}
	if err := os.Rename(staging, cur); err != nil {
		_ = os.Rename(old, cur) // put the previous set back
		return "", err
	}
	syncDir(dir)
	_ = os.RemoveAll(old)
	return strings.Join(newer, "\n"), nil
}

// syncDir writes a folder's names to the disk. Best effort: without it the
// files are still whole, only when they appear is left to the system.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil { // #nosec G304 -- our own folder
		_ = d.Sync()
		_ = d.Close()
	}
}

func copyFile(src, dst string) error {
	in, err := os.Open(src) // #nosec G304 -- allow-listed name in our own folder
	if err != nil {
		return err
	}
	// read-only source
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- allow-listed name in our own folder
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return err
}

// FileVersion is the version of list name inside folder d: its "# Version:"
// line, or for HaGeZi's DoH IPv4 file (no header) the Pro list's version in
// the same folder. "" if the file is missing or has none.
func FileVersion(d, name string) string {
	if _, err := os.Stat(filepath.Join(d, name)); err != nil {
		return ""
	}
	if name == DoHIPs {
		return Version(filepath.Join(d, Pro))
	}
	return Version(filepath.Join(d, name))
}

// FilePath returns the copy of list name the app should load: the update in
// dir/updated when it is newer than the APK's copy in dir, else the APK's.
func FilePath(dir, name string) string {
	upd := filepath.Join(dir, UpdatedDir)
	if CompareVersions(FileVersion(upd, name), FileVersion(dir, name)) > 0 {
		return filepath.Join(upd, name)
	}
	return filepath.Join(dir, name)
}

// InUseVersion is the version of the copy FilePath picks.
func InUseVersion(dir, name string) string {
	return FileVersion(filepath.Dir(FilePath(dir, name)), name)
}

// checkList parses a list and applies its floor.
func checkList(name string, r io.Reader) error {
	floor, ok := floors[name]
	if !ok {
		return fmt.Errorf("file %q not allowed", name)
	}
	var n int
	if addrLists[name] {
		_, addrs, kept, _, err := filter.ParseListAddrsReader(r)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		n = len(addrs) + kept
	} else {
		_, kept, _, err := filter.ParseListReader(r)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		n = kept
	}
	if n < floor {
		return fmt.Errorf("%s has %d entries, fewer than the %d minimum", name, n, floor)
	}
	return nil
}

// Version returns the "# Version:" header value of a list file, or "".
func Version(path string) string {
	f, err := os.Open(path) // #nosec G304 -- paths of the app's own list files
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }() // read-only
	return headerVersion(f)
}

// headerVersion reads the "# Version:" value from the first 40 lines.
func headerVersion(r io.Reader) string {
	sc := bufio.NewScanner(io.LimitReader(r, 16<<10))
	for i := 0; i < 40 && sc.Scan(); i++ {
		if v, ok := strings.CutPrefix(sc.Text(), "# Version:"); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// CompareVersions compares versions such as "2026.1118.1537.32" part by part
// as numbers. A malformed or empty version is the lowest.
func CompareVersions(a, b string) int {
	pa, oka := parseVersion(a)
	pb, okb := parseVersion(b)
	switch {
	case !oka && !okb:
		return 0
	case !oka:
		return -1
	case !okb:
		return 1
	}
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int64
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

func parseVersion(v string) ([]int64, bool) {
	if v == "" {
		return nil, false
	}
	parts := strings.Split(v, ".")
	if len(parts) > 8 {
		return nil, false
	}
	out := make([]int64, len(parts))
	for i, p := range parts {
		n, err := strconv.ParseInt(p, 10, 64)
		if err != nil || n < 0 {
			return nil, false
		}
		out[i] = n
	}
	return out, true
}
