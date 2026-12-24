package listbundle

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// lowFloors makes small test lists acceptable for the duration of a test.
func lowFloors(t testing.TB) {
	old := floors
	floors = map[string]int{}
	for n := range old {
		floors[n] = 1
	}
	t.Cleanup(func() { floors = old })
}

func domains(version string, n int) string {
	var b strings.Builder
	if version != "" {
		fmt.Fprintf(&b, "# Version: %s\n", version)
	}
	b.WriteString("# Title: test\n")
	for i := range n {
		fmt.Fprintf(&b, "ad%d.example\n", i)
	}
	return b.String()
}

func content(name, version string) string {
	switch name {
	case DoHIPs:
		return "192.0.2.1\n" // HaGeZi's file: no header
	case "tv-doh-ips.txt":
		return "# Version: " + version + "\n2001:db8::1\n"
	default:
		return domains(version, 5)
	}
}

// writeSet writes lists into d: version per name ("" = file absent).
func writeSet(t *testing.T, d string, versions map[string]string) map[string]string {
	t.Helper()
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	paths := map[string]string{}
	for n, v := range versions {
		p := filepath.Join(d, n)
		if err := os.WriteFile(p, []byte(content(n, v)), 0o600); err != nil {
			t.Fatal(err)
		}
		paths[n] = p
	}
	return paths
}

const (
	apkHaGeZi = "2026.1118.1537.32"
	apkOwn    = "2026.1120.0000.1"
)

// apkSet is what the APK ships: every list, at today's versions.
func apkSet() map[string]string {
	m := map[string]string{}
	for _, n := range Names() {
		m[n] = apkOwn
		if strings.HasPrefix(n, "hagezi-") {
			m[n] = apkHaGeZi
		}
	}
	return m
}

type fx struct {
	dir  string // the app's blocklists folder (APK copies)
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newFx(t *testing.T) *fx {
	t.Helper()
	lowFloors(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fx{dir: t.TempDir(), pub: pub, priv: priv}
	writeSet(t, f.dir, apkSet())
	return f
}

func (f *fx) bundle(t *testing.T, versions map[string]string) []byte {
	t.Helper()
	files := writeSet(t, t.TempDir(), versions)
	var b bytes.Buffer
	if err := Build(&b, f.priv, files); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func (f *fx) install(t *testing.T, data []byte) (string, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "lists.tvrl")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return Install(p, f.pub, f.dir)
}

func (f *fx) inUse(t *testing.T) map[string]string {
	t.Helper()
	m := map[string]string{}
	for _, n := range Names() {
		m[n] = InUseVersion(f.dir, n)
	}
	return m
}

const newHaGeZi = "2026.1119.2334.18"

func hagezi(v string) map[string]string {
	return map[string]string{Pro: v, "hagezi-doh.txt": v, DoHIPs: v}
}

func TestHaGeZiUpdate(t *testing.T) {
	f := newFx(t)
	got, err := f.install(t, f.bundle(t, hagezi(newHaGeZi)))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, Pro+" "+newHaGeZi) {
		t.Fatalf("summary %q", got)
	}
	use := f.inUse(t)
	for _, n := range []string{Pro, "hagezi-doh.txt", DoHIPs} {
		if use[n] != newHaGeZi || FilePath(f.dir, n) != filepath.Join(f.dir, UpdatedDir, n) {
			t.Errorf("%s: in use %s at %s", n, use[n], FilePath(f.dir, n))
		}
	}
	if use["tv-extras.txt"] != apkOwn || FilePath(f.dir, "tv-extras.txt") != filepath.Join(f.dir, "tv-extras.txt") {
		t.Error("own list should still come from the APK")
	}
	for _, d := range []string{UpdatedDir + ".new", UpdatedDir + ".old"} {
		if _, err := os.Stat(filepath.Join(f.dir, d)); !os.IsNotExist(err) {
			t.Fatalf("%s left behind", d)
		}
	}
}

// TV Router's own lists update on their own, and an earlier HaGeZi update
// is kept.
func TestOwnListUpdateKeepsEarlierUpdate(t *testing.T) {
	f := newFx(t)
	if _, err := f.install(t, f.bundle(t, hagezi(newHaGeZi))); err != nil {
		t.Fatal(err)
	}
	got, err := f.install(t, f.bundle(t, map[string]string{"tv-extras.txt": "2026.1121.0900.1", "tv-ad-decision.txt": "2026.1121.0900.1"}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "tv-extras.txt 2026.1121.0900.1") || strings.Contains(got, Pro) {
		t.Fatalf("summary %q", got)
	}
	use := f.inUse(t)
	want := map[string]string{
		Pro: newHaGeZi, "hagezi-doh.txt": newHaGeZi, DoHIPs: newHaGeZi,
		"tv-extras.txt": "2026.1121.0900.1", "tv-ad-decision.txt": "2026.1121.0900.1",
		"tv-doh-ips.txt": apkOwn,
	}
	for n, v := range want {
		if use[n] != v {
			t.Errorf("%s in use %q, want %q", n, use[n], v)
		}
	}
}

// A mixed bundle: same HaGeZi as in use plus a newer own list is fine.
func TestMixedBundleSameAndNewer(t *testing.T) {
	f := newFx(t)
	v := hagezi(apkHaGeZi)
	v["tv-doh-ips.txt"] = "2026.1121.0000.1"
	got, err := f.install(t, f.bundle(t, v))
	if err != nil {
		t.Fatal(err)
	}
	if got != "tv-doh-ips.txt 2026.1121.0000.1" {
		t.Fatalf("summary %q", got)
	}
}

// A newer APK's built-in lists win over an older installed update.
func TestNewerAPKWins(t *testing.T) {
	f := newFx(t)
	if _, err := f.install(t, f.bundle(t, map[string]string{"tv-extras.txt": "2026.1121.0000.1"})); err != nil {
		t.Fatal(err)
	}
	writeSet(t, f.dir, map[string]string{"tv-extras.txt": "2026.1201.0000.1"}) // APK update
	if FilePath(f.dir, "tv-extras.txt") != filepath.Join(f.dir, "tv-extras.txt") {
		t.Fatal("older update chosen over newer APK list")
	}
}

// Every rejection must leave what's installed untouched.
func TestRejectionsKeepPreviousSet(t *testing.T) {
	f := newFx(t)
	if _, err := f.install(t, f.bundle(t, hagezi(newHaGeZi))); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(f.dir, UpdatedDir, Pro))
	newer := f.bundle(t, hagezi("2026.1121.1000.1"))

	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	other := &fx{priv: otherPriv}

	flip := func(b []byte, i int) []byte {
		c := bytes.Clone(b)
		c[i] ^= 1
		return c
	}
	hdrEnd := bytes.Index(newer, []byte("\nsig "))
	cases := map[string][]byte{
		"body byte changed":       flip(newer, len(newer)-3),
		"header byte changed":     flip(newer, hdrEnd-2),
		"signed by other key":     other.bundle(t, hagezi("2026.1121.1000.1")),
		"truncated":               newer[:len(newer)-4],
		"extra bytes":             append(bytes.Clone(newer), 'x'),
		"not a bundle":            []byte("hello\n"),
		"empty":                   {},
		"replay (same versions)":  f.bundle(t, hagezi(newHaGeZi)),
		"older than in use":       f.bundle(t, hagezi(apkHaGeZi)),
		"one newer, one older":    f.bundle(t, map[string]string{"tv-extras.txt": "2026.1121.0000.1", "tv-ad-decision.txt": "2026.1101.0000.1"}),
		"own list same as in use": f.bundle(t, map[string]string{"tv-extras.txt": apkOwn}),
	}
	for name, b := range cases {
		if _, err := f.install(t, b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	after, _ := os.ReadFile(filepath.Join(f.dir, UpdatedDir, Pro))
	if !bytes.Equal(before, after) {
		t.Fatal("a rejected bundle changed the installed set")
	}
	if got := f.inUse(t)["tv-extras.txt"]; got != apkOwn {
		t.Fatalf("tv-extras changed to %s by a rejected bundle", got)
	}
	if _, err := f.install(t, newer); err != nil {
		t.Fatal(err)
	}
}

func TestBuildRules(t *testing.T) {
	f := newFx(t)
	src := t.TempDir()
	files := writeSet(t, src, map[string]string{Pro: newHaGeZi, DoHIPs: newHaGeZi, "tv-extras.txt": apkOwn})
	var b bytes.Buffer
	if err := Build(&b, f.priv, map[string]string{}); err == nil {
		t.Error("empty bundle built")
	}
	if err := Build(&b, f.priv, map[string]string{Pro: files[Pro]}); err == nil {
		t.Error("Pro without its DoH IPv4 file built")
	}
	if err := Build(&b, f.priv, map[string]string{DoHIPs: files[DoHIPs]}); err == nil {
		t.Error("DoH IPv4 file without Pro built")
	}
	if err := Build(&b, f.priv, map[string]string{"allow.txt": files["tv-extras.txt"]}); err == nil {
		t.Error("unknown file built")
	}
	noVersion := filepath.Join(src, "tv-extras-nov.txt")
	if err := os.WriteFile(noVersion, []byte(domains("", 5)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Build(&b, f.priv, map[string]string{"tv-extras.txt": noVersion}); err == nil {
		t.Error("own list without a version built")
	}
	b.Reset()
	if err := Build(&b, f.priv, map[string]string{"tv-extras.txt": files["tv-extras.txt"]}); err != nil {
		t.Fatal("own list alone:", err)
	}
}

func TestFloor(t *testing.T) {
	f := newFx(t)
	floors[Pro] = 6 // test Pro lists have 5 entries
	files := writeSet(t, t.TempDir(), hagezi(newHaGeZi))
	var b bytes.Buffer
	if err := Build(&b, f.priv, files); err == nil {
		t.Fatal("list under its floor built")
	}
}

// The lists built into the APK pass their own floors and carry versions.
func TestBundledListsPassFloorsAndHaveVersions(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "android", "app", "src", "main", "assets", "blocklists")
	for _, n := range Names() {
		fh, err := os.Open(filepath.Join(dir, n))
		if err != nil {
			t.Skip("bundled lists not found:", err)
		}
		err = checkList(n, fh)
		_ = fh.Close()
		if err != nil {
			t.Errorf("bundled %s fails its own floor: %v", n, err)
		}
		if FileVersion(dir, n) == "" {
			t.Errorf("bundled %s has no version", n)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"2026.1118.1537.32", "2026.1118.1537.32", 0},
		{"2026.1119.0001.1", "2026.1118.2359.99", 1},
		{"2026.1118.1537.9", "2026.1118.1537.32", -1}, // numeric, not text
		{"2026.1118.1537.32", "", 1},
		{"", "2026.1118.1537.32", -1},
		{"garbage", "2026.1.1.1", -1},
	}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestParsePublicKey(t *testing.T) {
	if _, err := ParsePublicKey("not base64!"); err == nil {
		t.Error("junk key accepted")
	}
	if _, err := ParsePublicKey("AAAA"); err == nil {
		t.Error("short key accepted")
	}
}

// FuzzInstall: untrusted bytes must never panic or be accepted unsigned.
func FuzzInstall(f *testing.F) {
	lowFloors(f)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	f.Add([]byte(magic + "\nfile tv-extras.txt 4 00\nsig AAAA\nabcd"))
	f.Add([]byte(magic + "\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		p := filepath.Join(t.TempDir(), "b")
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Install(p, pub, t.TempDir()); err == nil {
			t.Fatal("unsigned bundle accepted")
		}
	})
}

func TestInstallDownloaded(t *testing.T) {
	f := newFx(t)
	src := t.TempDir()

	// The same versions as the APK: nothing newer, no error, nothing changes.
	writeSet(t, src, hagezi(apkHaGeZi))
	if got, err := InstallDownloaded(src, f.dir); err != nil || got != "" {
		t.Fatalf("same versions: %q, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(f.dir, UpdatedDir)); !os.IsNotExist(err) {
		t.Fatal("updates folder made for nothing newer")
	}

	// Newer: installed, and an earlier own-list update is kept.
	if _, err := f.install(t, f.bundle(t, map[string]string{"tv-extras.txt": "2026.1121.0900.1"})); err != nil {
		t.Fatal(err)
	}
	writeSet(t, src, hagezi(newHaGeZi))
	got, err := InstallDownloaded(src, f.dir)
	if err != nil || !strings.Contains(got, Pro+" "+newHaGeZi) {
		t.Fatalf("newer: %q, %v", got, err)
	}
	use := f.inUse(t)
	for _, n := range HaGeZi() {
		if use[n] != newHaGeZi {
			t.Errorf("%s in use %s", n, use[n])
		}
	}
	if use["tv-extras.txt"] != "2026.1121.0900.1" {
		t.Fatal("earlier own-list update lost")
	}

	// Older than in use (a stale CDN copy): left out, not an error.
	writeSet(t, src, hagezi(apkHaGeZi))
	if got, err := InstallDownloaded(src, f.dir); err != nil || got != "" {
		t.Fatalf("older: %q, %v", got, err)
	}
	if f.inUse(t)[Pro] != newHaGeZi {
		t.Fatal("older download replaced a newer list")
	}

	// Only the DoH names are newer: Pro and its IPv4 file stay as they are.
	writeSet(t, src, map[string]string{Pro: newHaGeZi, DoHIPs: newHaGeZi, "hagezi-doh.txt": "2026.1201.0000.1"})
	got, err = InstallDownloaded(src, f.dir)
	if err != nil || got != "hagezi-doh.txt 2026.1201.0000.1" {
		t.Fatalf("doh only: %q, %v", got, err)
	}
	if use := f.inUse(t); use[Pro] != newHaGeZi || use[DoHIPs] != newHaGeZi {
		t.Fatalf("pro pair changed: %v", use)
	}

	for _, d := range []string{UpdatedDir + ".new", UpdatedDir + ".old"} {
		if _, err := os.Stat(filepath.Join(f.dir, d)); !os.IsNotExist(err) {
			t.Fatalf("%s left behind", d)
		}
	}
}

func TestInstallDownloadedRejects(t *testing.T) {
	setNow(t, "2026-11-20T12:00:00Z")
	f := newFx(t)
	before := f.inUse(t)
	for name, files := range map[string]map[string]string{
		"missing file": {Pro: newHaGeZi, "hagezi-doh.txt": newHaGeZi},
		"no version":   {Pro: "", "hagezi-doh.txt": newHaGeZi, DoHIPs: newHaGeZi},
		// Unsigned downloads must not outrank later lists with a made-up
		// version (the clock below is 2026-11-20 12:00 UTC).
		"version far ahead":      {Pro: "9999.1231.2359.1", "hagezi-doh.txt": newHaGeZi, DoHIPs: newHaGeZi},
		"version days ahead":     {Pro: newHaGeZi, "hagezi-doh.txt": "2026.1123.0000.1", DoHIPs: newHaGeZi},
		"version not a date":     {Pro: "2027.1.1.1", "hagezi-doh.txt": newHaGeZi, DoHIPs: newHaGeZi},
		"version not a date (2)": {Pro: "2026.1340.0000.1", "hagezi-doh.txt": newHaGeZi, DoHIPs: newHaGeZi},
	} {
		src := t.TempDir()
		writeSet(t, src, files)
		if _, err := InstallDownloaded(src, f.dir); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Below the floor (a truncated download).
	floors[Pro] = 10
	src := t.TempDir()
	writeSet(t, src, hagezi(newHaGeZi))
	if _, err := InstallDownloaded(src, f.dir); err == nil || !strings.Contains(err.Error(), "minimum") {
		t.Fatalf("short list: %v", err)
	}
	if after := f.inUse(t); fmt.Sprint(after) != fmt.Sprint(before) {
		t.Fatalf("lists in use changed: %v → %v", before, after)
	}
}

// setNow fixes the clock InstallDownloaded checks versions against.
func setNow(t *testing.T, at string) {
	t.Helper()
	tm, err := time.Parse(time.RFC3339, at)
	if err != nil {
		t.Fatal(err)
	}
	now = func() time.Time { return tm }
	t.Cleanup(func() { now = time.Now })
}

// A list dated a few hours ahead of the TV's clock (a TV clock running a
// little behind) is still taken.
func TestInstallDownloadedAllowsSmallClockSkew(t *testing.T) {
	setNow(t, "2026-11-19T12:00:00Z") // newHaGeZi is 2026-11-19 23:34 UTC
	f := newFx(t)
	src := t.TempDir()
	writeSet(t, src, hagezi(newHaGeZi))
	if got, err := InstallDownloaded(src, f.dir); err != nil || got == "" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestVersionTime(t *testing.T) {
	for v, want := range map[string]string{
		"2026.1118.1537.32": "2026-11-18T15:37:00Z",
		"2026.1120.0000.1":  "2026-11-20T00:00:00Z",
		"2026.1118.1537":    "2026-11-18T15:37:00Z",
		"2026.1.1.1":        "",
		"2026.1340.0000.1":  "",
		"x.1118.1537.1":     "",
		"":                  "",
	} {
		at, ok := versionTime(v)
		got := ""
		if ok {
			got = at.Format(time.RFC3339)
		}
		if got != want {
			t.Errorf("versionTime(%q) = %q, want %q", v, got, want)
		}
	}
}

// The published bundle is downloaded again every day until a newer one takes
// its place: the same one again is no error and changes nothing.
func TestInstallFetched(t *testing.T) {
	f := newFx(t)
	data := f.bundle(t, map[string]string{"tv-extras.txt": "2026.1121.0900.1"})
	fetched := func(data []byte) (string, error) {
		p := filepath.Join(t.TempDir(), "lists.tvrl")
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return InstallFetched(p, f.pub, f.dir)
	}
	if got, err := fetched(data); err != nil || got != "tv-extras.txt 2026.1121.0900.1" {
		t.Fatalf("first: %q, %v", got, err)
	}
	before := f.inUse(t)
	entries := func() int {
		e, err := os.ReadDir(f.dir)
		if err != nil {
			t.Fatal(err)
		}
		return len(e)
	}
	n := entries()
	if got, err := fetched(data); err != nil || got != "" {
		t.Fatalf("again: %q, %v", got, err)
	}
	if entries() != n {
		t.Error("a download with nothing newer left files behind")
	}
	// An older one (a host serving yesterday's copy) changes nothing either.
	if got, err := fetched(f.bundle(t, map[string]string{"tv-extras.txt": "2026.1120.0900.1"})); err != nil || got != "" {
		t.Fatalf("older: %q, %v", got, err)
	}
	// The signature counts just the same.
	bad := bytes.Clone(f.bundle(t, map[string]string{"tv-extras.txt": "2026.1122.0900.1"}))
	bad[len(bad)-1] ^= 1
	if _, err := fetched(bad); err == nil {
		t.Fatal("changed bundle accepted")
	}
	if after := f.inUse(t); after["tv-extras.txt"] != before["tv-extras.txt"] {
		t.Fatalf("lists changed: %v", after)
	}
}
