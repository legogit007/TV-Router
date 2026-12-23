// Package proxylink reads ss://, socks5:// and hysteria2:// links, the way
// proxy servers are shared. Its errors are fixed text, so they never repeat a password, a
// username or any other part of the link.
package proxylink

import (
	"encoding/base64"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// Kinds of link.
const (
	Shadowsocks = "shadowsocks"
	SOCKS5      = "socks5"
	Hysteria2   = "hysteria2"
)

// Methods are the Shadowsocks ciphers a link may name. All of them encrypt
// and authenticate.
var Methods = []string{
	"aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
	"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
}

const (
	maxLink = 64 << 10
	maxKeys = 8 // keys in a 2022 password: one per relay and the user's own
)

// messages holds every error of this package.
var messages []error

func message(text string) error {
	err := errors.New(text)
	messages = append(messages, err)
	return err
}

var (
	errEmpty       = message("there's no link")
	errLong        = message("the link is too long")
	errManyLinks   = message("add one link at a time")
	errLines       = message("a link must be on one line")
	errControl     = message("the link has control characters in it")
	errScheme      = message("only ss://, socks5:// and hysteria2:// links work")
	errPlugin      = message("Shadowsocks plugins aren't supported")
	errPath        = message("the link has a path after its port; it should end at the port")
	errServer      = message("the link's server address is missing or wrong")
	errPort        = message("the link's port is missing or wrong (1 to 65535)")
	errUserinfo    = message("the link's cipher and password can't be read")
	errNoPassword  = message("the link has no password")
	errWeak        = message("this cipher doesn't protect the traffic; use one of " + strings.Join(Methods, ", "))
	errMethod      = message("this cipher isn't supported; use one of " + strings.Join(Methods, ", "))
	err2022Base64  = message("a link with a 2022 cipher must have it and its key as plain text, not in base64")
	errKey16       = message("this cipher needs a 16-byte key in base64")
	errKey32       = message("this cipher needs a 32-byte key in base64")
	errOneKey      = message("this cipher takes one key only")
	errManyKeys    = message("the link has too many keys")
	errUser        = message("the link's username can't be read")
	errPassword    = message("the link's password can't be read")
	errNoUser      = message("the link has a password but no username")
	errLongUserPwd = message("the username and the password can be at most 255 bytes each")
	errDNS         = message("the link's DNS server (dns) must be one IP address that can be asked, with no port")
	errDNSTwice    = message("the link can name only one DNS server (dns)")
	errDNSInName   = message("the link has its DNS server (dns) after the #, where only a name goes; put it before the #")
	errSOCKSSet    = message("a socks5:// link can have only the dns setting after the ?")
	errVersion1    = message("this is a Hysteria version 1 link; only version 2 (hysteria2://) works")
	errRealm       = message("Hysteria realm links aren't supported; use a hysteria2:// link")
	errSettings    = message("the link's settings, after the ?, can't be read")
	errSNI         = message("the link's server name (sni) is wrong")
	errObfs        = message("only salamander and gecko obfuscation work")
	errObfsPwd     = message("the link needs an obfuscation password (obfs-password) of at least 4 bytes")
	errPin         = message("the link's certificate pin (pinSHA256) must be 32 bytes in hex")
	errInsecure    = message("the link turns off the certificate check (insecure), so anyone could pose as the server; ask for a link with a certificate pin (pinSHA256)")
	errECH         = message("the link needs ECH, which isn't supported")
)

// Link is one proxy server. Printing it shows only its kind.
type Link struct {
	Kind     string // Shadowsocks, SOCKS5 or Hysteria2
	Host     string // an IP address or a DNS name
	Port     uint16
	Method   string     // Shadowsocks only
	Password string     // for Hysteria 2 all of its sign-in, such as user:password
	Username string     // SOCKS5 only; "" for none
	DNS      netip.Addr // the DNS server to ask through the proxy; not valid for none

	// Hysteria 2 only.
	SNI          string // the name its certificate must have: a DNS name or an IP address
	Obfs         string // "salamander", "gecko" or "" for none
	ObfsPassword string
	Pin          string // the 32 bytes of its certificate's SHA-256; "" for none
	PinOnly      bool   // the pin alone is checked, not who signed the certificate
	Ports        string // when it has several, as in the link: 443,5000-6000
}

func (l Link) String() string { return l.Kind + " link" }

func (l Link) GoString() string { return l.String() }

// Server is the proxy's host:port.
func (l *Link) Server() string {
	return net.JoinHostPort(l.Host, strconv.Itoa(int(l.Port)))
}

// Keys are the keys of a 2022 cipher, the server's first; nil for others,
// which make their key from the password.
func (l *Link) Keys() [][]byte {
	if !strings.HasPrefix(l.Method, "2022-") {
		return nil
	}
	var keys [][]byte
	for s := range strings.SplitSeq(l.Password, ":") {
		k, _ := base64.StdEncoding.DecodeString(s) // checked by Parse
		keys = append(keys, k)
	}
	return keys
}

func trim(text string) string {
	return strings.TrimFunc(text, func(r rune) bool { return unicode.IsSpace(r) || r == '\ufeff' })
}

// scheme returns the lower-case scheme text starts with, and what follows
// "://"; "" if there is none.
func scheme(text string) (name, rest string) {
	name, rest, ok := strings.Cut(text, "://")
	if !ok || name == "" {
		return "", ""
	}
	for i, c := range []byte(name) {
		letter := c|0x20 >= 'a' && c|0x20 <= 'z'
		if !letter && (i == 0 || !strings.ContainsRune("0123456789+-.", rune(c))) {
			return "", ""
		}
	}
	return strings.ToLower(name), rest
}

// Is reports whether text is a link of any scheme rather than a config file.
func Is(text string) bool {
	name, _ := scheme(trim(text))
	return name != ""
}

// kindOf is the kind of proxy a scheme stands for, or "".
func kindOf(scheme string) string {
	switch scheme {
	case "ss":
		return Shadowsocks
	case "socks5":
		return SOCKS5
	case "hysteria2", "hy2":
		return Hysteria2
	}
	return ""
}

// Parse reads one link.
func Parse(text string) (*Link, error) {
	if len(text) > maxLink {
		return nil, errLong
	}
	text = trim(text)
	if text == "" {
		return nil, errEmpty
	}
	name, rest := scheme(text)
	kind := kindOf(name)
	switch {
	case kind != "":
	case name == "hysteria":
		return nil, errVersion1
	case strings.HasPrefix(name, "hysteria2+realm"):
		return nil, errRealm
	default:
		return nil, errScheme
	}
	for _, f := range strings.Fields(rest) {
		if s, _ := scheme(f); kindOf(s) != "" {
			return nil, errManyLinks
		}
	}
	if strings.ContainsAny(text, "\r\n") {
		return nil, errLines
	}
	if strings.ContainsFunc(text, unicode.IsControl) {
		return nil, errControl
	}
	rest, tag, _ := strings.Cut(rest, "#") // the tag is only a name
	if tag = strings.ToLower(tag); strings.Contains(tag, "?dns=") || strings.Contains(tag, "&dns=") {
		return nil, errDNSInName // added at the end of a link with a name: ignoring it would use another server
	}
	rest, query, _ := strings.Cut(rest, "?")
	userinfo, server := "", rest
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		userinfo, server = rest[:i], rest[i+1:]
	} else if kind == Shadowsocks {
		return nil, errServer
	}
	server, path, _ := strings.Cut(server, "/")
	if path != "" {
		return nil, errPath
	}
	l := &Link{Kind: kind}
	if err := l.setServer(server); err != nil {
		return nil, err
	}
	err := l.setDNS(query)
	if err != nil {
		return nil, err
	}
	switch kind {
	case Shadowsocks:
		if hasPlugin(query) {
			return nil, errPlugin
		}
		err = l.setShadowsocks(userinfo)
	case SOCKS5:
		err = l.setSOCKS5(userinfo)
	case Hysteria2:
		err = l.setHysteria2(userinfo, query)
	}
	if err != nil {
		return nil, err
	}
	return l, nil
}

func hasPlugin(query string) bool {
	for kv := range strings.SplitSeq(query, "&") {
		k, v, _ := strings.Cut(kv, "=")
		if k, err := url.QueryUnescape(k); err == nil && k == "plugin" && v != "" {
			return true
		}
	}
	return false
}

// setDNS reads the dns setting, which every kind of link can have. Other
// settings are left to the kind. SOCKS5 has none, so there a mistyped dns is
// refused rather than ignored.
func (l *Link) setDNS(query string) error {
	seen := false
	for kv := range strings.SplitSeq(query, "&") {
		if kv == "" {
			continue // a stray & names no setting
		}
		k, v, _ := strings.Cut(kv, "=")
		if k, err := url.QueryUnescape(k); err != nil || !strings.EqualFold(k, "dns") {
			if l.Kind == SOCKS5 {
				return errSOCKSSet
			}
			continue
		}
		if seen {
			return errDNSTwice
		}
		seen = true
		v, err := url.QueryUnescape(v)
		if err != nil {
			return errDNS
		}
		a, err := netip.ParseAddr(v)
		a = a.Unmap()
		// An IPv6 link-local address means nothing without its zone, and a zone
		// nothing to the proxy.
		if err != nil || !usable(a) || a.Zone() != "" || a.Is6() && a.IsLinkLocalUnicast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return errDNS
		}
		l.DNS = a
	}
	return nil
}

func (l *Link) setServer(s string) error {
	host, port := s, ""
	if i := strings.LastIndexByte(s, ':'); i >= 0 && !strings.HasSuffix(s, "]") {
		host, port = s[:i], s[i+1:]
	}
	if in, ok := strings.CutPrefix(host, "["); ok {
		in, ok = strings.CutSuffix(in, "]")
		a, err := netip.ParseAddr(in)
		if !ok || err != nil || !a.Is6() || a.Zone() != "" || !usable(a) {
			return errServer
		}
		host = in
	} else if a, err := netip.ParseAddr(host); err == nil {
		if !a.Is4() || !usable(a) {
			return errServer
		}
	} else if !isName(host) {
		return errServer
	}
	l.Host = host
	if l.Kind == Hysteria2 {
		return l.setPorts(port, port == "" && !strings.HasSuffix(s, ":"))
	}
	n, err := readPort(port)
	l.Port = n
	return err
}

func readPort(s string) (uint16, error) {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 {
		return 0, errPort
	}
	return uint16(n), nil
}

func usable(a netip.Addr) bool { return !a.IsUnspecified() && !a.IsMulticast() }

// isName reports whether s can be a DNS name. A name whose last part is a
// number is a mistyped IPv4 address.
func isName(s string) bool {
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 {
		return false
	}
	last := ""
	for label := range strings.SplitSeq(s, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, c := range []byte(label) {
			if (c|0x20 < 'a' || c|0x20 > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return false
			}
		}
		last = label
	}
	return strings.Trim(last, "0123456789") != ""
}

// setShadowsocks reads method:password, percent-encoded or in base64.
func (l *Link) setShadowsocks(userinfo string) error {
	plain, err := url.PathUnescape(userinfo)
	if err != nil {
		return errUserinfo
	}
	inBase64 := !strings.Contains(plain, ":") // base64 has no colon
	if inBase64 {
		s := strings.NewReplacer("+", "-", "/", "_").Replace(strings.TrimRight(plain, "="))
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			return errUserinfo
		}
		plain = string(b)
	}
	method, password, ok := strings.Cut(plain, ":")
	if !ok {
		return errUserinfo
	}
	method = strings.ToLower(method)
	switch {
	case !slices.Contains(Methods, method):
		if isWeak(method) {
			return errWeak
		}
		return errMethod
	case password == "":
		return errNoPassword
	}
	if strings.HasPrefix(method, "2022-") {
		if inBase64 {
			return err2022Base64
		}
		if err := checkKeys(method, password); err != nil {
			return err
		}
	}
	l.Method, l.Password = method, password
	return nil
}

// isWeak reports a cipher that doesn't notice changed traffic, or none.
func isWeak(method string) bool {
	switch method {
	case "none", "plain", "table", "rc4", "rc4-md5", "rc4-md5-6", "salsa20", "chacha20", "chacha20-ietf", "xchacha20":
		return true
	}
	return strings.HasSuffix(method, "-cfb") || strings.HasSuffix(method, "-ctr") || strings.HasSuffix(method, "-ofb")
}

func checkKeys(method, password string) error {
	size, wrong := 32, errKey32
	if method == "2022-blake3-aes-128-gcm" {
		size, wrong = 16, errKey16
	}
	keys := strings.Split(password, ":")
	if len(keys) > 1 && method == "2022-blake3-chacha20-poly1305" {
		return errOneKey
	}
	if len(keys) > maxKeys {
		return errManyKeys
	}
	for _, s := range keys {
		if k, err := base64.StdEncoding.DecodeString(s); err != nil || len(k) != size {
			return wrong
		}
	}
	return nil
}

func (l *Link) setSOCKS5(userinfo string) error {
	u, p, _ := strings.Cut(userinfo, ":")
	user, err := url.PathUnescape(u)
	if err != nil {
		return errUser
	}
	password, err := url.PathUnescape(p)
	if err != nil {
		return errPassword
	}
	if user == "" && password != "" {
		return errNoUser
	}
	if len(user) > 255 || len(password) > 255 {
		return errLongUserPwd
	}
	l.Username, l.Password = user, password
	return nil
}
