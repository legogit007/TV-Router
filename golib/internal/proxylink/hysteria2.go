package proxylink

import (
	"crypto/sha256"
	"encoding/hex"
	"math/rand/v2"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

const (
	hysteria2Port = 443 // for a link without one
	minObfsPwd    = 4   // the shortest obfuscation password servers take
)

// setPorts reads one port or several, such as 443,5000-6000. none: the link
// has no port at all.
func (l *Link) setPorts(s string, none bool) error {
	if none {
		l.Port = hysteria2Port
		return nil
	}
	ranges, err := readPorts(s)
	if err != nil {
		return err
	}
	l.Port = ranges[0].from
	if strings.ContainsAny(s, ",-") {
		l.Ports = s
	}
	return nil
}

type portRange struct{ from, to uint16 }

func readPorts(s string) (ranges []portRange, err error) {
	for part := range strings.SplitSeq(s, ",") {
		first, last, isRange := strings.Cut(part, "-")
		var r portRange
		if r.from, err = readPort(first); err != nil {
			return nil, err
		}
		r.to = r.from
		if isRange {
			if r.to, err = readPort(last); err != nil {
				return nil, err
			}
		}
		if r.to < r.from {
			return nil, errPort
		}
		ranges = append(ranges, r)
	}
	return ranges, nil
}

// AnyPort is Port, or one of Ports at random.
func (l *Link) AnyPort() uint16 {
	if l.Ports == "" {
		return l.Port
	}
	ranges, _ := readPorts(l.Ports) // checked by Parse
	total := 0
	for _, r := range ranges {
		total += int(r.to-r.from) + 1
	}
	n := rand.IntN(total) // #nosec G404 -- any port will do
	for _, r := range ranges {
		if size := int(r.to-r.from) + 1; n >= size {
			n -= size
			continue
		}
		return r.from + uint16(n) // #nosec G115 -- within the range
	}
	return l.Port
}

// setHysteria2 reads the sign-in and the settings. A setting that isn't known
// is ignored, unless leaving it out would protect the traffic less than the
// link asks for.
func (l *Link) setHysteria2(userinfo, query string) error {
	password, err := url.PathUnescape(userinfo)
	if err != nil || strings.ContainsFunc(password, unicode.IsControl) {
		return errPassword
	}
	l.Password = password
	set, err := settings(query)
	if err != nil {
		return err
	}
	if set["ech"] != "" {
		return errECH
	}
	l.SNI = l.Host
	if sni := set["sni"]; sni != "" {
		if a, err := netip.ParseAddr(sni); err != nil && !isName(sni) || a.Zone() != "" {
			return errSNI
		}
		l.SNI = sni
	}
	if obfs := strings.ToLower(set["obfs"]); obfs != "" {
		if obfs != "salamander" && obfs != "gecko" {
			return errObfs
		}
		if len(set["obfs-password"]) < minObfsPwd {
			return errObfsPwd
		}
		l.Obfs, l.ObfsPassword = obfs, set["obfs-password"]
	}
	if pin := set["pinsha256"]; pin != "" {
		b, err := hex.DecodeString(strings.NewReplacer(":", "", "-", "").Replace(pin))
		if err != nil || len(b) != sha256.Size {
			return errPin
		}
		l.Pin = string(b)
	}
	if insecure, _ := strconv.ParseBool(set["insecure"]); insecure {
		if l.Pin == "" {
			return errInsecure
		}
		l.PinOnly = true
	}
	return nil
}

// settings returns what the link says for the settings TV Router knows, by
// lower-case name. The first of two counts.
func settings(query string) (map[string]string, error) {
	set := map[string]string{"sni": "", "obfs": "", "obfs-password": "", "pinsha256": "", "insecure": "", "ech": ""}
	seen := map[string]bool{}
	for kv := range strings.SplitSeq(query, "&") {
		k, v, _ := strings.Cut(kv, "=")
		k, err := url.QueryUnescape(k)
		if err != nil {
			return nil, errSettings
		}
		k = strings.ToLower(k)
		if _, known := set[k]; !known || seen[k] {
			continue
		}
		if set[k], err = url.QueryUnescape(v); err != nil {
			return nil, errSettings
		}
		seen[k] = true
	}
	return set, nil
}
