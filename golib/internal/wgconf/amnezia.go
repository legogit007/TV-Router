package wgconf

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// AmneziaWG settings: extra [Interface] keys that change how WireGuard's
// packets look on the network. A config where every one of them is off is a
// plain WireGuard config.

// span is a setting's value: a number, or a range to pick from at random.
type span struct{ lo, hi uint32 }

func (s span) String() string {
	if s.lo == s.hi {
		return strconv.FormatUint(uint64(s.lo), 10)
	}
	return fmt.Sprintf("%d-%d", s.lo, s.hi)
}

type amneziaKind int

const (
	number amneziaKind = iota
	numberRange
	secondsRange // a range that can't pick 0: a time of 0 means at once, or never
	onOff
	packet // a packet to send before a handshake, described by tags
	secret
)

const (
	maxUDP = 65507 // the most a UDP packet over IPv4 can carry

	// The engine sends a handshake and everything before it in one batch of
	// at most 128 packets, and crashes on more: the junk packets, I1 to I5
	// and the handshake itself have to fit.
	maxJunk = 128 - 5 - 1

	// WireGuard's messages without padding.
	initiationSize = 148
	responseSize   = 92
	cookieSize     = 64
	dataOverhead   = 32

	// A header protection nonce is taken from the padding.
	minProtectedPadding = 12

	// Android gives a VPN interface with an IPv6 address, as TV Router's
	// always has, no smaller MTU.
	minDefaultMTU = 1280
)

// amneziaKeys are the settings in the order they are given to the engine.
// def is the value that changes nothing, besides 0.
var amneziaKeys = []struct {
	name string // in the file, lower case
	uapi string
	kind amneziaKind
	max  uint32
	def  uint32
}{
	{"jc", "jc", number, maxJunk, 0},
	{"jmin", "jmin", number, maxUDP, 0},
	{"jmax", "jmax", number, maxUDP, 0},
	{"s1", "s1", number, maxUDP - initiationSize, 0},
	{"s2", "s2", number, maxUDP - responseSize, 0},
	{"s3", "s3", number, maxUDP - cookieSize, 0},
	{"s4", "s4", number, maxUDP - dataOverhead, 0},
	{"h1", "h1", numberRange, math.MaxUint32, 1},
	{"h2", "h2", numberRange, math.MaxUint32, 2},
	{"h3", "h3", numberRange, math.MaxUint32, 3},
	{"h4", "h4", numberRange, math.MaxUint32, 4},
	{"i1", "i1", packet, 0, 0},
	{"i2", "i2", packet, 0, 0},
	{"i3", "i3", packet, 0, 0},
	{"i4", "i4", packet, 0, 0},
	{"i5", "i5", packet, 0, 0},
	{"headerprotectionkey", "header_protection_key", secret, 0, 0},
	{"contentpaddingaddition", "content_padding_addition", numberRange, math.MaxUint16, 0},
	{"rekeyaftertime", "rekey_after_time", secondsRange, math.MaxUint16, 0},
	{"rekeytimeout", "rekey_timeout", secondsRange, math.MaxUint16, 0},
	{"rejectaftertime", "reject_after_time", secondsRange, math.MaxUint16, 0},
	{"keepalivetimeout", "keepalive_timeout", secondsRange, math.MaxUint16, 0},
	{"maxhandshakeattempts", "max_handshake_attempts", numberRange, math.MaxUint16, 0},
	{"randomtrailers", "random_trailers", onOff, 0, 0},
	{"disablecookies", "disable_cookies", onOff, 0, 0},
}

// amnezia holds the settings that are on, by name in the file.
type amnezia struct {
	spans map[string]span
	texts map[string]string // packets and the secret (as hex)
	lines map[string]int    // where each was set, for errors about two of them
}

var errZeroRange = errors.New("a range can't start at 0")

// set reads one [Interface] line; known is false for any other key.
func (a *amnezia) set(key, val string, line int) (known bool, err error) {
	for _, k := range amneziaKeys {
		if k.name != key {
			continue
		}
		if a.lines == nil {
			a.spans, a.texts, a.lines = map[string]span{}, map[string]string{}, map[string]int{}
		}
		a.lines[key] = line
		delete(a.spans, key) // a repeated key replaces the earlier one
		delete(a.texts, key)
		if val == "" || val == "0" || strings.EqualFold(val, "off") {
			return true, nil
		}
		switch k.kind {
		case packet:
			if err := checkPacket(val); err != nil {
				return true, err
			}
			a.texts[key] = val
		case secret:
			h, err := keyToHex(val)
			if err != nil {
				return true, err
			}
			if strings.Trim(h, "0") != "" {
				a.texts[key] = h
			}
		case onOff:
			on, err := strconv.ParseBool(strings.ToLower(val))
			if strings.EqualFold(val, "on") {
				on, err = true, nil
			}
			if err != nil {
				return true, errors.New("expected on or off")
			}
			if on {
				a.spans[key] = span{1, 1}
			}
		default:
			s, err := parseSpan(val, k.max)
			if err != nil || (k.kind == number && s.lo != s.hi) {
				if k.kind == number {
					return true, fmt.Errorf("expected a number from 0 to %d", k.max)
				}
				return true, fmt.Errorf("expected a number from 0 to %d, or a range such as 10-20", k.max)
			}
			if k.kind == secondsRange && s.lo == 0 && s.hi > 0 {
				return true, errZeroRange
			}
			if s != (span{}) && s != (span{k.def, k.def}) {
				a.spans[key] = s
			}
		}
		return true, nil
	}
	return false, nil
}

// check refuses settings the engine can't use together, given the config's
// MTU.
func (a *amnezia) check(mtu int) error {
	fail := func(key, msg string) error {
		return fmt.Errorf("line %d (%s): %s", a.lines[key], key, msg)
	}
	if a.spans["jmin"].lo > a.spans["jmax"].lo {
		return fail("jmin", "larger than Jmax")
	}
	if s4 := a.spans["s4"].lo; s4 > 0 && int(s4)+dataOverhead+mtu > maxUDP {
		return fail("s4", "too large for this MTU")
	}
	heads := []string{"h1", "h2", "h3", "h4"}
	at := func(i int) span {
		if s, ok := a.spans[heads[i]]; ok {
			return s
		}
		return span{uint32(i + 1), uint32(i + 1)}
	}
	for i := range heads {
		for j := range i {
			if x, y := at(j), at(i); x.lo <= y.hi && y.lo <= x.hi {
				key := heads[i]
				if _, set := a.spans[key]; !set {
					key = heads[j]
				}
				return fail(key, "H1, H2, H3 and H4 must not overlap (they are 1, 2, 3 and 4 unless set)")
			}
		}
	}
	if a.texts["headerprotectionkey"] != "" {
		for _, s := range []string{"s1", "s2", "s3", "s4"} {
			if a.spans[s].lo < minProtectedPadding {
				return fail("headerprotectionkey", fmt.Sprintf("needs S1, S2, S3 and S4 of at least %d", minProtectedPadding))
			}
		}
	}
	return nil
}

// uapi renders the settings that are on; "" when none is.
func (a *amnezia) uapi() string {
	var b strings.Builder
	junk := a.spans["jc"].lo > 0
	for _, k := range amneziaKeys {
		if (k.name == "jmin" || k.name == "jmax") && !junk {
			continue // sizes of nothing
		}
		if s, ok := a.spans[k.name]; ok {
			fmt.Fprintf(&b, "%s=%s\n", k.uapi, s)
		} else if t, ok := a.texts[k.name]; ok {
			fmt.Fprintf(&b, "%s=%s\n", k.uapi, t)
		}
	}
	return b.String()
}

// AmneziaWG reports whether the config needs the AmneziaWG engine. False
// means plain WireGuard, whatever AmneziaWG keys it lists as off.
func (c *Config) AmneziaWG() bool {
	for _, p := range c.Peers {
		if p.Keepalive.hi > p.Keepalive.lo {
			return true
		}
	}
	return c.amnezia.uapi() != ""
}

// MustMatchServer reports whether the config has settings that only work with
// a server that uses the same ones.
func (c *Config) MustMatchServer() bool {
	for _, k := range []string{"s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "randomtrailers"} {
		if _, on := c.amnezia.spans[k]; on {
			return true
		}
	}
	return c.amnezia.texts["headerprotectionkey"] != ""
}

// RejectAfter is the longest a session key lives if the config sets it
// (RejectAfterTime), else 0.
func (c *Config) RejectAfter() time.Duration { return c.longest("rejectaftertime") }

// RekeyAfter is the longest a sending tunnel waits before it renews its key
// if the config sets it (RekeyAfterTime), else 0.
func (c *Config) RekeyAfter() time.Duration { return c.longest("rekeyaftertime") }

// RekeyTimeout is the longest wait before an unanswered handshake is sent
// again if the config sets it, else 0.
func (c *Config) RekeyTimeout() time.Duration { return c.longest("rekeytimeout") }

func (c *Config) longest(key string) time.Duration {
	return time.Duration(c.amnezia.spans[key].hi) * time.Second
}

// defaultMTU leaves room for the padding S4 puts in front of every data
// packet. ContentPaddingAddition and RandomTrailers need none: they fill a
// packet up to the largest size already in use, never past it.
func (a *amnezia) defaultMTU() int {
	return max(DefaultMTU-int(a.spans["s4"].lo), minDefaultMTU)
}

// parseSpan reads "a" or "a-b", with a <= b <= limit.
func parseSpan(val string, limit uint32) (span, error) {
	lo, hi, isRange := strings.Cut(val, "-")
	if !isRange {
		hi = lo
	}
	l, err := strconv.ParseUint(strings.TrimSpace(lo), 10, 32)
	if err != nil {
		return span{}, errors.New("not a number")
	}
	h, err := strconv.ParseUint(strings.TrimSpace(hi), 10, 32)
	if err != nil {
		return span{}, errors.New("not a number")
	}
	if l > h || h > uint64(limit) {
		return span{}, errors.New("out of range")
	}
	return span{uint32(l), uint32(h)}, nil
}

// checkPacket checks an I1 to I5 value: tags such as <b 0xc0ff> (these
// bytes), <r 16>, <rc 16>, <rd 16> (random bytes, letters, digits) and <t>
// (the time). The engine only looks at them when the tunnel starts, and
// would crash on a size that doesn't fit in memory.
func checkPacket(val string) error {
	size := 0
	for rest := val; ; {
		before, after, found := strings.Cut(rest, "<")
		if strings.TrimSpace(before) != "" {
			return errors.New("expected only tags such as <b 0xc0ff> or <r 16>")
		}
		if !found {
			break
		}
		tag, next, closed := strings.Cut(after, ">")
		if !closed {
			return errors.New("a tag has no closing >")
		}
		rest = next
		f := strings.Fields(tag)
		arg := ""
		if len(f) == 2 {
			arg = f[1]
		} else if len(f) != 1 {
			return errors.New("expected only tags such as <b 0xc0ff> or <r 16>")
		}
		switch f[0] {
		case "b":
			b, err := hex.DecodeString(strings.TrimPrefix(arg, "0x"))
			if err != nil || len(b) == 0 {
				return errors.New("<b> needs whole bytes in hex, such as <b 0xc0ff>")
			}
			size += len(b)
		case "r", "rc", "rd", "dz":
			n, err := strconv.ParseUint(arg, 10, 16)
			if err != nil {
				return fmt.Errorf("<%s> needs a length, such as <%s 16>", f[0], f[0])
			}
			size += int(n)
		case "t":
			size += 4
		case "d", "ds": // the data being sent: none, before a handshake
		default:
			return errors.New("unknown tag; expected <b>, <r>, <rc>, <rd> or <t>")
		}
		if size > maxUDP {
			return fmt.Errorf("longer than a packet can be (%d bytes)", maxUDP)
		}
	}
	return nil
}
