package filter

import (
	"encoding/binary"
	"net/netip"
	"strings"
)

// DNS record types used here (RFC 1035, RFC 3596, RFC 9460).
const (
	TypeA     = 1
	TypeCNAME = 5
	TypeAAAA  = 28
	TypeSVCB  = 64
	TypeHTTPS = 65
)

// Question is the single question of a DNS query.
type Question struct {
	ID    uint16
	Name  string // normalized, for the lists (filterName)
	Raw   string // the whole name, in lower case
	Type  uint16
	Class uint16
	RD    bool
	End   int // offset just past the question section
}

// ParseQuery parses a standard query with exactly one question
// (RFC 1035 4.1). Anything else returns ok=false and should be passed
// through untouched.
func ParseQuery(m []byte) (q Question, ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	if len(m) < 12 {
		return q, false
	}
	flags := binary.BigEndian.Uint16(m[2:4])
	if flags&0x8000 != 0 || (flags>>11)&0xf != 0 { // QR set, or opcode not QUERY
		return q, false
	}
	if binary.BigEndian.Uint16(m[4:6]) != 1 {
		return q, false
	}
	// The question name must be uncompressed: Answer copies the question
	// verbatim, and a pointer could reach outside the copied bytes (found by
	// FuzzDNS). Real stub resolvers never compress a query's question.
	for o := 12; o < len(m) && m[o] != 0; o += 1 + int(m[o]) {
		if m[o]&0xc0 != 0 {
			return q, false
		}
	}
	name, off, ok := readName(m, 12)
	if !ok || off+4 > len(m) {
		return q, false
	}
	n, ok := filterName(name)
	if !ok {
		return q, false
	}
	q = Question{
		ID: binary.BigEndian.Uint16(m[0:2]), Name: n, Raw: lowerASCII(name),
		Type: binary.BigEndian.Uint16(m[off:]), Class: binary.BigEndian.Uint16(m[off+2:]),
		RD: flags&0x0100 != 0, End: off + 4,
	}
	return q, true
}

// filterName is Normalize for a name in a DNS message. One with characters
// that no list has is judged by the part after them: a list that has
// "ads.example" means every name under it.
func filterName(s string) (string, bool) {
	for {
		if n, ok := Normalize(s); ok {
			return n, true
		}
		_, rest, ok := strings.Cut(s, ".")
		if !ok {
			return "", false
		}
		s = rest
	}
}

// lowerASCII leaves all other bytes as they are, as DNS does.
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// readName reads a possibly compressed name (RFC 1035 4.1.4). It returns
// the dotted name and the offset after the name at off. Pointer loops and
// over-long names are rejected.
func readName(m []byte, off int) (string, int, bool) {
	var sb strings.Builder
	end := -1
	jumps := 0
	for {
		if off >= len(m) {
			return "", 0, false
		}
		c := int(m[off])
		switch c & 0xc0 {
		case 0x00:
			if c == 0 {
				if end < 0 {
					end = off + 1
				}
				if sb.Len() == 0 {
					return ".", end, true
				}
				return sb.String(), end, true
			}
			if off+1+c > len(m) {
				return "", 0, false
			}
			if sb.Len() > 0 {
				sb.WriteByte('.')
			}
			sb.Write(m[off+1 : off+1+c])
			if sb.Len() > 255 {
				return "", 0, false
			}
			off += 1 + c
		case 0xc0:
			if off+2 > len(m) {
				return "", 0, false
			}
			if end < 0 {
				end = off + 2
			}
			jumps++
			if jumps > 32 {
				return "", 0, false
			}
			off = int(binary.BigEndian.Uint16(m[off:]) & 0x3fff)
		default:
			return "", 0, false // 0x40 / 0x80 label types are obsolete
		}
	}
}

// BlockMode selects what a blocked query is answered with.
type BlockMode int

const (
	// NullIP answers A with 0.0.0.0 and AAAA with :: (the usual
	// DNS-blocker style); other types get NOERROR with no answer.
	NullIP BlockMode = iota
	// NXDomain answers "no such domain" for every type.
	NXDomain
	// NoData answers NOERROR with no records (used to strip HTTPS/SVCB).
	NoData
)

// BlockedTTL is the TTL of synthetic answers, short so an allowed name
// works again soon.
const BlockedTTL = 10

// Answer builds a synthetic response to the query q (original bytes m).
//
// One without records carries an SOA: without it, a cache can't know for how
// long the name has none. A query with EDNS gets an OPT record back, and for a
// blocked name that says why there is no real answer. The reason is a code
// alone: clients are told not to trust text in plain DNS.
func Answer(m []byte, q Question, mode BlockMode) []byte {
	edns, dnssec := ednsOf(m, q.End)
	out := make([]byte, 0, q.End+68)
	out = append(out, m[:q.End]...)
	flags := uint16(0x8000 | 0x0080) // QR, RA
	if q.RD {
		flags |= 0x0100
	}
	if mode == NXDomain {
		flags |= 3
	}
	binary.BigEndian.PutUint16(out[2:], flags)
	binary.BigEndian.PutUint16(out[4:], 1) // QDCOUNT
	clear(out[6:12])
	switch {
	case mode == NullIP && q.Class == 1 && q.Type == TypeA:
		out[7] = 1
		out = appendRecord(out, TypeA, make([]byte, 4))
	case mode == NullIP && q.Class == 1 && q.Type == TypeAAAA:
		out[7] = 1
		out = appendRecord(out, TypeAAAA, make([]byte, 16))
	default:
		out[9] = 1
		soa := make([]byte, 2+5*4) // both names are the root
		binary.BigEndian.PutUint32(soa[len(soa)-4:], BlockedTTL)
		out = appendRecord(out, typeSOA, soa)
	}
	if edns {
		out[11] = 1
		out = append(out, 0) // the root
		out = binary.BigEndian.AppendUint16(out, typeOPT)
		out = binary.BigEndian.AppendUint16(out, ednsSize)
		out = binary.BigEndian.AppendUint32(out, dnssec)
		if mode == NoData {
			out = append(out, 0, 0)
		} else {
			out = append(out, 0, 6, 0, optEDE, 0, 2, 0, edeFiltered)
		}
	}
	return out
}

const (
	typeSOA     = 6
	typeOPT     = 41
	ednsSize    = 1232 // the largest answer taken over UDP
	ednsDO      = 0x8000
	optEDE      = 15 // Extended DNS Error
	edeFiltered = 17
)

// appendRecord adds a record for the question's name.
func appendRecord(out []byte, typ uint16, data []byte) []byte {
	out = append(out, 0xc0, 12) // pointer to the question name
	out = binary.BigEndian.AppendUint16(out, typ)
	out = binary.BigEndian.AppendUint16(out, 1)
	out = binary.BigEndian.AppendUint32(out, BlockedTTL)
	out = binary.BigEndian.AppendUint16(out, uint16(len(data))) // #nosec G115 -- a few bytes
	return append(out, data...)
}

// ednsOf looks for an OPT record in m, whose question ends at off. dnssec is
// its DO flag, which an answer repeats.
func ednsOf(m []byte, off int) (found bool, dnssec uint32) {
	n := 0
	for i := 6; i < 12; i += 2 {
		n += int(binary.BigEndian.Uint16(m[i:]))
	}
	for range min(n, 256) {
		_, o, ok := readName(m, off)
		if !ok || o+10 > len(m) {
			return false, 0
		}
		if binary.BigEndian.Uint16(m[o:]) == typeOPT {
			return true, binary.BigEndian.Uint32(m[o+4:]) & ednsDO
		}
		off = o + 10 + int(binary.BigEndian.Uint16(m[o+8:]))
	}
	return false, 0
}

// Malformed reports whether m is a query that ParseQuery can't read but some
// resolver may: with more than one question, or with a name that points
// elsewhere. No system sends these, and they would pass the filter unread.
func Malformed(m []byte) bool {
	if len(m) < 12 || binary.BigEndian.Uint16(m[2:])&0xf800 != 0 {
		return false
	}
	if n := binary.BigEndian.Uint16(m[4:]); n != 1 {
		return n > 1
	}
	for o := 12; o < len(m) && m[o] != 0; o += 1 + int(m[o]) {
		if m[o]&0xc0 != 0 {
			return true
		}
	}
	return false
}

// FormatError answers query m with "format error" and nothing else.
func FormatError(m []byte) []byte {
	return []byte{m[0], m[1], 0x80 | m[2]&0x01, 1, 0, 0, 0, 0, 0, 0, 0, 0}
}

// Response is what the filter reads from a resolver's answer.
type Response struct {
	Q      Question
	RCode  int
	CNAMEs []string     // normalized targets, in answer order
	Addrs  []netip.Addr // A and AAAA data
	ECH    bool         // an HTTPS/SVCB record carries an "ech" SvcParam (key 5)
	TTL    uint32       // smallest TTL seen in the answer section
}

// ParseResponse parses a response with one question. It never panics.
func ParseResponse(m []byte) (r Response, ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	if len(m) < 12 {
		return r, false
	}
	flags := binary.BigEndian.Uint16(m[2:4])
	if flags&0x8000 == 0 || binary.BigEndian.Uint16(m[4:6]) != 1 {
		return r, false
	}
	r.RCode = int(flags & 0xf)
	name, off, ok := readName(m, 12)
	if !ok || off+4 > len(m) {
		return r, false
	}
	n, ok := filterName(name)
	if !ok {
		return r, false
	}
	r.Q = Question{ID: binary.BigEndian.Uint16(m[0:2]), Name: n, Raw: lowerASCII(name),
		Type: binary.BigEndian.Uint16(m[off:]), Class: binary.BigEndian.Uint16(m[off+2:]), End: off + 4}
	off += 4
	an := min(int(binary.BigEndian.Uint16(m[6:8])), 256)
	r.TTL = ^uint32(0)
	for range an {
		_, o, ok := readName(m, off)
		if !ok || o+10 > len(m) {
			return r, true // keep what was read so far
		}
		typ := binary.BigEndian.Uint16(m[o:])
		ttl := binary.BigEndian.Uint32(m[o+4:])
		rdl := int(binary.BigEndian.Uint16(m[o+8:]))
		rd := o + 10
		if rd+rdl > len(m) {
			return r, true
		}
		if ttl < r.TTL {
			r.TTL = ttl
		}
		switch typ {
		case TypeCNAME:
			if t, _, ok := readName(m, rd); ok {
				if t, ok := filterName(t); ok {
					r.CNAMEs = append(r.CNAMEs, t)
				}
			}
		case TypeA:
			if rdl == 4 {
				r.Addrs = append(r.Addrs, netip.AddrFrom4([4]byte(m[rd:rd+4])))
			}
		case TypeAAAA:
			if rdl == 16 {
				r.Addrs = append(r.Addrs, netip.AddrFrom16([16]byte(m[rd:rd+16])))
			}
		case TypeHTTPS, TypeSVCB:
			if svcbHasECH(m[rd : rd+rdl]) {
				r.ECH = true
			}
		}
		off = rd + rdl
	}
	if r.TTL == ^uint32(0) {
		r.TTL = 0
	}
	return r, true
}

// svcbHasECH walks SvcParams (RFC 9460 2.2): priority(2), target name
// (uncompressed), then key(2) len(2) value. Key 5 is "ech".
func svcbHasECH(rd []byte) bool {
	if len(rd) < 3 {
		return false
	}
	_, off, ok := readName(rd, 2)
	if !ok {
		return false
	}
	for off+4 <= len(rd) {
		k := binary.BigEndian.Uint16(rd[off:])
		l := int(binary.BigEndian.Uint16(rd[off+2:]))
		if k == 5 {
			return true
		}
		off += 4 + l
	}
	return false
}

// CutShort makes a "truncated" answer without records of m, the beginning of
// an answer to one question: whoever asked asks again over TCP.
func CutShort(m []byte) ([]byte, bool) {
	r, ok := ParseResponse(m)
	if !ok {
		return nil, false
	}
	out := append([]byte(nil), m[:r.Q.End]...)
	out[2] |= 0x02 // TC
	clear(out[6:12])
	return out, true
}
