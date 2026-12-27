// Package dnsmatch tells whether a DNS message answers a query, for all that
// ask DNS servers on behalf of apps.
package dnsmatch

import (
	"bytes"
	"encoding/binary"
)

const header = 12

// IsAnswer reports whether a is a response to q: it has q's ID and repeats q's
// question, which only some answers may leave out.
func IsAnswer(q, a []byte) bool {
	if len(q) < header || len(a) < header || a[0] != q[0] || a[1] != q[1] || a[2]&0x80 == 0 {
		return false
	}
	asked, got := binary.BigEndian.Uint16(q[4:]), binary.BigEndian.Uint16(a[4:])
	name, kind, ok := question(q)
	switch {
	case asked != 0 && !ok:
		return true // several questions, or one that can't be read: the app's to judge
	case asked == 0 || got == 0:
		// Some servers leave the question out of an error, of an answer cut
		// short, and of any answer to something other than a lookup.
		return got == 0 && (asked == 0 || a[3]&0xf != 0 || a[2]&0x02 != 0 || q[2]&0x78 != 0)
	}
	name2, kind2, ok := question(a)
	return ok && equalNames(name, name2) && bytes.Equal(kind, kind2)
}

// question returns the name in m's one question, and the type and class. Not
// ok if there isn't exactly one, or if its name points elsewhere: a server may
// well spell such a name out.
func question(m []byte) (name, kind []byte, ok bool) {
	if binary.BigEndian.Uint16(m[4:]) != 1 {
		return nil, nil, false
	}
	for i := header; i < len(m) && m[i] < 0x40; i += 1 + int(m[i]) {
		if m[i] == 0 {
			i++
			if i+4 > len(m) {
				break
			}
			return m[header:i], m[i : i+4], true
		}
	}
	return nil, nil, false
}

// equalNames compares two names. Some apps mix capitals into a name and some
// servers don't keep them, so case doesn't count: that of ASCII letters, as
// DNS knows no other. The lengths of labels are too small to be letters.
func equalNames(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if lower(a[i]) != lower(b[i]) {
			return false
		}
	}
	return true
}

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		c += 'a' - 'A'
	}
	return c
}
