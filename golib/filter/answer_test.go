package filter

import (
	"encoding/binary"
	"testing"
)

// ask is a lookup; with EDNS it has an OPT record, dnssec sets its DO bit.
func ask(typ uint16, edns, dnssec bool) []byte {
	m := []byte{0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	m = append(m, "\x03ads\x07example\x00"...)
	m = binary.BigEndian.AppendUint16(m, typ)
	m = append(m, 0, 1)
	if edns {
		m[11] = 1
		opt := []byte{0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0}
		if dnssec {
			opt[7] = 0x80
		}
		m = append(m, opt...)
	}
	return m
}

type answerRecord struct {
	typ, class uint16
	ttl        uint32
	data       []byte
}

// records reads the three sections after the question.
func records(t *testing.T, m []byte) (sections [3][]answerRecord) {
	t.Helper()
	_, off, ok := readName(m, 12)
	if !ok {
		t.Fatalf("bad question in %x", m)
	}
	off += 4
	for i := range sections {
		for range binary.BigEndian.Uint16(m[6+2*i:]) {
			if _, off, ok = readName(m, off); !ok || off+10 > len(m) {
				t.Fatalf("bad record in %x", m)
			}
			n := int(binary.BigEndian.Uint16(m[off+8:]))
			sections[i] = append(sections[i], answerRecord{binary.BigEndian.Uint16(m[off:]), binary.BigEndian.Uint16(m[off+2:]), binary.BigEndian.Uint32(m[off+4:]), m[off+10 : off+10+n]})
			off += 10 + n
		}
	}
	if off != len(m) {
		t.Fatalf("%d bytes left over in %x", len(m)-off, m)
	}
	return sections
}

func TestAnswerRecords(t *testing.T) {
	for _, c := range []struct {
		name         string
		typ          uint16
		mode         BlockMode
		edns, dnssec bool
		answers      int
	}{
		{"blocked A", TypeA, NullIP, false, false, 1},
		{"blocked A, EDNS", TypeA, NullIP, true, false, 1},
		{"blocked TXT, EDNS", 16, NullIP, true, true, 0},
		{"no IPv6", TypeAAAA, NoData, false, false, 0},
		{"no IPv6, EDNS", TypeAAAA, NoData, true, true, 0},
		{"no such name, EDNS", TypeA, NXDomain, true, false, 0},
	} {
		m := ask(c.typ, c.edns, c.dnssec)
		q, ok := ParseQuery(m)
		if !ok {
			t.Fatal("bad query")
		}
		s := records(t, Answer(m, q, c.mode))
		if len(s[0]) != c.answers || c.answers == 1 && s[0][0].ttl != BlockedTTL {
			t.Errorf("%s: answers %v", c.name, s[0])
		}
		// Without records, the SOA says how long to remember that.
		if c.answers == 1 && len(s[1]) != 0 || c.answers == 0 && len(s[1]) != 1 {
			t.Errorf("%s: authority %v", c.name, s[1])
		} else if c.answers == 0 {
			soa := s[1][0]
			if soa.typ != 6 || soa.class != 1 || soa.ttl != BlockedTTL || binary.BigEndian.Uint32(soa.data[len(soa.data)-4:]) != BlockedTTL {
				t.Errorf("%s: SOA %+v", c.name, soa)
			}
		}
		if !c.edns {
			if len(s[2]) != 0 {
				t.Errorf("%s: additional %v", c.name, s[2])
			}
			continue
		}
		if len(s[2]) != 1 || s[2][0].typ != 41 || s[2][0].class < 512 || s[2][0].ttl != uint32(b2i(c.dnssec))<<15 {
			t.Errorf("%s: OPT %v", c.name, s[2])
			continue
		}
		want := "" // the reason: filtered
		if c.mode != NoData {
			want = "\x00\x0f\x00\x02\x00\x11"
		}
		if string(s[2][0].data) != want {
			t.Errorf("%s: options %x", c.name, s[2][0].data)
		}
	}
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func TestMalformedQueries(t *testing.T) {
	one := ask(TypeA, false, false)
	none := append([]byte(nil), one[:12]...)
	none[5] = 0
	two := append(append([]byte(nil), one...), one[12:]...)
	two[5] = 2
	response := append([]byte(nil), two...)
	response[2] |= 0x80
	pointer := append([]byte(nil), one[:12]...)
	pointer = append(pointer, 0xc0, 18, 0, 1, 0, 1)
	pointer = append(pointer, one[12:len(one)-4]...)
	for name, c := range map[string]struct {
		m    []byte
		want bool
	}{"one": {one, false}, "none": {none, false}, "two": {two, true}, "two in a response": {response, false}, "short": {two[:11], false}, "a compressed name": {pointer, true}} {
		if got := Malformed(c.m); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	if e := FormatError(two); len(e) != 12 || string(e[:2]) != "\xab\xcd" || e[2] != 0x81 || e[3] != 1 || string(e[4:]) != "\x00\x00\x00\x00\x00\x00\x00\x00" {
		t.Errorf("error %x", e)
	}
}

// A name with characters that no list has is judged by the names it is under.
func TestOddNames(t *testing.T) {
	m := []byte("\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x08Bad name\x03ads\x07example\x00\x00\x01\x00\x01")
	q, ok := ParseQuery(m)
	if !ok || q.Name != "ads.example" || q.Raw != "bad name.ads.example" {
		t.Errorf("query: %+v, %v", q, ok)
	}
	m[2] |= 0x80
	if r, ok := ParseResponse(m); !ok || r.Q.Name != "ads.example" {
		t.Errorf("response: %+v, %v", r, ok)
	}
}
