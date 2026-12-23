package filter

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/legogit007/tv-router/golib/internal/quictest"
)

// Every parser here reads bytes an app or a resolver sent. The fuzz targets
// prove they never panic; these tests pin what each one decides for the
// malformed inputs it must turn away, so a change that starts accepting one
// fails here.

func TestParseQueryRejects(t *testing.T) {
	good := query("ads.example.com", TypeA)
	edit := func(f func(m []byte) []byte) []byte { return f(append([]byte(nil), good...)) }
	for name, m := range map[string][]byte{
		"shorter than a header": good[:11],
		"longer than 4096":      append(append([]byte(nil), good...), make([]byte, 4096)...),
		"a response":            edit(func(m []byte) []byte { m[2] |= 0x80; return m }),
		"opcode not QUERY":      edit(func(m []byte) []byte { m[2] |= 2 << 3; return m }),
		"no question":           edit(func(m []byte) []byte { m[5] = 0; return m }),
		"two questions":         edit(func(m []byte) []byte { m[5] = 2; return m }),
		"compressed question":   edit(func(m []byte) []byte { m[12] = 0xc0; return m }),
		"label past the end":    edit(func(m []byte) []byte { m[12] = 60; return m[:20] }),
		"no type or class":      good[:len(good)-4],
		"root name":             append([]byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0}, 0, 1, 0, 1),
		"not a host name":       query("bad name.example", TypeA),
		"obsolete label type":   edit(func(m []byte) []byte { m[12] = 0x40; return m }),
	} {
		if q, ok := ParseQuery(m); ok {
			t.Errorf("%s: accepted as %+v", name, q)
		}
	}
	// A name over 255 bytes is refused by the reader itself.
	long := []byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for range 5 {
		long = append(long, 63)
		long = append(long, bytes.Repeat([]byte{'a'}, 63)...)
	}
	long = append(long, 0, 0, 1, 0, 1)
	if _, ok := ParseQuery(long); ok {
		t.Error("a 319-byte name accepted")
	}
}

// response builds a response to name/typ holding the given answer records
// (each already encoded: name, type, class, TTL, rdlength, rdata).
func response(name string, typ uint16, answers ...[]byte) []byte {
	m := query(name, typ)
	binary.BigEndian.PutUint16(m[2:], 0x8180)
	binary.BigEndian.PutUint16(m[6:], uint16(len(answers)))
	for _, a := range answers {
		m = append(m, a...)
	}
	return m
}

// rr encodes one answer record whose name points at the question.
func rr(typ uint16, ttl uint32, rdata []byte) []byte {
	b := []byte{0xc0, 12}
	b = binary.BigEndian.AppendUint16(b, typ)
	b = binary.BigEndian.AppendUint16(b, 1)
	b = binary.BigEndian.AppendUint32(b, ttl)
	b = binary.BigEndian.AppendUint16(b, uint16(len(rdata)))
	return append(b, rdata...)
}

func TestParseResponse(t *testing.T) {
	a := rr(TypeA, 300, []byte{192, 0, 2, 1})
	aaaa := rr(TypeAAAA, 60, append([]byte{0x20, 1, 0x0d, 0xb8}, make([]byte, 12)...))
	r, ok := ParseResponse(response("cdn.example", TypeA, a, aaaa, rr(TypeA, 5, []byte{1, 2, 3})))
	if !ok || len(r.Addrs) != 2 || r.Addrs[0].String() != "192.0.2.1" || r.Addrs[1].String() != "2001:db8::" {
		t.Fatalf("addresses: %+v %v", r, ok)
	}
	if r.TTL != 5 { // the smallest TTL, even of a record whose data is unusable
		t.Fatalf("TTL %d, want 5", r.TTL)
	}
	// A record cut short keeps what came before it.
	full := response("cdn.example", TypeA, a, a)
	if r, ok := ParseResponse(full[:len(full)-3]); !ok || len(r.Addrs) != 1 {
		t.Fatalf("truncated answer: %+v %v", r, ok)
	}
	// No answers: TTL 0, not the "none seen" sentinel.
	if r, ok := ParseResponse(response("cdn.example", TypeA)); !ok || r.TTL != 0 {
		t.Fatalf("empty answer: %+v %v", r, ok)
	}
	// A CNAME whose target isn't a host name is skipped, not trusted.
	bad := rr(TypeCNAME, 60, []byte{3, 'a', ' ', 'b', 0})
	if r, ok := ParseResponse(response("cdn.example", TypeA, bad)); !ok || len(r.CNAMEs) != 0 {
		t.Fatalf("bad CNAME target: %+v %v", r, ok)
	}

	good := response("cdn.example", TypeA, a)
	edit := func(f func(m []byte) []byte) []byte { return f(append([]byte(nil), good...)) }
	for name, m := range map[string][]byte{
		"shorter than a header": good[:11],
		"a query":               edit(func(m []byte) []byte { m[2] &^= 0x80; return m }),
		"two questions":         edit(func(m []byte) []byte { m[5] = 2; return m }),
		"question cut short":    good[:12+5],
		"no type or class":      good[:12+13],
		"not a host name":       response("a b.example", TypeA),
	} {
		if _, ok := ParseResponse(m); ok {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSVCBHasECH(t *testing.T) {
	for name, tc := range map[string]struct {
		rd   []byte
		want bool
	}{
		"ech after alpn":      {[]byte{0, 1, 0, 0, 1, 0, 3, 2, 'h', '2', 0, 5, 0, 1, 0xaa}, true},
		"alpn only":           {[]byte{0, 1, 0, 0, 1, 0, 3, 2, 'h', '2'}, false},
		"named target":        {[]byte{0, 1, 3, 'c', 'd', 'n', 0, 0, 5, 0, 0}, true},
		"too short":           {[]byte{0, 1}, false},
		"target past the end": {[]byte{0, 1, 9, 'a'}, false},
		"param cut short":     {[]byte{0, 1, 0, 0, 5, 0}, false},
	} {
		if got := svcbHasECH(tc.rd); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

func TestReadNamePointers(t *testing.T) {
	// "b" then a pointer to "example" earlier in the message.
	m := []byte{7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 1, 'b', 0xc0, 0}
	if name, end, ok := readName(m, 9); !ok || name != "b.example" || end != len(m) {
		t.Fatalf("got %q %d %v", name, end, ok)
	}
	for name, m := range map[string][]byte{
		"pointer cut short": {0xc0},
		"pointer chain":     {0xc0, 2, 0xc0, 0},
		"past the end":      {3, 'a'},
		"no terminator":     {1, 'a'},
	} {
		if _, _, ok := readName(m, 0); ok {
			t.Errorf("%s: accepted", name)
		}
	}
}

// record wraps a handshake message in one TLS handshake record.
func record(hs []byte) []byte {
	return append([]byte{22, 3, 1, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}

func TestTLSRejects(t *testing.T) {
	ch := realClientHello(t, "a.example")
	hs := ch[5:]
	for name, tc := range map[string]struct {
		b    []byte
		want HelloResult
	}{
		"alert record":               {[]byte{21, 3, 3, 0, 2, 2, 40}, HelloNotTLS},
		"one byte, not handshake":    {[]byte{23}, HelloNotTLS},
		"one byte of a handshake":    {[]byte{22}, HelloNeedMore},
		"empty record":               {[]byte{22, 3, 1, 0, 0}, HelloNotTLS},
		"record over the size limit": {[]byte{22, 3, 1, 0x42, 0x01}, HelloNotTLS},
		"not a ClientHello":          {record([]byte{2, 0, 0, 40}), HelloNotTLS},
		"hello too short":            {record([]byte{1, 0, 0, 10}), HelloNotTLS},
		"hello over 64 KiB":          {record([]byte{1, 1, 0, 1}), HelloNotTLS},
		"application data after":     {append(append([]byte(nil), ch...), 23, 3, 3, 0, 1, 0), HelloOK},
	} {
		if _, got := ParseTLSRecords(tc.b); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	// The same ClientHello split over several small records is put back together.
	var split []byte
	for rest := hs; len(rest) > 0; {
		n := min(len(rest), 100)
		split = append(split, record(rest[:n])...)
		rest = rest[n:]
	}
	if h, res := ParseTLSRecords(split); res != HelloOK || h.SNI != "a.example" {
		t.Fatalf("split records: %+v %v", h, res)
	}
	// Built at run time, as packet data is: gosec's G602 carries the fixed
	// length of a slice literal into the callee and reports its guarded
	// indexing as out of range.
	if _, res := ParseHandshake(append([]byte(nil), 2)); res != HelloNotTLS {
		t.Fatalf("one byte of a ServerHello: %v", res)
	}
	// A ClientHello whose lengths point past its own end.
	bad := append([]byte(nil), hs...)
	bad[4+2+32] = 0xff // session id length
	if _, res := ParseHandshake(bad); res != HelloNotTLS {
		t.Fatalf("bad session id length: %v", res)
	}
}

// cryptoHello is the CRYPTO data the QUIC tests look for after other frames.
var cryptoHello = []byte("hello")

func TestReadFrames(t *testing.T) {
	crypto := quictest.CryptoFrame(0, cryptoHello)
	for name, tc := range map[string]struct {
		p       []byte
		ok      bool
		hasData bool
	}{
		"padding and ping":         {append([]byte{0, 0, 1}, crypto...), true, true},
		"ack, one range":           {append([]byte{0x02, 5, 0, 0, 1}, crypto...), true, true},
		"ack, two more ranges":     {append([]byte{0x02, 9, 0, 2, 1, 1, 1, 1, 1}, crypto...), true, true},
		"ack with ECN counts":      {append([]byte{0x03, 5, 0, 0, 1, 7, 8, 9}, crypto...), true, true},
		"ack with 2-byte varints":  {append([]byte{0x02, 0x40, 5, 0x40, 1, 0, 0x40, 2}, crypto...), true, true},
		"ack cut short":            {[]byte{0x02, 5}, false, false},
		"ack, too many ranges":     {[]byte{0x02, 5, 0, 0x41, 1, 0}, false, false},
		"ack ranges cut short":     {[]byte{0x02, 5, 0, 2, 1, 1}, false, false},
		"ack ECN cut short":        {[]byte{0x03, 5, 0, 0, 1, 7}, false, false},
		"connection close first":   {append([]byte{0x1c}, crypto...), true, false},
		"other frame first":        {append([]byte{0x08}, crypto...), true, false},
		"crypto cut short":         {crypto[:len(crypto)-1], false, false},
		"crypto offset over limit": {quictest.CryptoFrame(1<<16+1, cryptoHello), false, false},
		"crypto without length":    {[]byte{0x06, 0}, false, false},
		"crypto without offset":    {[]byte{0x06}, false, false},
	} {
		m := map[uint64][]byte{}
		_, err := readFrames(tc.p, m)
		if (err == nil) != tc.ok || bytes.Equal(m[0], cryptoHello) != tc.hasData {
			t.Errorf("%s: err %v, crypto %q", name, err, m[0])
		}
	}
	// At most 64 CRYPTO frames are kept from one packet.
	var many []byte
	for i := range 100 {
		many = append(many, quictest.CryptoFrame(i, []byte{1})...)
	}
	m := map[uint64][]byte{}
	if _, err := readFrames(many, m); err != nil || len(m) != 64 {
		t.Fatalf("kept %d frames (%v)", len(m), err)
	}
}

func TestParseQUICInitialRejects(t *testing.T) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	good := quictest.SealInitial(dcid, quictest.CryptoFrame(0, cryptoHello))
	edit := func(f func(b []byte) []byte) []byte { return f(append([]byte(nil), good...)) }
	for name, b := range map[string][]byte{
		"short header":           edit(func(b []byte) []byte { b[0] &^= 0x80; return b }),
		"too short":              good[:6],
		"unknown version":        edit(func(b []byte) []byte { b[4] = 9; return b }),
		"v1 Handshake packet":    edit(func(b []byte) []byte { b[0] |= 0x20; return b }),
		"DCID over 20 bytes":     edit(func(b []byte) []byte { b[5] = 21; return b }),
		"DCID past the end":      good[:5+1+4],
		"ends after DCID":        good[:5+1+8],
		"token length cut short": good[:5+1+8+1],
		"length cut short":       good[:5+1+8+2],
		"length under 20":        edit(func(b []byte) []byte { b[16], b[17] = 0x40, 19; return b }),
		"length past the end":    good[:len(good)-1],
		"wrong DCID":             edit(func(b []byte) []byte { b[6] ^= 1; return b }),
		"tampered payload":       edit(func(b []byte) []byte { b[len(b)-1] ^= 1; return b }),
	} {
		if _, err := ParseQUICInitial(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Version 2 has its own salt, labels and packet type bits.
	v2 := quictest.SealInitialVersion(quictest.V2, dcid, quictest.CryptoFrame(0, cryptoHello))
	q, err := ParseQUICInitial(v2)
	if err != nil || q.Version != QUICv2 || !bytes.Equal(q.Crypto[0], cryptoHello) {
		t.Fatalf("v2: %+v %v", q, err)
	}
	v2[0] &^= 0x30 // the v1 Initial type: a different packet in v2
	if _, err := ParseQUICInitial(v2); err == nil {
		t.Fatal("v2 packet with the v1 Initial type accepted")
	}
}

func TestAssembleCrypto(t *testing.T) {
	parts := map[uint64][]byte{0: []byte("ab"), 2: []byte("cd"), 9: []byte("zz")}
	if got := string(AssembleCrypto(parts)); got != "abcd" {
		t.Fatalf("got %q: only data contiguous from 0", got)
	}
	if got := AssembleCrypto(map[uint64][]byte{0: {}}); len(got) != 0 {
		t.Fatalf("an empty frame at 0: %q", got)
	}
	if AssembleCrypto(map[uint64][]byte{1: []byte("x")}) != nil {
		t.Fatal("nothing at offset 0 must give nothing")
	}
}

func TestListLimitsAndMerge(t *testing.T) {
	// A line longer than the scanner's buffer fails the whole file, so the
	// caller keeps the lists it had instead of loading part of one.
	if _, _, _, err := ParseList("a.example\n" + strings.Repeat("x", 5000) + "\n"); !errors.Is(err, bufio.ErrTooLong) {
		t.Fatalf("over-long line: %v", err)
	}
	var sb strings.Builder
	for i := range MaxAddrs + 1 {
		sb.WriteString("10.")
		sb.WriteString(strings.Join([]string{strconv.Itoa(i >> 16), strconv.Itoa(i >> 8 & 255), strconv.Itoa(i & 255)}, "."))
		sb.WriteByte('\n')
	}
	if _, _, _, _, err := ParseListAddrsReader(strings.NewReader(sb.String())); err == nil {
		t.Fatal("more than MaxAddrs addresses accepted")
	}

	a, _, _, _ := ParseList("a.example\nshared.example\n")
	b, _, _, _ := ParseList("b.example\nshared.example\n")
	m := Merge(a, nil, b)
	if m.Len() != 3 || m.Bytes() != 24 {
		t.Fatalf("merged %d entries, %d bytes", m.Len(), m.Bytes())
	}
	for _, d := range []string{"a.example", "x.b.example", "shared.example"} {
		if _, ok := m.Match(d); !ok {
			t.Errorf("%s missing after Merge", d)
		}
	}
	var none *List
	if none.Len() != 0 || Merge().Len() != 0 {
		t.Fatal("nil and empty lists have entries")
	}
	if _, ok := none.Match("a.example"); ok {
		t.Fatal("a nil list matched")
	}
	// The hosts-file forms with an IPv6 sink address are read too.
	l, kept, _, err := ParseList(":: v6sink.example\n::1 loop.example\n0.0.0.0 localhost\nexample\n")
	if err != nil || kept != 2 {
		t.Fatalf("kept %d (%v)", kept, err)
	}
	if _, ok := l.Match("v6sink.example"); !ok {
		t.Fatal(":: line not read")
	}
}
