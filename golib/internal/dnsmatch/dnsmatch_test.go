package dnsmatch

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/legogit007/tv-router/golib/filter"
	"github.com/legogit007/tv-router/golib/internal/proxytest"
)

func TestIsAnswer(t *testing.T) {
	addr := netip.MustParseAddr("203.0.113.80")
	q := proxytest.Query(0x1234, "wWw.a.example", 1)
	good := proxytest.AnswerA(q, addr)
	to := func(id uint16, name string, qtype uint16) []byte {
		return proxytest.AnswerA(proxytest.Query(id, name, qtype), addr)
	}
	with := func(b []byte, at int, v ...byte) []byte {
		b = bytes.Clone(b)
		copy(b[at:], v)
		return b
	}
	// bare is an answer that is a header only.
	bare := func(flags, rcode byte) []byte { return []byte{0x12, 0x34, 0x80 | flags, rcode, 0, 0, 0, 0, 0, 0, 0, 0} }
	class := len(q) - 1
	root := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1}
	noQuestion := with(q[:header], 4, 0, 0)
	two := with(append(bytes.Clone(q), q[header:]...), 4, 0, 2)
	unreadable := q[:len(q)-6]
	update := with(q, 2, 5<<3)
	pointing := append(bytes.Clone(q[:header]), 1, 'a', 0xc0, 4, 0, 1, 0, 1) // ends at a zero in the header
	kelvin := proxytest.Query(0x1234, "\u212a.example", 1)                   // K in Unicode, not in DNS

	for name, c := range map[string]struct {
		q, a []byte
		want bool
	}{
		"the answer":                 {q, good, true},
		"the root":                   {root, proxytest.AnswerA(root, addr), true},
		"another ID":                 {q, to(0x1235, "wWw.a.example", 1), false},
		"the query itself":           {q, q, false},
		"another name":               {q, to(0x1234, "www.b.example", 1), false},
		"a longer name":              {q, to(0x1234, "x.www.a.example", 1), false},
		"a shorter name":             {q, to(0x1234, "a.example", 1), false},
		"a dot inside a label":       {q, with(good, header, 5, 'w', 'w', 'w', '.', 'a'), false},
		"another type":               {q, to(0x1234, "wWw.a.example", 28), false},
		"another class":              {q, with(good, class, 3), false},
		"a type of the same case":    {proxytest.Query(1, "a.example", 0x41), to(1, "a.example", 0x61), false},
		"the root asked, other name": {root, with(to(0, "a.example", 2), 0, root[0], root[1]), false},

		"small letters":       {q, to(0x1234, "www.a.example", 1), true},
		"capitals":            {q, to(0x1234, "WWW.A.EXAMPLE", 1), true},
		"only ASCII has case": {kelvin, to(0x1234, "\u212b.example", 1), false},
		"not letters": {
			proxytest.Query(0x1234, "a[.example", 1), to(0x1234, "a{.example", 1), false,
		},

		"refused":                       {q, with(good, 3, 5), true},
		"refused, another name":         {q, with(to(0x1234, "b.example", 1), 3, 5), false},
		"bad format without question":   {q, bare(0, 1), true},
		"failure without question":      {q, bare(0, 2), true},
		"unknown kind without question": {q, bare(0, 4), true},
		"refused without question":      {q, bare(0, 5), true},
		"cut short without question":    {q, bare(2, 0), true},
		"success without question":      {q, bare(0, 0), false},
		"success without, to an update": {update, bare(5<<3, 0), true},

		"nothing":                  {q, nil, false},
		"half a header":            {q, good[:header-1], false},
		"question missing":         {q, good[:header], false},
		"question cut in the name": {q, good[:header+6], false},
		"question cut in the type": {q, good[:class-2], false},
		"two questions":            {q, with(two, 2, 0x81), false},
		"a name that points":       {q, with(good, header, 0xc0, 12), false},
		"a label of no kind":       {q, with(good, header, 0x40), false},

		"no question asked, none back": {noQuestion, bare(0, 0), true},
		"no question asked, one back":  {noQuestion, good, false},
		"no question asked, a cut one": {noQuestion, good[:header+3], false},
		"two asked, refused":           {two, bare(0, 1), true},
		"two asked, two back":          {two, with(two, 2, 0x81), true},
		"unreadable asked, came back":  {unreadable, with(unreadable, 2, 0x81, 1), true},
		"unreadable asked, another ID": {unreadable, with(unreadable, 0, 9, 9, 0x81, 1), false},
		"pointing asked, spelled out":  {pointing, append(with(q[:header], 2, 0x81), 1, 'a', 0, 0, 1, 0, 1), true},
		"pointing asked, another ID":   {pointing, with(pointing, 0, 9, 9, 0x81), false},
		"no query":                     {q[:5], good, false},
	} {
		if got := IsAnswer(c.q, c.a); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// Whatever is sent and comes back: an answer has the query's ID and, where the
// filter can read both, its question. A good answer always counts.
func FuzzIsAnswer(f *testing.F) {
	addr := netip.MustParseAddr("203.0.113.80")
	q := proxytest.Query(7, "wWw.a.example", 1)
	f.Add(q, proxytest.AnswerA(q, addr))
	f.Add(q, proxytest.AnswerA(proxytest.Query(7, "www.a.example", 1), addr))
	f.Add(q, []byte{0, 7, 0x81, 5, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Add(append(bytes.Clone(q[:header]), 1, 'a', 0xc0, 4, 0, 1, 0, 1), q)
	f.Fuzz(func(t *testing.T, q, a []byte) {
		asked, readable := filter.ParseQuery(q)
		if readable && !IsAnswer(q, proxytest.AnswerA(q, addr)) {
			t.Error("a good answer doesn't count")
		}
		if !IsAnswer(q, a) {
			return
		}
		if !bytes.Equal(q[:2], a[:2]) || a[2]&0x80 == 0 {
			t.Error("another ID, or no response")
		}
		if r, ok := filter.ParseResponse(a); ok && readable &&
			(r.Q.Raw != asked.Raw || r.Q.Type != asked.Type || r.Q.Class != asked.Class) {
			t.Errorf("asked %+v, answered %+v", asked, r.Q)
		}
	})
}
