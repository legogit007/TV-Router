package filter

import (
	"testing"

	"github.com/legogit007/tv-router/golib/internal/quictest"
)

func FuzzParseList(f *testing.F) {
	f.Add("ads.example.com\n0.0.0.0 a.b\n||c.d^\n*.e.f\n")
	f.Fuzz(func(t *testing.T, s string) {
		l, _, _, err := ParseList(s)
		if err == nil {
			l.Match("a.b.c.d")
		}
	})
}

func FuzzDNS(f *testing.F) {
	m := query("ads.example.com", TypeA)
	f.Add(m)
	q, _ := ParseQuery(m)
	f.Add(Answer(m, q, NullIP))
	f.Fuzz(func(t *testing.T, b []byte) {
		if q, ok := ParseQuery(b); ok {
			for _, mode := range []BlockMode{NullIP, NXDomain, NoData} {
				if _, ok := ParseResponse(Answer(b, q, mode)); !ok {
					t.Fatal("own answer unparseable")
				}
			}
		}
		ParseResponse(b)
	})
}

func FuzzTLS(f *testing.F) {
	f.Add(realClientHello(f, "a.example.com"))
	f.Fuzz(func(t *testing.T, b []byte) {
		ParseTLSRecords(b)
		ParseHandshake(b)
	})
}

func FuzzQUIC(f *testing.F) {
	f.Add(quictest.SealInitial([]byte{1, 2, 3, 4, 5, 6, 7, 8}, quictest.CryptoFrame(0, []byte{1, 0, 0, 1, 0})))
	f.Fuzz(func(t *testing.T, b []byte) {
		if q, err := ParseQUICInitial(b); err == nil {
			ParseHandshake(AssembleCrypto(q.Crypto))
		}
		_, _ = readFrames(b, map[uint64][]byte{}) // only "never panics" is checked
	})
}
