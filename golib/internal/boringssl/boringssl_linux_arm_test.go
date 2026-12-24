package boringssl

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/rand/v2"
	"os"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Project Wycheproof's vectors, which include RFC 8439's and forged tags.
func TestWycheproof(t *testing.T) {
	data, err := os.ReadFile("src/third_party/wycheproof_testvectors/chacha20_poly1305_test.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		TestGroups []struct {
			IvSize int
			Tests  []struct {
				TcID                               int
				Key, Iv, Aad, Msg, Ct, Tag, Result string
			}
		}
	}
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	ran := 0
	for _, g := range v.TestGroups {
		if g.IvSize != 96 {
			continue // only 12-byte nonces reach this package
		}
		for _, c := range g.Tests {
			ran++
			key, nonce, ad, msg := [32]byte(unhex(t, c.Key)), unhex(t, c.Iv), unhex(t, c.Aad), unhex(t, c.Msg)
			sealed := append(unhex(t, c.Ct), unhex(t, c.Tag)...)
			opened := bytes.Repeat([]byte{0xAA}, len(msg))
			if ok := Open(opened, &key, nonce, sealed, ad); ok != (c.Result == "valid") {
				t.Errorf("%d: open gave %v for a %s one", c.TcID, ok, c.Result)
			} else if !ok {
				msg = make([]byte, len(msg))
			}
			if !bytes.Equal(opened, msg) {
				t.Errorf("%d: opened to %x", c.TcID, opened)
			}
			if c.Result != "valid" {
				continue
			}
			got := make([]byte, len(sealed))
			if !Seal(got, &key, nonce, msg, ad) || !bytes.Equal(got, sealed) {
				t.Errorf("%d: sealed to %x", c.TcID, got)
			}
		}
	}
	if ran < 250 {
		t.Errorf("only %d vectors ran", ran)
	}
}

// Every length a packet can have, at every alignment, against Go's own.
func TestSameAsGo(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	random := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		return b
	}
	for n := range 2100 {
		key, nonce, msg, ad := [32]byte(random(32)), random(12), random(n), random(n%40)
		reference, _ := chacha20poly1305.New(key[:])
		want := reference.Seal(nil, nonce, msg, ad)
		at := n % 17
		buf := make([]byte, at+n+overhead)
		in, out := buf[at:at+n], buf[at:]
		copy(in, msg)
		if !Seal(out, &key, nonce, in, ad) || !bytes.Equal(out, want) {
			t.Fatalf("%d bytes: sealed differently", n)
		}
		out[r.IntN(len(out))] ^= 1 << r.IntN(8)
		forged := bytes.Clone(out)
		if Open(out[:n], &key, nonce, forged, ad) || !bytes.Equal(out[:n], make([]byte, n)) {
			t.Fatalf("%d bytes: a changed one was opened, or left something behind", n)
		}
		copy(out, want)
		if !Open(out[:n], &key, nonce, out, ad) || !bytes.Equal(out[:n], msg) {
			t.Fatalf("%d bytes: not opened in place", n)
		}
	}
}

func TestWrongSizes(t *testing.T) {
	var key [32]byte
	nonce := make([]byte, 12)
	if Seal(make([]byte, 15), &key, nonce, nil, nil) || Seal(make([]byte, 16), &key, nonce[1:], nil, nil) ||
		Open(nil, &key, nonce, make([]byte, 15), nil) || Open(nil, &key, nonce[1:], make([]byte, 16), nil) {
		t.Error("a wrong size was taken")
	}
}
