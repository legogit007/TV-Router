//go:build boringssl

package accel

import (
	"bytes"
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/legogit007/tv-router/golib/internal/boringssl"
	"golang.org/x/crypto/chacha20poly1305"
)

var (
	key   = bytes.Repeat([]byte{7}, 32)
	nonce = make([]byte, 12)
)

func panics(f func()) (did bool) {
	defer func() { did = recover() != nil }()
	f()
	return
}

// The package behaves as Go's does with every arrangement of buffers.
func TestBuffers(t *testing.T) {
	a, _ := chacha20poly1305.New(key)
	msg := []byte("a message longer than one ChaCha20 block, so that more than one is used here")
	n := len(msg)
	want := a.Seal(nil, nonce, msg, nil)

	if got := a.Seal([]byte("head"), nonce, msg, nil); !bytes.Equal(got, append([]byte("head"), want...)) {
		t.Error("not added after what was there")
	}
	// The nonce just before the message, as some protocols send it, and in the way.
	buf := append(bytes.Clone(nonce), msg...)
	if got := a.Seal(buf[:12], buf[:12], buf[12:], nil); !bytes.Equal(got[12:], want) {
		t.Error("nonce in front")
	}
	buf = make([]byte, n+16)
	if got := a.Seal(buf[:0], buf[n:n+12], msg, nil); !bytes.Equal(got, want) {
		t.Error("nonce under the tag")
	}
	// Opened over its own tag, which Go allows.
	buf = make([]byte, 2*n+16)
	copy(buf, want)
	if got, err := a.Open(buf[n:n], nonce, buf[:n+16], nil); err != nil || !bytes.Equal(got, msg) {
		t.Error("opened over the tag:", err)
	}
	if !panics(func() { a.Seal(buf[1:1], nonce, buf[:n], nil) }) || !panics(func() { a.Open(buf[1:1], nonce, buf[:n+16], nil) }) ||
		!panics(func() { a.Seal(buf[:0], nonce, msg, buf[:5]) }) || !panics(func() { a.Seal(nil, nonce[1:], msg, nil) }) {
		t.Error("a mistake with buffers went unnoticed")
	}
	if _, err := a.Open(nil, nonce, want[:15], nil); err == nil {
		t.Error("opened less than a tag")
	}
}

// XChaCha20-Poly1305 goes through the same functions, with a key of its own.
func TestLongNonce(t *testing.T) {
	long, msg := bytes.Repeat([]byte{3}, 24), bytes.Repeat([]byte("message"), 100)
	seal := func() []byte {
		a, _ := chacha20poly1305.NewX(key)
		return a.Seal(nil, long, msg, long)
	}
	fast := seal()
	chacha20poly1305.SetFast(nil, nil)
	plain := seal()
	chacha20poly1305.SetFast(boringssl.Seal, boringssl.Open)
	if !bytes.Equal(fast, plain) {
		t.Fatal("not the same as Go's")
	}
	a, _ := chacha20poly1305.NewX(key)
	if got, err := a.Open(nil, long, fast, long); err != nil || !bytes.Equal(got, msg) {
		t.Fatal("not opened:", err)
	}
}

// Many goroutines at once with the scheduler and collector interrupting them.
func TestBusy(t *testing.T) {
	stop := time.Now().Add(3 * time.Second)
	var wg sync.WaitGroup
	for g := range 16 {
		wg.Go(func() {
			k := bytes.Repeat([]byte{byte(g)}, 32)
			a, _ := chacha20poly1305.New(k)
			for i := 0; time.Now().Before(stop); i++ {
				msg := bytes.Repeat([]byte{byte(i)}, i%1500)
				b := append(make([]byte, 0, len(msg)+16), msg...)
				b = a.Seal(b[:0], nonce, b, k)
				got, err := a.Open(b[:0], nonce, b, k)
				if err != nil || !bytes.Equal(got, msg) {
					t.Error("changed on the way:", err)
					return
				}
				if i%64 == 0 {
					runtime.GC()
				}
			}
		})
	}
	wg.Wait()
}

func BenchmarkAEAD(b *testing.B) {
	for _, n := range []int{40, 200, 1420} {
		for _, who := range []string{"go", "boringssl"} {
			for _, what := range []string{"seal", "open"} {
				b.Run(fmt.Sprintf("%d/%s/%s", n, what, who), func(b *testing.B) {
					if who == "go" {
						chacha20poly1305.SetFast(nil, nil)
						defer chacha20poly1305.SetFast(boringssl.Seal, boringssl.Open)
					}
					a, _ := chacha20poly1305.New(key)
					msg := make([]byte, n)
					sealed := a.Seal(nil, nonce, msg, nil)
					out := make([]byte, 0, n+16)
					b.SetBytes(int64(n))
					b.ReportAllocs()
					for b.Loop() {
						if what == "seal" {
							a.Seal(out, nonce, msg, nil)
						} else if _, err := a.Open(out, nonce, sealed, nil); err != nil {
							b.Fatal(err)
						}
					}
				})
			}
		}
	}
}
