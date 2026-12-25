// Package wgtest runs WireGuard and AmneziaWG servers for tests, and a relay
// that measures the packets between a client and a server.
package wgtest

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"

	"github.com/legogit007/tv-router/golib/internal/testnet"
	"github.com/legogit007/tv-router/golib/internal/wgengine"
)

const maxDown = 16 << 20 // bytes one /down may ask for

// Conf runs a server and returns a client config for it. The server answers
// http://10.0.0.1/ on ports 80 and 81 with exit, and /down?bytes=N with N
// bytes. settings are the server's own AmneziaWG settings as UAPI lines; with
// none it is a plain WireGuard server. iface and peer are extra lines for the
// client config.
func Conf(t testing.TB, exit, settings, iface, peer string) (conf, port string) {
	t.Helper()
	cPriv, cPub := key(t)
	sPriv, sPub := key(t)
	tunDev, tnet, err := testnet.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	dev := wgengine.New(tunDev, settings != "", func(string, ...any) {})
	t.Cleanup(dev.Close)
	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=0\n%spublic_key=%s\nallowed_ip=10.0.0.2/32\n",
		hex.EncodeToString(sPriv), settings, hex.EncodeToString(cPub))); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	dump, err := dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(dump, "\n") {
		if v, ok := strings.CutPrefix(line, "listen_port="); ok {
			port = v
		}
	}
	for _, p := range []int{80, 81} {
		ln, err := tnet.ListenTCP(&net.TCPAddr{Port: p})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() { // returns when the listener closes
			_ = http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { // #nosec G114 -- a test's own client
				_, _ = io.Copy(io.Discard, r.Body) // closing with unread data would reset the connection
				if r.URL.Path == "/down" {
					n, err := strconv.Atoi(r.URL.Query().Get("bytes"))
					if err != nil || n < 0 || n > maxDown {
						http.Error(w, "bad size", http.StatusBadRequest)
						return
					}
					// In pieces: a client that goes leaves this waiting for minutes.
					for piece := make([]byte, 32<<10); n > 0 && err == nil; n -= len(piece) {
						_, err = w.Write(piece[:min(n, len(piece))]) // #nosec G705 -- zeros
					}
					return
				}
				_, _ = io.WriteString(w, exit)
			}))
		}()
	}
	b64 := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\nDNS = 10.0.0.1\n%s\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:%s\n%s\n",
		b64(cPriv), iface, b64(sPub), port, peer), port
}

// WithSecondPeer adds a peer that doesn't answer to conf.
func WithSecondPeer(t testing.TB, conf string) string {
	t.Helper()
	_, pub := key(t)
	return conf + "\n[Peer]\nPublicKey = " + base64.StdEncoding.EncodeToString(pub) + "\nAllowedIPs = 10.9.0.0/16\nEndpoint = 127.0.0.1:9\n"
}

func key(t testing.TB) (priv, pub []byte) {
	t.Helper()
	priv = make([]byte, 32)
	if _, err := rand.Read(priv); err != nil {
		t.Fatal(err)
	}
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

// Relay passes UDP packets between clients and a server until the test ends.
type Relay struct {
	Port string
	// The largest packet seen from a client and from the server.
	Up, Down atomic.Int64
	// Mute drops everything, like a server that went away.
	Mute atomic.Bool

	mu    sync.Mutex
	first [][]byte
}

// First returns copies of the first packets clients sent.
func (r *Relay) First() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([][]byte(nil), r.first...)
}

// CheckDisguised waits for the first n packets clients sent and fails if one
// is a plain WireGuard handshake.
func (r *Relay) CheckDisguised(t testing.TB, n int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for len(r.First()) < n {
		if time.Now().After(deadline) {
			t.Fatalf("only %d packets sent", len(r.First()))
		}
		time.Sleep(5 * time.Millisecond)
	}
	for i, p := range r.First() {
		if len(p) == 148 && bytes.HasPrefix(p, []byte{1, 0, 0, 0}) {
			t.Fatalf("packet %d is a plain WireGuard handshake", i+1)
		}
	}
}

// NewRelay starts a relay to the server on port of this machine.
func NewRelay(t testing.TB, port string) *Relay {
	t.Helper()
	in, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	server, err := net.ResolveUDPAddr("udp4", "127.0.0.1:"+port)
	if err != nil {
		t.Fatal(err)
	}
	out, err := net.DialUDP("udp4", nil, server)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []*net.UDPConn{in, out} {
		_ = c.SetReadBuffer(4 << 20) // a dropped packet only slows the test
	}
	r := &Relay{Port: strconv.Itoa(in.LocalAddr().(*net.UDPAddr).Port)}
	var client atomic.Pointer[net.UDPAddr]
	var wg sync.WaitGroup
	wg.Go(func() {
		b := make([]byte, 65535)
		for {
			n, from, err := in.ReadFromUDP(b)
			if err != nil {
				return
			}
			if r.Mute.Load() {
				continue
			}
			client.Store(from)
			r.Up.Store(max(r.Up.Load(), int64(n)))
			r.mu.Lock()
			if len(r.first) < 32 {
				r.first = append(r.first, append([]byte(nil), b[:n]...))
			}
			r.mu.Unlock()
			_, _ = out.Write(b[:n])
		}
	})
	wg.Go(func() {
		b := make([]byte, 65535)
		for {
			n, err := out.Read(b)
			if err != nil {
				return
			}
			if r.Mute.Load() {
				continue
			}
			r.Down.Store(max(r.Down.Load(), int64(n)))
			if to := client.Load(); to != nil {
				_, _ = in.WriteToUDP(b[:n], to)
			}
		}
	})
	t.Cleanup(func() { _ = in.Close(); _ = out.Close(); wg.Wait() })
	return r
}
