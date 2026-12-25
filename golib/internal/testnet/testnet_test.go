package testnet

import (
	"net/netip"
	"testing"
	"time"

	"github.com/legogit007/tv-router/golib/internal/leakcheck"
)

func TestMain(m *testing.M) { leakcheck.Main(m) }

// The stack may still be sending when a test closes its device, which mustn't
// end the test binary.
func TestCloseWhileSending(t *testing.T) {
	dev, apps, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.0.0.2")}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	c, err := apps.Dial("udp", "10.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		for err := error(nil); err == nil; { // nobody reads dev, so this waits
			_, err = c.Write([]byte("x"))
		}
	}()
	time.Sleep(100 * time.Millisecond)
	_ = dev.Close()
	_ = c.Close()
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("still sending after Close")
	}
}
