package tvroute

import (
	"errors"
	"testing"
	"testing/synctest"

	"golang.zx2c4.com/wireguard/tun"
)

// failingTUN is a VPN interface that ends its reader when told to.
type failingTUN struct {
	tun.Device
	end chan func()
}

func (f *failingTUN) Read([][]byte, []int, int) (int, error) {
	if how, ok := <-f.end; ok {
		how()
	}
	return 0, errors.New("file descriptor in bad state")
}

func (f *failingTUN) Close() error {
	close(f.end)
	return nil
}

func newFailingTUN() *failingTUN { return &failingTUN{end: make(chan func())} }

// The app asks HostLost whether anything still reads its packets.
func TestHostLost(t *testing.T) {
	for name, how := range map[string]func(){
		"read error": func() {},
		"panic":      func() { panic("reader") },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := NewRouter(&lineLog{}, fakeOwner{})
				is := func(want bool, when string) {
					t.Helper()
					synctest.Wait()
					if r.HostLost() != want {
						t.Errorf("%s: HostLost is %v", when, !want)
					}
				}
				is(false, "before the start")
				first := newFailingTUN()
				if err := r.startWithDevice(first); err != nil {
					t.Fatal(err)
				}
				is(false, "running")
				first.end <- how
				is(true, "after the reader ended")
				second := newFailingTUN()
				if err := r.replaceHost(second); err != nil {
					t.Fatal(err)
				}
				is(false, "with a new interface")
				if err := r.replaceHost(newFailingTUN()); err != nil {
					t.Fatal(err)
				}
				is(false, "after a change of interface")
				r.Stop()
				is(false, "stopped")
			})
		})
	}
}
