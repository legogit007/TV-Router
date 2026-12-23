// Package wgengine runs a tunnel on wireguard-go, or on amneziawg-go when its
// config has AmneziaWG settings that are on.
package wgengine

import (
	"strings"

	awgconn "github.com/amnezia-vpn/amneziawg-go/v3/conn"
	awgdevice "github.com/amnezia-vpn/amneziawg-go/v3/device"
	awgtun "github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

// Device is what TV Router uses of either engine.
type Device interface {
	IpcSet(uapi string) error
	IpcGet() (string, error)
	Up() error
	Close()
	BindUpdate() error
}

// New creates a device that is down and not configured yet. It takes over t
// and closes it on Close. Only errors are logged: the engines' verbose lines
// would be a larger surface for leaks.
func New(t tun.Device, amneziaWG bool, errorf func(format string, args ...any)) Device {
	if !amneziaWG {
		return device.NewDevice(t, conn.NewDefaultBind(), &device.Logger{Verbosef: device.DiscardLogf, Errorf: errorf})
	}
	a := &awgTUN{Device: t, events: make(chan awgtun.Event)}
	go a.passEvents()
	return awgDevice{awgdevice.NewDevice(a, awgconn.NewDefaultBind(), &awgdevice.Logger{Verbosef: awgdevice.DiscardLogf, Errorf: errorf})}
}

type awgDevice struct{ *awgdevice.Device }

// IpcSet applies the device's settings before it adds any peer. In one call,
// the engine applies them last, but a peer starts sending as soon as the next
// peer's lines begin: it would show a plain WireGuard handshake.
func (d awgDevice) IpcSet(uapi string) error {
	if i := strings.Index(uapi, "\npublic_key="); i >= 0 && !strings.HasPrefix(uapi, "public_key=") {
		if err := d.Device.IpcSet(uapi[:i+1]); err != nil {
			return err
		}
		uapi = uapi[i+1:]
	}
	return d.Device.IpcSet(uapi)
}

// awgTUN is a TUN as amneziawg-go wants it: the same methods, but events of
// its own type.
type awgTUN struct {
	tun.Device
	events chan awgtun.Event
}

func (a *awgTUN) Events() <-chan awgtun.Event { return a.events }

// passEvents ends when the TUN closes. It can't get stuck sending: the engine
// reads events until the channel closes.
func (a *awgTUN) passEvents() {
	defer close(a.events)
	for e := range a.Device.Events() {
		a.events <- awgtun.Event(e)
	}
}
