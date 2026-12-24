package tvroute

import (
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

// openTUN wraps the VpnService file descriptor the same way the official
// wireguard-android backend does (tun.CreateUnmonitoredTUNFromFD).
// GOOS=android builds include _linux files.
func openTUN(fd int) (tun.Device, error) {
	// First, so that nothing fails between the duplicate and its owner below.
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, err
	}
	// The library reads the interface's name first. If it can't, it leaves the
	// duplicate open, which would keep the VPN up with nobody reading it.
	name, err := unix.NewIfreq("")
	if err != nil {
		return nil, err
	}
	if err := unix.IoctlIfreq(fd, unix.TUNGETIFF, name); err != nil {
		return nil, err
	}
	own, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	dev, _, err := tun.CreateUnmonitoredTUNFromFD(own)
	return dev, err
}
