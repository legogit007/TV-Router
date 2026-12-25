// Package testnet is an app or a server for tests: a TUN in memory, with
// connections and listeners on its own network stack.
//
// wireguard-go's tun/netstack does the same, but panics when its device closes
// while the stack is sending, which ended test runs at random. This uses
// [memtun], as the app does.
package testnet

import (
	"context"
	"net"
	"net/netip"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"

	"github.com/legogit007/tv-router/golib/internal/memtun"
)

// Net connects and listens through the TUN it was made with.
type Net struct{ t *memtun.TUN }

// CreateNetTUN gives the device for a router or an engine, which closes it.
func CreateNetTUN(addrs, dns []netip.Addr, mtu int) (tun.Device, *Net, error) {
	t, err := memtun.New(addrs, dns, mtu)
	if err != nil {
		return nil, nil, err
	}
	return t, &Net{t}, nil
}

// Dial is DialContext without an end.
func (n *Net) Dial(network, address string) (net.Conn, error) {
	return n.DialContext(context.Background(), network, address)
}

// DialContext connects over TCP, or over UDP to an IP address.
func (n *Net) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	switch network {
	case "udp", "udp4", "udp6":
		to, err := netip.ParseAddrPort(address)
		if err != nil {
			return nil, err
		}
		return n.DialUDP(nil, net.UDPAddrFromAddrPort(to))
	case "tcp4", "tcp6":
		network = "tcp"
	}
	return n.t.DialContext(ctx, network, address)
}

// DialUDP is net.DialUDP.
func (n *Net) DialUDP(from, to *net.UDPAddr) (*gonet.UDPConn, error) {
	var local, remote *tcpip.FullAddress
	proto := ipv4.ProtocolNumber
	if from != nil {
		local, proto = full(from.IP, from.Port)
	}
	if to != nil {
		remote, proto = full(to.IP, to.Port)
	}
	return gonet.DialUDP(n.t.Stack(), local, remote, proto)
}

// ListenUDP is net.ListenUDP.
func (n *Net) ListenUDP(at *net.UDPAddr) (*gonet.UDPConn, error) { return n.DialUDP(at, nil) }

// ListenTCP is net.ListenTCP. Close the listener before the device: a connection
// it takes while the device closes can keep Close waiting.
func (n *Net) ListenTCP(at *net.TCPAddr) (*gonet.TCPListener, error) {
	local, proto := full(at.IP, at.Port)
	return gonet.ListenTCP(n.t.Stack(), *local, proto)
}

// full takes no address as any, IPv4 and IPv6.
func full(ip net.IP, port int) (*tcpip.FullAddress, tcpip.NetworkProtocolNumber) {
	a := &tcpip.FullAddress{NIC: 1, Port: uint16(port)} // #nosec G115 -- a test's own port
	if ip4 := ip.To4(); ip4 != nil {
		a.Addr = tcpip.AddrFromSlice(ip4)
		return a, ipv4.ProtocolNumber
	}
	a.Addr = tcpip.AddrFromSlice(ip)
	return a, ipv6.ProtocolNumber
}
