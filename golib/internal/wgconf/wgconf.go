// Package wgconf parses wg-quick .conf files (the standard WireGuard config
// format), with or without AmneziaWG's extra settings (amnezia.go), into
// wireguard-go UAPI text. Errors never include keys.
package wgconf

import (
	"bufio"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Config is a parsed wg-quick style .conf file (the standard WireGuard
// config format). Only the fields TV Router uses are kept.
type Config struct {
	PrivateKeyHex string
	Addresses     []netip.Addr
	DNS           []netip.Addr
	MTU           int
	Peers         []Peer
	// AmneziaIgnored says why the AmneziaWG settings are not used, if they
	// aren't (ParseStored only).
	AmneziaIgnored error
	amnezia        amnezia
}

type Peer struct {
	PublicKeyHex    string
	PresharedKeyHex string
	Endpoint        string // host:port as written in the file
	AllowedIPs      []netip.Prefix
	Keepalive       span // seconds; a range only for AmneziaWG
}

// AllPeersHavePSK reports whether the config has at least one peer and every
// peer carries a real preshared key. An all-zero key is what WireGuard treats
// as "no key", so it does not count; one bare peer is enough to lose the
// extra layer for that tunnel.
func (c *Config) AllPeersHavePSK() bool {
	if len(c.Peers) == 0 {
		return false
	}
	for _, p := range c.Peers {
		if p.PresharedKeyHex == "" || strings.Trim(p.PresharedKeyHex, "0") == "" {
			return false
		}
	}
	return true
}

// DefaultMTU is used when the config has no MTU line. wg-quick instead takes
// the MTU of the route to the endpoint (falling back to 1500) and subtracts 80
// for WireGuard overhead (wireguard-tools src/wg-quick/linux.bash,
// set_mtu_up). A userspace stack can't read routes, so we assume the
// common 1500 and apply the same 80-byte margin.
const DefaultMTU = 1500 - 80

// Parse parses wg-quick syntax. Errors never include key material.
func Parse(text string) (*Config, error) { return parse(text, false) }

// ParseStored is Parse for a config that was accepted before. Versions that
// didn't know AmneziaWG's settings ignored them, so a stored config can hold
// values Parse refuses: its AmneziaWG settings are then ignored as before,
// and the country keeps working.
func ParseStored(text string) (*Config, error) { return parse(text, true) }

func parse(text string, stored bool) (*Config, error) {
	cfg := &Config{}
	var amneziaErr error
	var peer *Peer
	section := ""

	sc := bufio.NewScanner(strings.NewReader(strings.TrimPrefix(text, "\ufeff"))) // a byte-order mark some Windows programs write
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			switch section {
			case "interface":
			case "peer":
				cfg.Peers = append(cfg.Peers, Peer{})
				peer = &cfg.Peers[len(cfg.Peers)-1]
			default:
				return nil, fmt.Errorf("line %d: unknown section", lineNo)
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected key = value", lineNo)
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)

		var err error
		switch section {
		case "interface":
			var known bool
			known, err = cfg.amnezia.set(key, val, lineNo)
			if !known {
				err = cfg.setInterface(key, val)
			} else if err != nil && stored {
				amneziaErr, err = fmt.Errorf("line %d (%s): %w", lineNo, key, err), nil
			}
		case "peer":
			err = peer.set(key, val)
		default:
			err = errors.New("value outside a section")
		}
		if err != nil {
			return nil, fmt.Errorf("line %d (%s): %w", lineNo, key, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if cfg.PrivateKeyHex == "" {
		return nil, errors.New("missing [Interface] PrivateKey")
	}
	if len(cfg.Addresses) == 0 {
		return nil, errors.New("missing [Interface] Address")
	}
	if len(cfg.Peers) == 0 {
		return nil, errors.New("missing [Peer] section")
	}
	for i, p := range cfg.Peers {
		if p.PublicKeyHex == "" || p.Endpoint == "" {
			return nil, fmt.Errorf("peer %d: PublicKey and Endpoint are required", i+1)
		}
	}
	mtu := cfg.MTU
	if mtu == 0 {
		mtu = cfg.amnezia.defaultMTU()
	}
	if amneziaErr == nil {
		amneziaErr = cfg.amnezia.check(mtu)
	}
	if amneziaErr != nil {
		if !stored {
			return nil, amneziaErr
		}
		cfg.amnezia, cfg.AmneziaIgnored = amnezia{}, amneziaErr
		mtu = cmp.Or(cfg.MTU, DefaultMTU)
	}
	cfg.MTU = mtu
	if err := cfg.Usable(); err != nil && !stored { // stored: refused when it is used, so that a backup with it restores
		return nil, err
	}
	return cfg, nil
}

func (c *Config) setInterface(key, val string) error {
	switch key {
	case "privatekey":
		h, err := keyToHex(val)
		if err != nil {
			return err
		}
		c.PrivateKeyHex = h
	case "address":
		for _, s := range splitList(val) {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				a, err2 := netip.ParseAddr(s)
				if err2 != nil {
					return fmt.Errorf("invalid address %q", s)
				}
				c.Addresses = append(c.Addresses, a)
				continue
			}
			c.Addresses = append(c.Addresses, p.Addr())
		}
	case "dns":
		for _, s := range splitList(val) {
			if a, err := netip.ParseAddr(s); err == nil {
				c.DNS = append(c.DNS, a)
			} // non-IP entries are search domains; not used
		}
	case "mtu":
		n, err := strconv.Atoi(val)
		if err != nil || n < 576 || n > 65535 {
			return errors.New("invalid MTU")
		}
		c.MTU = n
	default:
		// ListenPort, Table, PostUp, etc. are wg-quick host settings and are
		// intentionally ignored by a userspace client.
	}
	return nil
}

func (p *Peer) set(key, val string) error {
	switch key {
	case "publickey":
		h, err := keyToHex(val)
		if err != nil {
			return err
		}
		p.PublicKeyHex = h
	case "presharedkey":
		h, err := keyToHex(val)
		if err != nil {
			return err
		}
		p.PresharedKeyHex = h
	case "endpoint":
		if _, _, err := net.SplitHostPort(val); err != nil {
			return errors.New("invalid endpoint")
		}
		p.Endpoint = val
	case "allowedips":
		for _, s := range splitList(val) {
			pr, err := netip.ParsePrefix(s)
			if err != nil {
				return fmt.Errorf("invalid allowed IP %q", s)
			}
			p.AllowedIPs = append(p.AllowedIPs, pr)
		}
	case "persistentkeepalive":
		if val == "off" {
			return nil
		}
		if n, err := strconv.Atoi(val); err == nil && n >= 0 && n <= 65535 {
			p.Keepalive = span{uint32(n), uint32(n)}
			return nil
		}
		n, err := parseSpan(val, 65535)
		if err != nil {
			return errors.New("invalid keepalive")
		}
		if n.lo == 0 {
			return errZeroRange
		}
		p.Keepalive = n
	}
	return nil
}

// UAPI renders the config in the wireguard-go IPC ("UAPI") set format.
// The endpoint host is resolved here, on the normal network, because a
// WireGuard peer endpoint must be an IP address. If resolve returns the zero
// Addr and no error, the peer is left without an endpoint, to be set later.
func (c *Config) UAPI(resolve func(host string) (netip.Addr, error)) (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\nreplace_peers=true\n%s", c.PrivateKeyHex, c.amnezia.uapi())
	for _, p := range c.Peers {
		host, port, _ := net.SplitHostPort(p.Endpoint)
		ip, err := netip.ParseAddr(host)
		if err != nil {
			ip, err = resolve(host)
			if err != nil {
				return "", fmt.Errorf("resolve endpoint: %w", err)
			}
		}
		portN, err := strconv.Atoi(port)
		if err != nil || portN < 1 || portN > 65535 {
			return "", errors.New("invalid endpoint port")
		}
		fmt.Fprintf(&b, "public_key=%s\n", p.PublicKeyHex)
		if p.PresharedKeyHex != "" {
			fmt.Fprintf(&b, "preshared_key=%s\n", p.PresharedKeyHex)
		}
		if ip.IsValid() {
			fmt.Fprintf(&b, "endpoint=%s\n", netip.AddrPortFrom(ip, uint16(portN)))
		}
		if p.Keepalive.hi > 0 {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%s\n", p.Keepalive)
		}
		b.WriteString("replace_allowed_ips=true\n")
		for _, a := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", a)
		}
	}
	return b.String(), nil
}

func keyToHex(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != 32 {
		return "", errors.New("invalid key (expected 32-byte base64)")
	}
	return hex.EncodeToString(raw), nil
}

func splitList(s string) []string {
	var out []string
	for part := range strings.SplitSeq(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// ResolveOnHostNetwork resolves a peer endpoint host name on the device's
// normal network (WireGuard endpoints must be IP addresses).
func ResolveOnHostNetwork(ctx context.Context, host string) (netip.Addr, error) {
	addrs, err := ResolveAllOnHostNetwork(ctx, host)
	if err != nil {
		return netip.Addr{}, err
	}
	return addrs[0], nil
}

// ResolveAllOnHostNetwork returns every address of host (IPv4 and IPv6),
// unmapped and without repeats, in the resolver's order. Both Go's own
// resolver (net/addrselect.go) and Android's getaddrinfo sort by RFC 6724
// destination address selection, so an address family the device has no
// route for comes last. Never empty when err is nil.
func ResolveAllOnHostNetwork(ctx context.Context, host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	found, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	var addrs []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, a := range found {
		a = a.Unmap()
		if !seen[a] {
			seen[a] = true
			addrs = append(addrs, a)
		}
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no address for %s", host)
	}
	return addrs, nil
}

// Usable says why nothing can go through a tunnel with this config, if so.
func (c *Config) Usable() error {
	if !c.Address(false).IsValid() && !c.Address(true).IsValid() {
		return fmt.Errorf("the only Address is IPv6, which needs an MTU of %d or more", MinMTUv6)
	}
	return nil
}
