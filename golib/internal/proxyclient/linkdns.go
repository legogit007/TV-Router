package proxyclient

import (
	"context"
	"errors"
	"net"
	"net/netip"
)

// The DNS server a link names. A dead one stops its apps as a dead proxy does,
// so it is told apart where it can be: the proxy has been heard from, and that
// server hasn't.

// lookups follows what the link's DNS server was asked. Under Client.mu.
type lookups struct {
	since, last int64 // the first and the last without an answer, by now; 0 for none
	down        bool
}

var errNoName = errors.New("the DNS server in its link gave no address for the name")

// ownDNS reports whether to is the DNS server the link names.
func (c *Client) ownDNS(to netip.AddrPort) bool { return c.link.DNS.IsValid() && to == c.dns }

// heard notes that the proxy is there and took the sign-in. Whether it relays
// is another matter (answered).
func (c *Client) heard() { c.lastHeard.Store(c.now()) }

// isThere reports whether the proxy was heard from lately. The checks ask it
// that often while something has no answer.
func (c *Client) isThere() bool {
	at := max(c.lastHeard.Load(), c.lastAnswer.Load())
	return at != 0 && c.since(at) <= Times.CheckEvery+Times.CheckWait
}

// asking notes a query on its way to the DNS server to.
func (c *Client) asking(to netip.AddrPort) {
	if !c.ownDNS(to) {
		return
	}
	there := c.isThere()
	c.mu.Lock()
	now, l := c.now(), &c.lookups
	// A proxy that wasn't there can't have passed the earlier queries on, and
	// one lost query says nothing about another much later.
	if l.since == 0 || !l.down && (!there || now-l.last > int64(Times.CheckFor)) {
		l.since = now
	}
	l.last = now
	tell := !l.down && now-l.since >= int64(Times.DNSDown)
	l.down = l.down || tell
	c.mu.Unlock()
	if tell {
		c.logf("the proxy answers, but the DNS server in its link doesn't answer, so apps can't look up names: check the link's dns address, and that the proxy can reach it on TCP port 53")
	}
}

// told notes an answer from the DNS server to.
func (c *Client) told(to netip.AddrPort) {
	if !c.ownDNS(to) {
		return
	}
	c.mu.Lock()
	was := c.lookups.down
	c.lookups = lookups{}
	c.mu.Unlock()
	if was {
		c.logf("the DNS server in its link answers again")
	}
}

// DNSDown reports that the proxy is there but the DNS server its link names
// doesn't answer.
func (c *Client) DNSDown() bool {
	c.mu.Lock()
	down := c.lookups.down
	c.mu.Unlock()
	return down && c.isThere()
}

// dialName connects to a name, looked up at the link's DNS server.
func (c *Client) dialName(ctx context.Context, host, port string) (conn net.Conn, err error) {
	r := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		c.asking(c.dns)
		return c.dialTCP(ctx, c.dns.String(), false)
	}}
	addrs, err := r.LookupNetIP(ctx, "ip4", host)
	if err != nil || len(addrs) == 0 {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errNoName
	}
	c.told(c.dns)
	for _, a := range addrs {
		if conn, err = c.dialTCP(ctx, net.JoinHostPort(a.Unmap().String(), port), false); err == nil {
			return conn, nil
		}
	}
	return nil, err
}
