package proxyclient

import "github.com/sagernet/sing/common/buf"

func (c *Client) idleDNS() []*idleConn {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]*idleConn(nil), c.idle...)
}

func getBuffer(n int) []byte { return buf.Get(n) }
func putBuffer(b []byte)     { _ = buf.Put(b) }
