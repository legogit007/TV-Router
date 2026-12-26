package tvroute

import (
	"os"
	"slices"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
)

// pipeTUN is the tun.Device each WireGuard device sees. Modelled on
// wireguard-go's tun/tuntest ChannelTUN: the router pushes outgoing packets
// into `out` (the device Reads them and encrypts), and decrypted packets the
// device Writes are handed straight to the router's deliver callback.
type pipeTUN struct {
	out     chan *[]byte
	events  chan tun.Event
	closed  chan struct{}
	once    sync.Once
	mtu     int
	deliver func([]byte) // called with a packet the caller may modify
}

func newPipeTUN(mtu int, deliver func([]byte)) *pipeTUN {
	t := &pipeTUN{
		out:     make(chan *[]byte, 256),
		events:  make(chan tun.Event, 1),
		closed:  make(chan struct{}),
		mtu:     mtu,
		deliver: deliver,
	}
	t.events <- tun.EventUp
	return t
}

// pktBufSize holds any packet an app sends: the VPN interface's MTU
// (Router.MTU) is at most 1500. Larger packets (the direct
// exit's stack can carry up to directMTU) get a buffer of their own.
const pktBufSize = 2048

// pktPool reuses the copies queued for encryption, so routing a packet
// allocates nothing (before: one heap copy per packet sent by an app, garbage
// the GC had to collect at the packet rate). The same pattern as
// wireguard-go's own message-buffer pools (device/pools.go). Pointers, so
// Put doesn't allocate (staticcheck SA6002).
var pktPool = sync.Pool{New: func() any {
	b := make([]byte, 0, pktBufSize)
	return &b
}}

// pushCopy queues a copy of b for encryption; b can be reused at once. It
// never blocks: if the queue is full the packet is dropped and TCP/QUIC
// retransmit, like a full NIC queue.
func (t *pipeTUN) pushCopy(b []byte) bool {
	if len(b) > pktBufSize {
		c := slices.Clone(b)
		return t.push(&c)
	}
	p, _ := pktPool.Get().(*[]byte)
	*p = append((*p)[:0], b...)
	if !t.push(p) {
		pktPool.Put(p)
		return false
	}
	return true
}

func (t *pipeTUN) push(p *[]byte) bool {
	select {
	case <-t.closed:
		return false
	case t.out <- p:
		return true
	default:
		return false
	}
}

func (t *pipeTUN) File() *os.File { return nil }

func (t *pipeTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-t.closed:
		return 0, os.ErrClosed
	case p := <-t.out:
		sizes[0] = copy(bufs[0][offset:], *p)
		if cap(*p) == pktBufSize { // from pktPool (pushCopy); nothing else holds it now
			pktPool.Put(p)
		}
		return 1, nil
	}
}

func (t *pipeTUN) Write(bufs [][]byte, offset int) (int, error) {
	for i, b := range bufs {
		select {
		case <-t.closed:
			return i, os.ErrClosed
		default:
		}
		t.deliver(b[offset:])
	}
	return len(bufs), nil
}

func (t *pipeTUN) BatchSize() int           { return 1 }
func (t *pipeTUN) MTU() (int, error)        { return t.mtu, nil }
func (t *pipeTUN) Name() (string, error)    { return "tvroute-pipe", nil }
func (t *pipeTUN) Events() <-chan tun.Event { return t.events }
func (t *pipeTUN) Close() error {
	t.once.Do(func() {
		close(t.closed)
		close(t.events)
	})
	return nil
}
