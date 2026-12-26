package tvroute

// IP fragments.
//
// Only the first fragment of a packet has its ports, so the others can't be
// matched to an app, and a filter that reads one fragment at a time can be
// fooled. So a packet is put together first, and then treated like any
// other. On its way into a tunnel it is split again.
//
// Android sends a UDP packet in fragments when it doesn't fit, also after it
// was told that a path is narrow.

import (
	"encoding/binary"
	"hash/maphash"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/legogit007/tv-router/golib/filter"
)

const (
	maxFragSets  = 64      // unfinished packets kept per direction and tunnel
	maxFragBytes = 1 << 20 // and what they may take together
	fragCost     = 96      // counted for each fragment besides its data
	fragWait     = 30 * time.Second
	maxIPData    = 65535
	protoFrag6   = 44 // the IPv6 Fragment header
	fragHead6    = 8  // its length
	moreFrags4   = 0x2000
	dontFrag4    = 0x4000
)

type fragKey struct {
	src, dst netip.Addr
	id       uint32
	proto    uint8 // IPv4 only: an IPv6 ID is for all protocols
}

// frag is a fragment, taken apart. head and data belong to the packet it was
// read from.
type frag struct {
	key   fragKey
	head  []byte // the packet's IP header, still as in the fragment
	proto uint8
	off   int
	more  bool
	data  []byte
}

// readFrag reads b as a fragment. is tells whether it claims to be one, ok
// whether it can be part of a packet.
func readFrag(b []byte) (f frag, is, ok bool) {
	switch {
	case len(b) >= 20 && b[0]>>4 == 4:
		v := binary.BigEndian.Uint16(b[6:])
		if v&0x3fff == 0 {
			return f, false, false
		}
		hl := int(b[0]&0x0f) * 4
		if hl < 20 || len(b) < hl || int(binary.BigEndian.Uint16(b[2:])) != len(b) {
			return f, true, false
		}
		f = frag{
			key: fragKey{
				netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20])),
				uint32(binary.BigEndian.Uint16(b[4:])), b[9],
			},
			head: b[:hl], proto: b[9], off: int(v&0x1fff) * 8, more: v&moreFrags4 != 0, data: b[hl:],
		}
	case len(b) >= 40 && b[0]>>4 == 6 && b[6] == protoFrag6:
		if len(b) < 40+fragHead6 || int(binary.BigEndian.Uint16(b[4:]))+40 != len(b) {
			return f, true, false
		}
		v := binary.BigEndian.Uint16(b[42:])
		f = frag{
			key: fragKey{
				src: netip.AddrFrom16([16]byte(b[8:24])), dst: netip.AddrFrom16([16]byte(b[24:40])),
				id: binary.BigEndian.Uint32(b[44:]),
			},
			head: b[:40], proto: b[40], off: int(v &^ 7), more: v&1 != 0, data: b[40+fragHead6:],
		}
	default:
		return f, false, false
	}
	return f, true, true
}

// packet is the IP packet with this header and data, not a fragment.
func (f frag) packet(data []byte) []byte {
	b := slices.Concat(f.head, data)
	if b[0]>>4 == 6 {
		b[6] = f.proto
		binary.BigEndian.PutUint16(b[4:], uint16(len(data))) // #nosec G115 -- at most maxIPData
		return b
	}
	binary.BigEndian.PutUint16(b[2:], uint16(len(b))) // #nosec G115 -- at most maxIPData
	b[6], b[7] = 0, 0
	ipv4HeaderChecksum(b[:len(f.head)])
	return b
}

type fragPart struct {
	off  int
	data []byte
}

// fragSet is a packet that isn't complete.
type fragSet struct {
	began   time.Time
	dead    bool       // it won't be put together; the rest of it is ignored
	first   *frag      // the one with offset 0; its data is in parts
	parts   []fragPart // in order, without overlaps
	end     int        // the packet's length, -1 until the last fragment is here
	got     int        // bytes of data here
	size    int        // what it takes of maxFragBytes
	largest int        // the largest fragment, header included
}

// fragTable holds the packets of one direction. The zero value is ready.
type fragTable struct {
	mu   sync.Mutex
	sets map[fragKey]*fragSet
	size int
}

// add takes a fragment. With the last one missing it returns the whole
// packet, and the size of its largest fragment.
func (t *fragTable) add(f frag, now time.Time) (whole []byte, largest int) {
	if f.off == 0 && !f.more { // whole by itself, whatever has the same ID
		return f.packet(f.data), len(f.head) + len(f.data)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.set(f.key, now)
	if s.dead {
		return nil, 0
	}
	if !s.take(f) {
		t.kill(s)
		return nil, 0
	}
	t.size += len(f.data) + fragCost
	s.size += len(f.data) + fragCost
	if s.first != nil && s.got == s.end {
		t.drop(f.key)
		data := make([]byte, 0, s.end)
		for _, p := range s.parts {
			data = append(data, p.data...)
		}
		if len(s.first.head)+len(data) > maxIPData {
			return nil, 0
		}
		return s.first.packet(data), s.largest
	}
	for t.size > maxFragBytes {
		t.dropOldest()
	}
	return nil, 0
}

// ignore has the rest of f's packet dropped as it comes.
func (t *fragTable) ignore(f frag, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.kill(t.set(f.key, now))
}

// expire forgets what has waited for too long.
func (t *fragTable) expire(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, s := range t.sets {
		if now.Sub(s.began) >= fragWait {
			t.drop(k)
		}
	}
}

// set finds or starts the packet with this key. t.mu is held.
func (t *fragTable) set(k fragKey, now time.Time) *fragSet {
	s := t.sets[k]
	if s != nil && now.Sub(s.began) < fragWait {
		return s
	}
	t.drop(k)
	if len(t.sets) >= maxFragSets {
		t.dropOldest()
	}
	if t.sets == nil {
		t.sets = map[fragKey]*fragSet{}
	}
	s = &fragSet{began: now, end: -1}
	t.sets[k] = s
	return s
}

func (t *fragTable) kill(s *fragSet) {
	t.size -= s.size
	*s = fragSet{began: s.began, dead: true}
}

func (t *fragTable) drop(k fragKey) {
	if s := t.sets[k]; s != nil {
		t.size -= s.size
		delete(t.sets, k)
	}
}

func (t *fragTable) dropOldest() {
	var oldest fragKey
	var began time.Time
	for k, s := range t.sets {
		if began.IsZero() || s.began.Before(began) {
			oldest, began = k, s.began
		}
	}
	t.drop(oldest)
}

// take adds f, or reports that the packet can't be trusted: its fragments
// overlap or don't fit together. An exact repeat is fine.
func (s *fragSet) take(f frag) bool {
	end := f.off + len(f.data)
	if len(f.data) == 0 || end > maxIPData || (f.more && len(f.data)%8 != 0) {
		return false
	}
	i, found := slices.BinarySearchFunc(s.parts, f.off, func(p fragPart, off int) int { return p.off - off })
	if found {
		if !slices.Equal(s.parts[i].data, f.data) || f.more == (end == s.end) {
			return false
		}
		f.data = nil // here already
	} else {
		if i > 0 && s.parts[i-1].off+len(s.parts[i-1].data) > f.off || i < len(s.parts) && end > s.parts[i].off {
			return false
		}
		if s.end >= 0 && (end > s.end || !f.more) || !f.more && i < len(s.parts) {
			return false
		}
	}
	if f.data == nil {
		return true
	}
	if !f.more {
		s.end = end
	}
	data := slices.Clone(f.data)
	s.parts = slices.Insert(s.parts, i, fragPart{f.off, data})
	s.got += len(data)
	s.largest = max(s.largest, len(f.head)+len(data))
	if f.key.src.Is6() {
		s.largest = max(s.largest, len(f.head)+fragHead6+len(data))
	}
	if f.off == 0 {
		f.head, f.data = slices.Clone(f.head), nil
		s.first = &f
	}
	return true
}

// split cuts packet b into fragments of at most size bytes.
func split(b []byte, size int, id4 uint16) [][]byte {
	v6 := b[0]>>4 == 6
	hl, extra := int(b[0]&0x0f)*4, 0
	if v6 {
		hl, extra = 40, fragHead6
	}
	id6 := rand.Uint32() // #nosec G404 -- tells packets apart, no secret
	data := b[hl:]
	step := (size - hl - extra) &^ 7
	out := make([][]byte, 0, len(data)/step+1)
	for off := 0; off < len(data); off += step {
		d := data[off:min(off+step, len(data))]
		more := off+len(d) < len(data)
		f := make([]byte, hl+extra, hl+extra+len(d))
		copy(f, b[:hl])
		f = append(f, d...)
		if v6 {
			v := uint16(off) // #nosec G115 -- a multiple of 8 below 65536
			if more {
				v |= 1
			}
			binary.BigEndian.PutUint16(f[4:], uint16(len(f)-40)) // #nosec G115 -- at most size
			f[6], f[40] = protoFrag6, b[6]
			binary.BigEndian.PutUint16(f[42:], v)
			binary.BigEndian.PutUint32(f[44:], id6)
		} else {
			v := uint16(off / 8) // #nosec G115 -- 13 bits
			if more {
				v |= moreFrags4
			}
			binary.BigEndian.PutUint16(f[2:], uint16(len(f))) // #nosec G115 -- at most size
			binary.BigEndian.PutUint16(f[4:], id4)
			binary.BigEndian.PutUint16(f[6:], v)
			if off > 0 {
				firstOnly(f[20:hl])
			}
			ipv4HeaderChecksum(f[:hl])
		}
		out = append(out, f)
	}
	return out
}

// firstOnly blanks the IPv4 options that belong in the first fragment only.
func firstOnly(opts []byte) {
	for i := 0; i < len(opts) && opts[i] != 0; {
		n := 1
		if opts[i] != 1 {
			if i+1 >= len(opts) || opts[i+1] < 2 || i+int(opts[i+1]) > len(opts) {
				return
			}
			n = int(opts[i+1])
		}
		if opts[i]&0x80 == 0 {
			for j := range n {
				opts[i+j] = 1 // no operation
			}
		}
		i += n
	}
}

// joinFromTunnel puts together the packets that come through t in fragments;
// nil when b was a fragment and there is nothing to deliver yet.
//
// DNS answers are the exception. The later fragments of one carry nothing
// that ties them to the lookup, so whoever can send to the server's network
// could replace them. The app gets the answer without its records, marked as
// cut short, and asks again over TCP.
func (t *tunnel) joinFromTunnel(b []byte) []byte {
	f, is, ok := readFrag(b)
	switch {
	case !is:
		return b
	case !ok:
		return nil
	}
	now := time.Now()
	if f.off == 0 && f.more && f.proto == protoUDP && (len(f.data) < 8 || binary.BigEndian.Uint16(f.data) == 53) {
		t.frags.ignore(f, now)
		if len(f.data) < 8 {
			return nil
		}
		m, ok := filter.CutShort(f.data[8:])
		if !ok {
			return nil
		}
		return buildUDP(f.key.src, f.key.dst, 53, binary.BigEndian.Uint16(f.data[2:]), m)
	}
	whole, _ := t.frags.add(f, now)
	return whole
}

// send hands packet b to the exit, split if it is too large. largest is the size of the app's own
// largest fragment, 0 if the packet came in one piece: an app that makes them
// small may know of a narrow path.
func (t *tunnel) send(b []byte, largest int) bool {
	if t.cfg == nil {
		return t.pipe.pushCopy(b)
	}
	size := t.cfg.MTU
	if largest > 0 {
		// largest may be that of IPv4 fragments, and b IPv6 by now.
		size = min(size, max(largest, leastFrag))
	}
	if len(b) <= size {
		return t.pipe.pushCopy(b)
	}
	var id uint16
	if b[0]>>4 == 4 {
		id = t.nextID(netip.AddrFrom4([4]byte(b[16:20])))
	}
	for _, f := range split(b, size, id) {
		if !t.pipe.push(&f) {
			return false
		}
	}
	return true
}

// nextID is an IPv4 ID for a packet to dst that this tunnel hasn't used there
// for a while. Packets of several apps have the same address inside the
// tunnel, so the IDs that Android gave them could be the same too. One counter
// for all, or the same ones in every tunnel, would let servers find out that the same TV
// talks to them.
func (t *tunnel) nextID(dst netip.Addr) uint16 {
	seed := t.idSeed.Load()
	if seed == 0 {
		t.idSeed.CompareAndSwap(0, rand.Uint64()|1) // #nosec G404 -- tells tunnels apart, no secret
		seed = t.idSeed.Load()
	}
	h := maphash.Comparable(idSeed, idKey{seed, dst})
	return uint16(h>>48) + uint16(t.ids[h%uint64(len(t.ids))].Add(1)) // #nosec G115 -- goes round
}

// leastFrag has room for the longest header and 8 bytes.
const leastFrag = 60 + 8

type idKey struct {
	tunnel uint64
	dst    netip.Addr
}

var idSeed = maphash.MakeSeed()
