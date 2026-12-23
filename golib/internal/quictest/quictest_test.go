package quictest

import "testing"

// The sizes a client Initial must have, for both versions, and the
// version and packet type in the first bytes. Whether the protection is
// right is checked where the packets are read (filter's tests).
func TestSealInitialShape(t *testing.T) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	for _, v := range []uint32{V1, V2} {
		p := SealInitialVersion(v, dcid, CryptoFrame(0, []byte("hello")))
		if len(p) < 1200 {
			t.Errorf("version %#x: %d bytes, under the 1200-byte minimum", v, len(p))
		}
		if p[0]&0xc0 != 0xc0 || uint32(p[1])<<24|uint32(p[2])<<16|uint32(p[3])<<8|uint32(p[4]) != v {
			t.Errorf("version %#x: header %x", v, p[:5])
		}
	}
	defer func() {
		if recover() == nil {
			t.Error("an unknown version didn't panic")
		}
	}()
	SealInitialVersion(3, dcid, nil)
}

// The greased packet must really have the fixed bit cleared, or the tests
// that use it check nothing.
func TestSealServerInitialFixedBit(t *testing.T) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	for _, v := range []uint32{V1, V2} {
		if p := SealServerInitial(v, dcid, nil); p[0]&0xc0 != 0xc0 {
			t.Errorf("version %#x: first byte %#x", v, p[0])
		}
		if p := SealServerInitialGreased(v, dcid, nil); p[0]&0xc0 != 0x80 {
			t.Errorf("version %#x greased: first byte %#x", v, p[0])
		}
	}
}
