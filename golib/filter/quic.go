package filter

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// QUIC versions whose Initial protection keys are public (RFC 9001 5.2,
// RFC 9369 3.3.1). Anyone on the path can derive them from the client's
// Destination Connection ID, which is why the ClientHello's SNI is visible.
const (
	QUICv1 = 0x00000001
	QUICv2 = 0x6b3343cf
)

var (
	saltV1 = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	saltV2 = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
)

// QUICInitial is a decrypted client Initial packet's CRYPTO data.
type QUICInitial struct {
	Version uint32
	DCID    []byte
	// Crypto maps CRYPTO frame offsets to their data. Chrome splits and
	// reorders the ClientHello across frames and packets, so the caller
	// assembles from offset 0.
	Crypto map[uint64][]byte
}

// IsQUICLongHeader is a cheap pre-check for a client Initial.
func IsQUICLongHeader(b []byte) bool {
	return len(b) >= 7 && b[0]&0xc0 == 0xc0
}

// QUICReplyKind is what a server's packet says about the connection.
type QUICReplyKind int

const (
	QUICAnswered    QUICReplyKind = iota // the server is taking part in the handshake
	QUICRefused                          // it closed the connection, or doesn't speak this version
	QUICRetry                            // it asked the app to start again; NextDCID is set
	QUICEstablished                      // a short-header packet: the handshake is over
)

// QUICReply is what ParseQUICReply read.
type QUICReply struct {
	Kind     QUICReplyKind
	NextDCID []byte
}

// ParseQUICReply reads the first packet of a server's UDP payload. dcid is
// the Destination Connection ID of the app's first Initial, or NextDCID
// after a Retry. Anything it can't read counts as QUICAnswered, so only a
// clear refusal is reported as one.
func ParseQUICReply(b, dcid []byte) (r QUICReply) {
	defer func() {
		if recover() != nil {
			r = QUICReply{}
		}
	}()
	if len(b) > 0 && b[0]&0x80 == 0 {
		return QUICReply{Kind: QUICEstablished}
	}
	// Version Negotiation has version 0 and only its top bit is certain.
	if len(b) >= 7 && binary.BigEndian.Uint32(b[1:5]) == 0 {
		return QUICReply{Kind: QUICRefused}
	}
	// Not IsQUICLongHeader: a server may clear the fixed bit it checks.
	if len(b) < 7 {
		return r
	}
	version, typ := binary.BigEndian.Uint32(b[1:5]), (b[0]>>4)&3
	if version == QUICv1 && typ == 3 || version == QUICv2 && typ == 0 { // Retry
		off := 6 + int(b[5]) // the Source Connection ID's length byte
		if off >= len(b) || off+1+int(b[off]) > len(b) || b[off] > 20 {
			return r
		}
		// Copied, and non-nil even when empty: b is the caller's buffer.
		next := append([]byte{}, b[off+1:off+1+int(b[off])]...)
		return QUICReply{Kind: QUICRetry, NextDCID: next}
	}
	_, plain, err := openInitial(b, dcid, "server in")
	if err != nil {
		return r
	}
	if closed, _ := readFrames(plain, map[uint64][]byte{}); closed {
		r.Kind = QUICRefused
	}
	return r
}

// ParseQUICInitial removes header protection and decrypts one client
// Initial packet (RFC 9001 5). Only the first packet in a UDP datagram is
// read; coalesced packets after it are ignored.
func ParseQUICInitial(b []byte) (q QUICInitial, err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("malformed")
		}
	}()
	if !IsQUICLongHeader(b) {
		return q, errors.New("not a long header")
	}
	q, plain, err := openInitial(b, nil, "client in")
	if err != nil {
		return q, err
	}
	q.Crypto = map[uint64][]byte{}
	_, err = readFrames(plain, q.Crypto)
	return q, err
}

// openInitial decrypts the Initial packet at the start of b, which must
// have a long header, and returns its frames. label says who sent it:
// "client in" takes the keys from the packet's own Destination Connection
// ID, "server in" from connID, which the client chose.
func openInitial(b, connID []byte, label string) (q QUICInitial, plain []byte, err error) {
	q.Version = binary.BigEndian.Uint32(b[1:5])
	var salt []byte
	var keyLabel, ivLabel, hpLabel string
	wantType := byte(0)
	switch q.Version {
	case QUICv1:
		salt, keyLabel, ivLabel, hpLabel = saltV1, "quic key", "quic iv", "quic hp"
	case QUICv2:
		salt, keyLabel, ivLabel, hpLabel = saltV2, "quicv2 key", "quicv2 iv", "quicv2 hp"
		wantType = 1 // RFC 9369 3.2: Initial is type 0b01 in v2
	default:
		return q, nil, errors.New("unknown version")
	}
	if (b[0]>>4)&3 != wantType {
		return q, nil, errors.New("not an Initial")
	}
	off := 5
	dl := int(b[off])
	off++
	if dl > 20 || off+dl > len(b) {
		return q, nil, errors.New("bad dcid")
	}
	q.DCID = append([]byte(nil), b[off:off+dl]...)
	off += dl
	if off >= len(b) {
		return q, nil, errors.New("short")
	}
	sl := int(b[off])
	off += 1 + sl
	tokLen, n := readVarint(b, off)
	if n == 0 {
		return q, nil, errors.New("bad token")
	}
	off += n
	if tokLen > uint64(len(b)) {
		return q, nil, errors.New("bad token")
	}
	off += int(tokLen)
	length, n := readVarint(b, off)
	if n == 0 {
		return q, nil, errors.New("bad length")
	}
	off += n
	pnOff := off
	if length < 20 || uint64(pnOff)+length > uint64(len(b)) {
		return q, nil, errors.New("bad length")
	}
	end := pnOff + int(length)

	if label == "client in" {
		connID = q.DCID
	}
	secret, err := hkdf.Extract(sha256.New, connID, salt)
	if err != nil {
		return q, nil, err
	}
	side, err := expandLabel(secret, label, 32)
	if err != nil {
		return q, nil, err
	}
	key, _ := expandLabel(side, keyLabel, 16)
	iv, _ := expandLabel(side, ivLabel, 12)
	hp, _ := expandLabel(side, hpLabel, 16)

	// Header protection (RFC 9001 5.4): sample starts 4 bytes after the
	// packet number offset.
	if pnOff+4+16 > len(b) {
		return q, nil, errors.New("short sample")
	}
	hb, err := aes.NewCipher(hp)
	if err != nil {
		return q, nil, err
	}
	var mask [16]byte
	hb.Encrypt(mask[:], b[pnOff+4:pnOff+20])
	pkt := append([]byte(nil), b[:end]...)
	pkt[0] ^= mask[0] & 0x0f
	pnLen := int(pkt[0]&3) + 1
	var pn uint64
	for i := range pnLen {
		pkt[pnOff+i] ^= mask[1+i] // #nosec G602 -- len(pkt) = end >= pnOff+20 (length >= 20 above), pnLen <= 4
		pn = pn<<8 | uint64(pkt[pnOff+i])
	}
	nonce := append([]byte(nil), iv...)
	for i := range 8 {
		nonce[11-i] ^= byte(pn >> (8 * i))
	}
	ab, err := aes.NewCipher(key)
	if err != nil {
		return q, nil, err
	}
	aead, err := cipher.NewGCM(ab)
	if err != nil {
		return q, nil, err
	}
	hdr := pkt[:pnOff+pnLen]
	plain, err = aead.Open(nil, nonce, pkt[pnOff+pnLen:end], hdr)
	if err != nil {
		return q, nil, errors.New("decrypt failed")
	}
	return q, plain, nil
}

// readFrames collects the CRYPTO data in an Initial's frames and reports
// whether it met a CONNECTION_CLOSE.
func readFrames(p []byte, crypto map[uint64][]byte) (closed bool, err error) {
	for off := 0; off < len(p); {
		t := p[off]
		switch t {
		case 0x00, 0x01: // PADDING, PING
			off++
		case 0x02, 0x03: // ACK (RFC 9000 19.3)
			off++
			var n int
			for range 2 { // largest, delay
				if _, n = readVarint(p, off); n == 0 {
					return false, errors.New("bad ack")
				}
				off += n
			}
			cnt, n := readVarint(p, off)
			if n == 0 || cnt > 256 {
				return false, errors.New("bad ack")
			}
			off += n
			if _, n = readVarint(p, off); n == 0 { // first range
				return false, errors.New("bad ack")
			}
			off += n
			for range 2 * cnt { // gap and range length per ACK range
				if _, n = readVarint(p, off); n == 0 {
					return false, errors.New("bad ack")
				}
				off += n
			}
			if t == 0x03 {
				for range 3 {
					if _, n = readVarint(p, off); n == 0 {
						return false, errors.New("bad ack")
					}
					off += n
				}
			}
		case 0x06: // CRYPTO
			off++
			o, n := readVarint(p, off)
			if n == 0 {
				return false, errors.New("bad crypto")
			}
			off += n
			l, n := readVarint(p, off)
			if n == 0 || l > uint64(len(p)) || o > 1<<16 {
				return false, errors.New("bad crypto")
			}
			off += n
			if off+int(l) > len(p) {
				return false, errors.New("bad crypto")
			}
			if len(crypto) < 64 {
				crypto[o] = append([]byte(nil), p[off:off+int(l)]...)
			}
			off += int(l)
		case 0x1c: // CONNECTION_CLOSE
			return true, nil
		default:
			return false, nil // other frames aren't allowed in Initial; stop
		}
	}
	return false, nil
}

// AssembleCrypto joins CRYPTO data contiguous from offset 0.
func AssembleCrypto(parts map[uint64][]byte) []byte {
	var out []byte
	for {
		d, ok := parts[uint64(len(out))]
		if !ok || len(d) == 0 || len(out) > 1<<16 {
			return out
		}
		out = append(out, d...)
	}
}

func readVarint(b []byte, off int) (uint64, int) {
	if off >= len(b) {
		return 0, 0
	}
	l := 1 << (b[off] >> 6)
	if off+l > len(b) {
		return 0, 0
	}
	v := uint64(b[off] & 0x3f)
	for i := 1; i < l; i++ {
		v = v<<8 | uint64(b[off+i])
	}
	return v, l
}

// expandLabel is TLS 1.3 HKDF-Expand-Label (RFC 8446 7.1) with an empty
// context, as QUIC uses it.
func expandLabel(secret []byte, label string, n int) ([]byte, error) {
	full := "tls13 " + label
	info := make([]byte, 0, 4+len(full))
	info = binary.BigEndian.AppendUint16(info, uint16(n))
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, 0)
	return hkdf.Expand(sha256.New, secret, string(info), n)
}
