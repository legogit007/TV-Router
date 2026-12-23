// Package quictest builds protected QUIC Initial packets (versions 1 and 2),
// a client's and a server's, for the tests of code that reads them (filter,
// tvroute). It derives the keys and applies packet and header protection
// itself, as an endpoint does, so the parsers are checked against a writer
// that shares none of their code.
package quictest

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
)

// QUIC versions whose Initial packets this package can build.
const (
	V1 = 0x00000001
	V2 = 0x6b3343cf
)

// Each version's Initial salt: the keys come from it and the client's
// Destination Connection ID.
var (
	saltV1 = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	saltV2 = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
)

// minFrames pads the payload so the packet reaches the 1200-byte minimum a
// client Initial must have.
const minFrames = 1162

// SealInitial returns a protected version 1 client Initial for dcid holding
// frames (padded with PADDING frames to the minimum size).
func SealInitial(dcid, frames []byte) []byte { return SealInitialVersion(V1, dcid, frames) }

// SealInitialVersion is SealInitial for version V1 or V2. It panics on any
// other version, or on a crypto error, which only a broken build could cause.
func SealInitialVersion(version uint32, dcid, frames []byte) []byte {
	frames = append([]byte(nil), frames...)
	for len(frames) < minFrames {
		frames = append(frames, 0)
	}
	return seal(version, dcid, "client in", firstByte(version), dcid, nil, frames)
}

// SealServerInitial returns a protected server Initial of version V1 or V2
// holding frames, unpadded, answering a client whose Initial was sent to
// dcid. It panics as SealInitialVersion does.
func SealServerInitial(version uint32, dcid, frames []byte) []byte {
	return seal(version, dcid, "server in", firstByte(version), nil, serverID, frames)
}

// SealServerInitialGreased is SealServerInitial with the fixed bit (0x40)
// cleared, as a server may send it to a client that allows that.
func SealServerInitialGreased(version uint32, dcid, frames []byte) []byte {
	return seal(version, dcid, "server in", firstByte(version)&^0x40, nil, serverID, frames)
}

// serverID is the connection ID a server's packet names itself by.
var serverID = []byte{9, 9, 9, 9}

// firstByte starts a long header Initial with a 4-byte packet number.
func firstByte(version uint32) byte {
	if version == V2 {
		return 0xd3 // the Initial type is 0b01 in version 2
	}
	return 0xc3 // and 0b00 in version 1
}

// seal protects frames with the keys that label and keyID give. first, dstID
// and srcID go into the header, which the protection authenticates.
func seal(version uint32, keyID []byte, label string, first byte, dstID, srcID, frames []byte) []byte {
	salt, prefix := saltV1, "quic "
	switch version {
	case V1:
	case V2:
		salt, prefix = saltV2, "quicv2 "
	default:
		panic("quictest: unknown version")
	}
	secret, err := hkdf.Extract(sha256.New, keyID, salt)
	must(err)
	side := expandLabel(secret, label, 32)
	key := expandLabel(side, prefix+"key", 16)
	iv := expandLabel(side, prefix+"iv", 12)
	hp := expandLabel(side, prefix+"hp", 16)

	const pn = uint32(2)
	hdr := binary.BigEndian.AppendUint32([]byte{first}, version)
	hdr = append(hdr, byte(len(dstID)))
	hdr = append(hdr, dstID...)
	hdr = append(hdr, byte(len(srcID)))
	hdr = append(hdr, srcID...)
	hdr = append(hdr, 0) // token length 0
	plen := 4 + len(frames) + 16
	hdr = append(hdr, 0x40|byte(plen>>8), byte(plen))
	pnOff := len(hdr)
	hdr = binary.BigEndian.AppendUint32(hdr, pn)

	nonce := append([]byte(nil), iv...)
	for i := range 4 {
		nonce[11-i] ^= byte(pn >> (8 * i))
	}
	ab, err := aes.NewCipher(key)
	must(err)
	aead, err := cipher.NewGCM(ab)
	must(err)
	pkt := aead.Seal(append([]byte(nil), hdr...), nonce, frames, hdr)

	hb, err := aes.NewCipher(hp)
	must(err)
	var mask [16]byte
	hb.Encrypt(mask[:], pkt[pnOff+4:pnOff+20])
	pkt[0] ^= mask[0] & 0x0f
	for i := range 4 {
		pkt[pnOff+i] ^= mask[1+i]
	}
	return pkt
}

// CryptoFrame is a CRYPTO frame carrying data at stream offset off, with
// 4-byte offset and 2-byte length varints.
func CryptoFrame(off int, data []byte) []byte {
	f := binary.BigEndian.AppendUint32([]byte{0x06}, 0x80000000|uint32(off))
	f = append(f, 0x40|byte(len(data)>>8), byte(len(data)))
	return append(f, data...)
}

// expandLabel is TLS 1.3 HKDF-Expand-Label with an empty context.
func expandLabel(secret []byte, label string, n int) []byte {
	full := "tls13 " + label
	info := binary.BigEndian.AppendUint16(nil, uint16(n))
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, 0)
	out, err := hkdf.Expand(sha256.New, secret, string(info), n)
	must(err)
	return out
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
