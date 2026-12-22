package filter

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

// The published version 1 examples of a server's first packets: an Initial
// and its payload, and a Retry, all answering a client that chose rfcDCID.
const (
	rfcDCID          = "8394c8f03e515708"
	rfcServerPayload = "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739" +
		"88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94" +
		"0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00" +
		"020304"
	rfcServerInitial = "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a" +
		"5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3" +
		"dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84" +
		"022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4" +
		"2158407dd074ee"
	rfcRetry = "ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f" +
		"0f2496ba"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// serverInitial protects frames as a server's Initial packet, answering a
// client whose first Initial was sent to dcid.
func serverInitial(t testing.TB, version uint32, dcid, frames []byte) []byte {
	t.Helper()
	salt, prefix, first := saltV1, "quic ", byte(0xc1) // Initial, 2-byte packet number
	if version == QUICv2 {
		salt, prefix, first = saltV2, "quicv2 ", 0xd1
	}
	secret, err := hkdfExtract(dcid, salt)
	if err != nil {
		t.Fatal(err)
	}
	label := func(secret []byte, name string, n int) []byte {
		out, err := expandLabel(secret, name, n)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	server := label(secret, "server in", 32)
	hdr := binary.BigEndian.AppendUint32([]byte{first}, version)
	hdr = append(hdr, 0, 4, 9, 9, 9, 9, 0) // no DCID, a 4-byte SCID, no token
	plen := 2 + len(frames) + 16
	hdr = append(hdr, 0x40|byte(plen>>8), byte(plen))
	pnOff := len(hdr)
	hdr = append(hdr, 0, 1)
	nonce := label(server, prefix+"iv", 12)
	nonce[11] ^= 1
	ab, err := aes.NewCipher(label(server, prefix+"key", 16))
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(ab)
	if err != nil {
		t.Fatal(err)
	}
	pkt := aead.Seal(append([]byte(nil), hdr...), nonce, frames, hdr)
	hb, err := aes.NewCipher(label(server, prefix+"hp", 16))
	if err != nil {
		t.Fatal(err)
	}
	var mask [16]byte
	hb.Encrypt(mask[:], pkt[pnOff+4:pnOff+20])
	pkt[0] ^= mask[0] & 0x0f
	pkt[pnOff] ^= mask[1]
	pkt[pnOff+1] ^= mask[2]
	return pkt
}

func TestParseQUICReply(t *testing.T) {
	dcid := unhex(t, rfcDCID)
	published := unhex(t, rfcServerInitial)
	retry := unhex(t, rfcRetry)
	next := unhex(t, "f067a5502a4262b5")

	// The published packet must really be opened: "answered" is also what
	// an unreadable one gets.
	_, plain, err := openInitial(published, dcid, "server in")
	if err != nil || !bytes.Equal(plain, unhex(t, rfcServerPayload)) {
		t.Fatalf("published server Initial: %x %v", plain, err)
	}

	closeFrame := []byte{0x1c, 0x02, 0x00, 0x00}
	ackClose := append([]byte{0x02, 0x00, 0x00, 0x00, 0x00}, closeFrame...)
	retry2 := append([]byte(nil), retry...)
	retry2[0] = 0xcf // type 0 is Retry in version 2
	binary.BigEndian.PutUint32(retry2[1:], QUICv2)
	// Version Negotiation: version 0, empty connection IDs, one version.
	negotiation := []byte{0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	negotiationC0 := append([]byte{0xc0}, negotiation[1:]...)
	handshake := append([]byte(nil), published...)
	handshake[0] = 0xe0
	unknown := append([]byte(nil), published...)
	unknown[4] = 9

	type tc struct {
		name    string
		b, dcid []byte
		want    QUICReplyKind
		next    []byte
	}
	cases := []tc{
		{"published server Initial", published, dcid, QUICAnswered, nil},
		{"published Retry", retry, dcid, QUICRetry, next},
		{"version 2 Retry", retry2, dcid, QUICRetry, next},
		{"Version Negotiation 0x80", negotiation, dcid, QUICRefused, nil},
		{"Version Negotiation 0xc0", negotiationC0, dcid, QUICRefused, nil},
		{"short header", []byte{0x40, 1, 2, 3}, dcid, QUICEstablished, nil},
		{"Handshake packet", handshake, dcid, QUICAnswered, nil},
		{"unknown version", unknown, dcid, QUICAnswered, nil},
		{"close for another connection ID", serverInitial(t, QUICv1, dcid, closeFrame), next, QUICAnswered, nil},
		{"close with no connection ID known", serverInitial(t, QUICv1, dcid, closeFrame), nil, QUICAnswered, nil},
		// A Retry may choose an empty connection ID; the keys then come from it.
		{"close for an empty connection ID", serverInitial(t, QUICv1, nil, closeFrame), []byte{}, QUICRefused, nil},
		{"empty", nil, dcid, QUICAnswered, nil},
		{"cut-off Version Negotiation", negotiation[:6], dcid, QUICAnswered, nil},
		{"cut-off Initial", published[:len(published)-1], dcid, QUICAnswered, nil},
		{"cut-off Retry", retry[:14], dcid, QUICAnswered, nil},
	}
	for _, v := range []struct {
		name    string
		version uint32
	}{{"v1", QUICv1}, {"v2", QUICv2}} {
		cases = append(cases,
			tc{"close " + v.name, serverInitial(t, v.version, dcid, closeFrame), dcid, QUICRefused, nil},
			tc{"ACK then close " + v.name, serverInitial(t, v.version, dcid, ackClose), dcid, QUICRefused, nil})
	}
	for _, c := range cases {
		got := ParseQUICReply(c.b, c.dcid)
		if got.Kind != c.want || !bytes.Equal(got.NextDCID, c.next) {
			t.Errorf("%s: got %d %x, want %d %x", c.name, got.Kind, got.NextDCID, c.want, c.next)
		}
	}
	for i := range published {
		if got := ParseQUICReply(published[:i], nil); got.Kind != QUICAnswered {
			t.Errorf("cut at %d: got %d", i, got.Kind)
		}
	}

	// The caller reuses its packet buffer, so NextDCID must not point into it.
	got := ParseQUICReply(retry, dcid)
	clear(retry)
	if !bytes.Equal(got.NextDCID, next) {
		t.Errorf("NextDCID changed with the packet: %x", got.NextDCID)
	}
}

func FuzzQUICReply(f *testing.F) {
	dcid := unhex(f, rfcDCID)
	f.Add(unhex(f, rfcServerInitial), dcid)
	f.Add(unhex(f, rfcRetry), dcid)
	f.Add(serverInitial(f, QUICv2, dcid, []byte{0x1c, 0x02, 0x00, 0x00}), dcid)
	f.Add([]byte{0x80, 0, 0, 0, 0, 0, 0}, []byte(nil))
	f.Fuzz(func(t *testing.T, b, dcid []byte) {
		ParseQUICReply(b, dcid)
	})
}
