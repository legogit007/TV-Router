package filter

import "encoding/binary"

// Hello is what the filter reads from a TLS ClientHello.
type Hello struct {
	SNI   string // normalized server_name, "" if none
	ECH   bool   // encrypted_client_hello extension (0xfe0d) present: SNI is only the outer/public name
	Bytes int    // length of the whole handshake message
	// ALPN is the application_layer_protocol_negotiation list (RFC 7301
	// 3.1) in the client's order, at most maxALPN entries, nil if absent.
	// OkHttp offers "h2","http/1.1"; Android's built-in HttpURLConnection
	// offers only "http/1.1" (tvroute/split.go uses the difference).
	ALPN []string
	// Partial: the message was cut short after the SNI, so what else is
	// missing here may still follow.
	Partial bool
}

// ALPNKnown reports whether ALPN is the client's list, or its lack of one,
// rather than not seen yet.
func (h Hello) ALPNKnown() bool { return !h.Partial || h.ALPN != nil }

// maxALPN caps how many protocol names are kept from one ClientHello.
const maxALPN = 8

// HelloResult says whether more bytes are needed.
type HelloResult int

const (
	HelloNotTLS   HelloResult = iota // not a TLS handshake record carrying a ClientHello
	HelloNeedMore                    // looks like a ClientHello but is cut short
	HelloOK
)

// ParseTLSRecords parses a ClientHello from the start of a TCP stream: one
// or more TLS records of type handshake (RFC 8446 5.1). Post-quantum key
// shares (X25519MLKEM768, ~1.2 kB) make Chrome/Cronet ClientHellos larger
// than one TCP segment, so the caller passes the concatenated first
// segments and retries on HelloNeedMore.
func ParseTLSRecords(b []byte) (h Hello, res HelloResult) {
	defer func() {
		if recover() != nil {
			res = HelloNotTLS
		}
	}()
	var hs []byte
	off := 0
	for {
		if off+5 > len(b) {
			if off == 0 && len(b) > 0 && b[0] != 22 {
				return h, HelloNotTLS
			}
			break
		}
		if b[off] != 22 || b[off+1] != 3 {
			if off == 0 {
				return h, HelloNotTLS
			}
			break
		}
		l := int(binary.BigEndian.Uint16(b[off+3:]))
		if l == 0 || l > 16384+256 {
			return h, HelloNotTLS
		}
		end := off + 5 + l
		if end > len(b) {
			hs = append(hs, b[off+5:]...)
			break
		}
		hs = append(hs, b[off+5:end]...)
		off = end
		if len(hs) >= 4 && len(hs) >= 4+int(uint32(hs[1])<<16|uint32(hs[2])<<8|uint32(hs[3])) {
			break
		}
	}
	return ParseHandshake(hs)
}

// ParseHandshake parses a ClientHello handshake message (RFC 8446 4.1.2),
// as carried in TLS records or in QUIC CRYPTO frames.
func ParseHandshake(hs []byte) (h Hello, res HelloResult) {
	defer func() {
		if recover() != nil {
			res = HelloNotTLS
		}
	}()
	if len(hs) < 4 {
		if len(hs) > 0 && hs[0] != 1 {
			return h, HelloNotTLS
		}
		return h, HelloNeedMore
	}
	if hs[0] != 1 {
		return h, HelloNotTLS
	}
	n := int(uint32(hs[1])<<16 | uint32(hs[2])<<8 | uint32(hs[3]))
	if n < 38 || n > 1<<16 {
		return h, HelloNotTLS
	}
	h.Bytes = n + 4
	if len(hs) < 4+n {
		// Walk what we have: if the SNI is already visible, a listed name can
		// be refused now.
		if h2, ok := walkHello(hs[4:], true); ok && h2.SNI != "" {
			h2.Bytes, h2.Partial = h.Bytes, true
			return h2, HelloOK
		}
		return h, HelloNeedMore
	}
	h2, ok := walkHello(hs[4:4+n], false)
	if !ok {
		return h, HelloNotTLS
	}
	h2.Bytes = h.Bytes
	return h2, HelloOK
}

func walkHello(b []byte, partial bool) (h Hello, ok bool) {
	off := 2 + 32 // legacy_version, random
	if off+1 > len(b) {
		return h, false
	}
	off += 1 + int(b[off]) // session id
	if off+2 > len(b) {
		return h, false
	}
	off += 2 + int(binary.BigEndian.Uint16(b[off:])) // cipher suites
	if off+1 > len(b) {
		return h, false
	}
	off += 1 + int(b[off]) // compression methods
	if off+2 > len(b) {
		return h, partial
	}
	extEnd := off + 2 + int(binary.BigEndian.Uint16(b[off:]))
	off += 2
	if extEnd > len(b) {
		if !partial {
			return h, false
		}
		extEnd = len(b)
	}
	for off+4 <= extEnd {
		typ := binary.BigEndian.Uint16(b[off:])
		l := int(binary.BigEndian.Uint16(b[off+2:]))
		d := off + 4
		if d+l > extEnd {
			return h, partial
		}
		switch typ {
		case 0: // server_name (RFC 6066 3)
			if l >= 5 && b[d+2] == 0 {
				nl := int(binary.BigEndian.Uint16(b[d+3:]))
				if d+5+nl <= d+l {
					if s, ok := Normalize(string(b[d+5 : d+5+nl])); ok {
						h.SNI = s
					}
				}
			}
		case 0xfe0d: // encrypted_client_hello (RFC 9849)
			h.ECH = true
		case 16: // application_layer_protocol_negotiation (RFC 7301 3.1)
			h.ALPN = parseALPN(b[d : d+l])
		}
		off = d + l
	}
	return h, true
}

// parseALPN reads a ProtocolNameList: a 2-byte length, then 1-byte-length
// names (RFC 7301 3.1). A malformed list yields what was read before the
// error; names are copied so they don't pin the packet buffer.
func parseALPN(b []byte) []string {
	if len(b) < 2 {
		return nil
	}
	end := 2 + int(binary.BigEndian.Uint16(b))
	if end > len(b) {
		end = len(b)
	}
	var out []string
	for off := 2; off < end && len(out) < maxALPN; {
		n := int(b[off])
		off++
		if n == 0 || off+n > end {
			break
		}
		out = append(out, string(b[off:off+n]))
		off += n
	}
	return out
}

// OffersH2 reports whether the client offered HTTP/2 ("h2").
func (h Hello) OffersH2() bool {
	for _, p := range h.ALPN {
		if p == "h2" {
			return true
		}
	}
	return false
}
