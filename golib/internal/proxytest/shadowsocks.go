package proxytest

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/md5" // #nosec G501 -- the protocol's
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- the protocol's
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"lukechampine.com/blake3"
)

// Shadowsocks is a Shadowsocks server.
type Shadowsocks struct {
	*Server
	method string
	key    []byte // the user's key
	relay  []byte // the key of the server in front of the user, or nil
	size   int    // of the key and the salt
	is2022 bool
	// Skew moves the server's clock.
	Skew Setting[time.Duration]
	// Forge, if set, replaces the 2022 server's UDP packets before they are
	// encrypted: everything after the session and packet numbers.
	Forge Setting[func(session *uint64, body []byte) []byte]
}

// NewShadowsocks starts a Shadowsocks server in front of n. withRelay gives a
// 2022 AES cipher a second key, as a server shared by several users has.
func NewShadowsocks(t testing.TB, n *Net, method string, withRelay bool) *Shadowsocks {
	t.Helper()
	s := &Shadowsocks{Server: &Server{net: n}, method: method, size: 32, is2022: strings.HasPrefix(method, "2022-")}
	if strings.Contains(method, "aes-128") {
		s.size = 16
	}
	password := "a pass:word/" + rand.Text()
	if s.is2022 {
		s.key = make([]byte, s.size)
		_, _ = rand.Read(s.key)
		password = base64.StdEncoding.EncodeToString(s.key)
		if withRelay {
			s.relay = make([]byte, s.size)
			_, _ = rand.Read(s.relay)
			password = base64.StdEncoding.EncodeToString(s.relay) + ":" + password
		}
	} else {
		var last []byte
		for len(s.key) < s.size {
			sum := md5.Sum(append(bytes.Clone(last), password...)) // #nosec G401
			last = sum[:]
			s.key = append(s.key, last...)
		}
		s.key = s.key[:s.size]
	}
	s.start(t, s.serve)
	userinfo := base64.RawURLEncoding.EncodeToString([]byte(method + ":" + password))
	if s.is2022 {
		userinfo = method + ":" + url.QueryEscape(password)
	}
	s.Link = fmt.Sprintf("ss://%s@%s#a%%20server", userinfo, s.Addr)
	s.wg.Go(s.serveUDP)
	return s
}

// CloseUDP closes the server's UDP port, as if it had none: the system then
// refuses packets to it.
func (s *Shadowsocks) CloseUDP() { _ = s.udp.Close() }

func (s *Shadowsocks) aead(key []byte) cipher.AEAD {
	if strings.Contains(s.method, "chacha20") {
		a, err := chacha20poly1305.New(key)
		must(err)
		return a
	}
	b, err := aes.NewCipher(key)
	must(err)
	a, err := cipher.NewGCM(b)
	must(err)
	return a
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

// subkey makes the key of one stream or UDP session.
func (s *Shadowsocks) subkey(salt []byte) cipher.AEAD {
	if s.is2022 {
		return s.aead(derive("shadowsocks 2022 session subkey", s.key, salt))
	}
	k, err := hkdf.Key(sha1.New, s.key, salt, "ss-subkey", s.size)
	must(err)
	return s.aead(k)
}

func derive(context string, key, salt []byte) []byte {
	out := make([]byte, len(key))
	blake3.DeriveKey(out, context, append(bytes.Clone(key), salt...))
	return out
}

func block(key []byte) cipher.Block {
	b, err := aes.NewCipher(key)
	must(err)
	return b
}

func idHash(key []byte) []byte {
	h := blake3.Sum512(key)
	return h[:16]
}

func (s *Shadowsocks) now() uint64 { return uint64(time.Now().Add(s.Skew.get()).Unix()) }

func (s *Shadowsocks) checkTime(b []byte) error {
	if d := int64(s.now()) - int64(binary.BigEndian.Uint64(b)); d > 30 || d < -30 {
		return errors.New("bad time")
	}
	return nil
}

// sealed is one direction of a stream.
type sealed struct {
	a     cipher.AEAD
	nonce [12]byte
}

func (s *sealed) step() {
	for i := range s.nonce {
		s.nonce[i]++
		if s.nonce[i] != 0 {
			return
		}
	}
}

func (s *sealed) seal(dst, b []byte) []byte {
	defer s.step()
	return s.a.Seal(dst, s.nonce[:], b, nil)
}

func (s *sealed) read(r io.Reader, n int) ([]byte, error) {
	b := make([]byte, n+16)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	defer s.step()
	return s.a.Open(b[:0], s.nonce[:], b, nil)
}

// stream is a client's connection once its first header has been read.
type stream struct {
	conn     *net.TCPConn // not embedded: io.Copy would find its shortcuts
	s        *Shadowsocks
	in, out  sealed
	rest     []byte
	reqSalt  []byte
	answered bool
}

func (c *stream) Read(p []byte) (int, error) {
	for len(c.rest) == 0 {
		size, err := c.in.read(c.conn, 2)
		if err != nil {
			return 0, err
		}
		if c.rest, err = c.in.read(c.conn, int(binary.BigEndian.Uint16(size))); err != nil {
			return 0, err
		}
	}
	n := copy(p, c.rest)
	c.rest = c.rest[n:]
	return n, nil
}

func (c *stream) Write(p []byte) (int, error) {
	var b []byte
	total := len(p)
	if !c.answered {
		c.answered = true
		salt := make([]byte, c.s.size)
		_, _ = rand.Read(salt)
		c.out.a = c.s.subkey(salt)
		b = salt
		if c.s.is2022 {
			first := p[:min(len(p), 1000)]
			p = p[len(first):]
			head := binary.BigEndian.AppendUint64([]byte{1}, c.s.now())
			head = append(head, c.reqSalt...)
			head = binary.BigEndian.AppendUint16(head, uint16(len(first)))
			b = c.out.seal(b, head)
			b = c.out.seal(b, first)
		}
	}
	for len(p) > 0 {
		part := p[:min(len(p), 0x3fff)]
		p = p[len(part):]
		b = c.out.seal(b, binary.BigEndian.AppendUint16(nil, uint16(len(part))))
		b = c.out.seal(b, part)
	}
	if _, err := c.conn.Write(b); err != nil {
		return 0, err
	}
	return total, nil
}

func (c *stream) Close() error { return c.conn.Close() }

func (c *stream) CloseWrite() error { return c.conn.CloseWrite() }

func (s *Shadowsocks) serve(c net.Conn) {
	st := &stream{conn: c.(*net.TCPConn), s: s, reqSalt: make([]byte, s.size)}
	dest, err := s.accept(st)
	if err != nil {
		// Like real servers, say nothing to a client with the wrong key.
		_, _ = io.Copy(io.Discard, c)
		return
	}
	out, err := s.net.dial("tcp", dest)
	if err != nil {
		return
	}
	if len(st.rest) > 0 {
		if _, err := out.Write(st.rest); err != nil {
			return
		}
		st.rest = nil
	}
	s.join(st, out)
}

// accept reads the client's first header.
func (s *Shadowsocks) accept(st *stream) (dest string, err error) {
	c := st.conn
	if _, err := io.ReadFull(c, st.reqSalt); err != nil {
		return "", err
	}
	st.in.a = s.subkey(st.reqSalt)
	if !s.is2022 {
		// The address may come with the first data.
		if dest, err = readAddr(st); err != nil {
			return "", err
		}
		return dest, nil
	}
	if s.relay != nil {
		id := make([]byte, 16)
		if _, err := io.ReadFull(c, id); err != nil {
			return "", err
		}
		block(derive("shadowsocks 2022 identity subkey", s.relay, st.reqSalt)).Decrypt(id, id)
		if !bytes.Equal(id, idHash(s.key)) {
			return "", errors.New("unknown user")
		}
	}
	head, err := st.in.read(c, 11)
	if err != nil {
		return "", err
	}
	if head[0] != 0 {
		return "", errors.New("bad type")
	}
	if err := s.checkTime(head[1:]); err != nil {
		return "", err
	}
	rest, err := st.in.read(c, int(binary.BigEndian.Uint16(head[9:])))
	if err != nil {
		return "", err
	}
	r := bytes.NewReader(rest)
	if dest, err = readAddr(r); err != nil {
		return "", err
	}
	if st.rest, err = afterPadding(r); err != nil {
		return "", err
	}
	return dest, nil
}

func afterPadding(r *bytes.Reader) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	pad := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(r, pad); err != nil {
		return nil, err
	}
	if len(bytes.Trim(pad, "\x00")) > 0 {
		return nil, errors.New("the padding has data in it")
	}
	return io.ReadAll(r)
}

// udpClient is one client's UDP session.
type udpClient struct {
	from    netip.AddrPort
	session []byte // the client's, 2022 only
	own     uint64
	packet  uint64
	mu      sync.Mutex
	out     map[string]net.Conn
}

func (s *Shadowsocks) serveUDP() {
	clients := map[string]*udpClient{}
	var wg sync.WaitGroup
	defer wg.Wait()
	defer func() {
		for _, c := range clients {
			for _, o := range c.out {
				_ = o.Close()
			}
		}
	}()
	b := make([]byte, 65535)
	for {
		n, from, err := s.udp.ReadFromUDPAddrPort(b)
		if err != nil {
			return
		}
		if s.Mute.Load() || s.NoUDP.Load() {
			continue
		}
		body, session, err := s.openPacket(bytes.Clone(b[:n]))
		if err != nil {
			continue
		}
		r := bytes.NewReader(body)
		dest, err := readAddr(r)
		if err != nil {
			continue
		}
		id := from.String() + string(session)
		c := clients[id]
		if c == nil {
			var own [8]byte
			_, _ = rand.Read(own[:])
			c = &udpClient{from: from, session: session, own: binary.BigEndian.Uint64(own[:]), out: map[string]net.Conn{}}
			clients[id] = c
		}
		o := c.out[dest]
		if o == nil {
			if o, err = s.net.dial("udp", dest); err != nil {
				continue
			}
			c.out[dest] = o
			wg.Go(func() {
				b := make([]byte, 65535)
				addr := AppendAddr(nil, netip.MustParseAddrPort(dest))
				for {
					n, err := o.Read(b)
					if err != nil {
						return
					}
					for _, p := range s.mangle(append(bytes.Clone(addr), b[:n]...)) {
						_, _ = s.udp.WriteToUDPAddrPort(s.sealPacket(c, p), c.from)
					}
				}
			})
		}
		payload, _ := io.ReadAll(r)
		_, _ = o.Write(payload)
	}
}

// openPacket decrypts a client's packet into the address and what follows.
func (s *Shadowsocks) openPacket(b []byte) (body, session []byte, err error) {
	short := errors.New("short packet")
	if !s.is2022 {
		if len(b) < s.size+16 {
			return nil, nil, short
		}
		body, err = s.subkey(b[:s.size]).Open(nil, make([]byte, 12), b[s.size:], nil)
		return body, nil, err
	}
	if s.wide() {
		if len(b) < 24+16 {
			return nil, nil, short
		}
		a, err := chacha20poly1305.NewX(s.key)
		must(err)
		if b, err = a.Open(nil, b[:24], b[24:], nil); err != nil {
			return nil, nil, err
		}
		if len(b) < 16 {
			return nil, nil, short
		}
		session, body = b[:8], b[16:]
	} else {
		if len(b) < 32 {
			return nil, nil, short
		}
		head := b[:16]
		first := s.key
		if s.relay != nil {
			first = s.relay
		}
		block(first).Decrypt(head, head)
		b = b[16:]
		if s.relay != nil {
			id := b[:16]
			block(s.relay).Decrypt(id, id)
			for i := range id {
				id[i] ^= head[i]
			}
			if !bytes.Equal(id, idHash(s.key)) {
				return nil, nil, errors.New("unknown user")
			}
			b = b[16:]
		}
		session = head[:8]
		if body, err = s.subkey(session).Open(nil, head[4:16], b, nil); err != nil {
			return nil, nil, err
		}
	}
	if len(body) < 11 || body[0] != 0 {
		return nil, nil, short
	}
	if err := s.checkTime(body[1:]); err != nil {
		return nil, nil, err
	}
	body, err = afterPadding(bytes.NewReader(body[9:]))
	return body, session, err
}

// wide reports the cipher that encrypts whole packets with a 24-byte nonce.
func (s *Shadowsocks) wide() bool { return s.method == "2022-blake3-chacha20-poly1305" }

func (s *Shadowsocks) sealPacket(c *udpClient, b []byte) []byte {
	if !s.is2022 {
		salt := make([]byte, s.size)
		_, _ = rand.Read(salt)
		return s.subkey(salt).Seal(salt, make([]byte, 12), b, nil) // #nosec G407 -- the protocol's nonce: each packet has its own key
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	body := binary.BigEndian.AppendUint64([]byte{1}, s.now())
	body = append(body, c.session...)
	body = append(body, 0, 3, 0, 0, 0)
	body = append(body, b...)
	own := c.own
	if f := s.Forge.get(); f != nil {
		body = f(&own, body)
	}
	head := binary.BigEndian.AppendUint64(nil, own)
	head = binary.BigEndian.AppendUint64(head, c.packet)
	c.packet++
	if s.wide() {
		a, err := chacha20poly1305.NewX(s.key)
		must(err)
		nonce := make([]byte, 24)
		_, _ = rand.Read(nonce)
		return a.Seal(nonce, nonce, append(head, body...), nil)
	}
	out := make([]byte, 16, 32+len(body))
	block(s.key).Encrypt(out, head)
	return s.subkey(head[:8]).Seal(out, head[4:16], body, nil)
}
