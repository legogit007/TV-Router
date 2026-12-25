package tvroute

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/legogit007/tv-router/golib/internal/testnet"
)

func TestTunnelHealthRule(t *testing.T) {
	t0 := time.Unix(1_000_000, 0)
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	limit := int(notRespondingAfter / time.Second)

	// Idle: no handshake, nothing sent, for ever: never flagged.
	h := &tunnelHealth{}
	for s := 0; s < 600; s += 5 {
		if h.update(at(s), -1, 0) || h.down {
			t.Fatal("idle tunnel flagged")
		}
	}
	// Idle with an old handshake: not flagged either.
	h = &tunnelHealth{lastTx: 500}
	if h.update(at(0), 900, 500) || h.update(at(limit+5), 905, 500) || h.down {
		t.Fatal("idle tunnel with an old handshake flagged")
	}

	// Sending, answered at once: never flagged.
	h = &tunnelHealth{}
	h.update(at(0), -1, 148)
	if h.update(at(3), 2, 400) || h.down {
		t.Fatal("answered tunnel flagged")
	}

	// Sending with no answer: flagged after notRespondingAfter, once.
	h = &tunnelHealth{}
	if h.update(at(0), -1, 148) {
		t.Fatal("flagged at the first send")
	}
	if h.update(at(limit-1), -1, 296) {
		t.Fatal("flagged too early")
	}
	if !h.update(at(limit), -1, 444) || !h.down {
		t.Fatal("not flagged after the limit")
	}
	if h.update(at(limit+5), -1, 592) {
		t.Fatal("reported twice")
	}
	// A handshake brings it back, once.
	if !h.update(at(limit+10), 1, 900) || h.down {
		t.Fatal("recovery not reported")
	}
	if h.update(at(limit+15), 6, 1000) {
		t.Fatal("recovery reported twice")
	}

	// Keys expired (handshake older than 180 s) and sending with no answer.
	h = &tunnelHealth{lastTx: 10_000}
	h.update(at(0), 181, 10_148)
	if !h.update(at(limit), int64(181+limit), 10_296) {
		t.Fatal("expired keys + unanswered sends not flagged")
	}
	// 179 s is still a usable session: not "trying".
	h = &tunnelHealth{lastTx: 10_000}
	h.update(at(0), 179, 10_148)
	if h.update(at(limit), 179, 10_296) || h.down {
		t.Fatal("tunnel with a valid session flagged")
	}
}

// silentPeer is a UDP endpoint that receives and never answers: a server
// that went away without the TV's network noticing.
func silentPeer(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		b := make([]byte, 2048)
		for {
			if _, _, err := pc.ReadFrom(b); err != nil {
				return
			}
		}
	}()
	return pc.LocalAddr().String()
}

func TestTunnelWatchFlagsSilentPeerOnly(t *testing.T) {
	every, after := tunnelWatchEvery, notRespondingAfter
	tunnelWatchEvery, notRespondingAfter = 50*time.Millisecond, time.Second
	t.Cleanup(func() { tunnelWatchEvery, notRespondingAfter = every, after })

	owner := fakeOwner{80: 10001, 81: 10002}
	lines := &lineLog{}
	r := NewRouter(lines, owner)
	defer r.Stop()
	addFakeTunnel(t, r, "UK", "198.51.100.44")
	cPriv, _, _, _ := genKey(t)
	_, deadPub, _, _ := genKey(t)
	conf := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\nDNS = 10.0.0.1\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = %s\n", cPriv, deadPub, silentPeer(t))
	if err := r.AddTunnel("NZ", conf); err != nil {
		t.Fatal(err)
	}
	if err := r.SetUidMap("10001=UK\n10002=NZ"); err != nil {
		t.Fatal(err)
	}
	hostTun, apps, err := testnet.CreateNetTUN([]netip.Addr{hostV4}, nil, r.MTU())
	if err != nil {
		t.Fatal(err)
	}
	if err := r.startWithDevice(hostTun); err != nil {
		t.Fatal(err)
	}
	// One app per tunnel tries to connect (port 80 → UK app, 81 → NZ app).
	for _, port := range []int{80, 81} {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if c, err := apps.DialContext(ctx, "tcp4", fmt.Sprintf("10.0.0.1:%d", port)); err == nil {
				_ = c.Close()
			}
		}()
	}
	status := func() map[string]bool {
		var s struct {
			Tunnels []TunnelStatus `json:"tunnels"`
		}
		if err := json.Unmarshal([]byte(r.StatusJSON()), &s); err != nil {
			t.Fatal(err)
		}
		m := map[string]bool{}
		for _, ts := range s.Tunnels {
			m[ts.Country] = ts.NotResponding
		}
		return m
	}
	deadline := time.Now().Add(5 * time.Second)
	for !status()["NZ"] && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	got := status()
	if !got["NZ"] {
		t.Fatalf("silent NZ peer not flagged; log: %q", lines.all())
	}
	if got["UK"] {
		t.Fatalf("answering UK peer flagged; log: %q", lines.all())
	}
	if lines.count("[NZ] not responding") != 1 || lines.has("[UK] not responding") {
		t.Fatalf("log lines wrong: %q", lines.all())
	}
}
