package wgprobe

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/legogit007/tv-router/golib/internal/proxytest"
)

type lines struct {
	mu  sync.Mutex
	all string
}

func (l *lines) Log(s string) { l.mu.Lock(); l.all += s + "\n"; l.mu.Unlock() }

func TestProxies(t *testing.T) {
	n := proxytest.NewNet(t, "203.0.113.50")
	socks := proxytest.NewSOCKS5(t, n, "someuser", "somepass")
	ss := proxytest.NewShadowsocks(t, n, "2022-blake3-aes-128-gcm", false)
	hy := proxytest.NewHysteria2(t, n, proxytest.Hysteria2Options{Pass: "somepass"})
	log := &lines{}
	s := NewProber(log)
	defer s.StopAll()
	for name, c := range map[string]string{"SE": socks.Link, "FI": ss.Link, "DK": hy.Link} {
		if err := s.AddTunnel(name, c); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.AddTunnel("SE", ss.Link); err == nil {
		t.Error("added twice")
	}
	var res []ProbeResult
	if err := json.Unmarshal([]byte(s.ProbeAll("http://web.example/", 5)), &res); err != nil {
		t.Fatal(err)
	}
	if len(res) != 3 {
		t.Fatalf("%+v", res)
	}
	for _, r := range res {
		if r.ExitIP != "203.0.113.50" || r.Error != "" || r.HandshakeAgeSec < 0 || r.RxBytes == 0 || r.TxBytes == 0 || r.InterfaceAddress+r.AllowedIPs+r.DNS != "" {
			t.Errorf("%+v", r)
		}
	}
	if n.Count("tcp web.example:80") != 3 {
		t.Errorf("the name wasn't left to the proxies: %q", n.Asked())
	}

	var speed []SpeedResult
	if err := json.Unmarshal([]byte(s.SpeedTestAll("http://203.0.113.5/down?bytes=%d", 1<<20, 10)), &speed); err != nil {
		t.Fatal(err)
	}
	for _, r := range speed {
		if r.Bytes != 1<<20 || r.Error != "" {
			t.Errorf("%+v", r)
		}
	}

	out, err := s.CheckLocations("", 5)
	if err != nil || !strings.Contains(out, `"country":"SE"`) {
		t.Errorf("%s, %v", out, err)
	}
	if !slices.ContainsFunc(n.Asked(), func(a string) bool { return strings.HasSuffix(a, ":443") }) {
		t.Error("the location check didn't use a proxy")
	}
	s.StopAll()
	if strings.Contains(log.all+fmt.Sprint(res, speed, out), "some") || strings.Contains(log.all, "127.0.0.1") {
		t.Errorf("the link is in %s", log.all)
	}
}

// A link's DNS server looks the names up, so Check exit IPs fails where the
// apps' lookups do.
func TestProxyWithDNSServer(t *testing.T) {
	n := proxytest.NewNet(t, "203.0.113.50")
	s := NewProber(nil)
	defer s.StopAll()
	if err := s.AddTunnel("SE", proxytest.NewSOCKS5(t, n, "", "").LinkWithDNS("192.168.77.5")); err != nil {
		t.Fatal(err)
	}
	probe := func() (r []ProbeResult) {
		if err := json.Unmarshal([]byte(s.ProbeAll("http://web.example/", 5)), &r); err != nil || len(r) != 1 {
			t.Fatalf("%+v, %v", r, err)
		}
		return r
	}
	if r := probe()[0]; r.ExitIP != "203.0.113.50" || n.Count("tcp 192.168.77.5:53") == 0 {
		t.Errorf("%+v, asked %q", r, n.Asked())
	}
	n.RefuseDNS.Store(true)
	if r := probe()[0]; !strings.Contains(r.Error, "the DNS server in its link") || strings.Contains(r.Error, "192.168") {
		t.Errorf("%+v", r)
	}
	if n.Count("tcp web.example:80") != 0 {
		t.Error("the proxy was given the name")
	}
}

func TestProxyErrors(t *testing.T) {
	n := proxytest.NewNet(t, "x")
	gone := proxytest.NewSOCKS5(t, n, "someuser", "somepass")
	gone.Stop()
	s := NewProber(nil)
	defer s.StopAll()
	if err := s.AddTunnel("SE", gone.Link); err != nil {
		t.Fatal(err)
	}
	out := s.ProbeAll("http://203.0.113.5/", 3)
	if !strings.Contains(out, "refused") || strings.Contains(out, "some") || strings.Contains(out, gone.Addr.String()) {
		t.Error(out)
	}
	for _, bad := range []string{"ss://none:somepass@192.0.2.1:1", "socks5://someuser:somepass@bad.invalid:1080", "hy2://somepass@bad.invalid"} {
		if err := s.AddTunnel("FI", bad); err == nil || strings.Contains(err.Error(), "some") || strings.Contains(err.Error(), "invalid:") {
			t.Errorf("%v", err)
		}
	}
}
