// Command exitcheck connects to each WireGuard config, or text file with a
// Shadowsocks, SOCKS5 or Hysteria 2 link, given on the command line (one at a time, on a
// computer, through a userspace stack: nothing on the computer is rerouted),
// reads the tunnel's exit IP from ipify through that tunnel, then looks the exit
// IP up in two public IP-reputation services (ip-api.com and proxycheck.io) over
// the normal connection.
//
// Purpose: before importing a config into TV Router, see where its exit IP
// is and how public IP databases classify it (hosting, proxy or VPN, and the
// network it belongs to).
//
// Only exit IPs are sent to the reputation services. Keys
// never leave the config files, a proxy's password goes only to that proxy, and
// neither is ever printed (wgprobe errors exclude them).
// Not part of the Android app (gomobile binds only wgprobe, tvroute and
// phonesend).
//
//	go run ./cmd/exitcheck DE-1.conf DE-2.conf ...
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/legogit007/tv-router/golib/internal/proxylink"
	"github.com/legogit007/tv-router/golib/internal/wgconf"
	"github.com/legogit007/tv-router/golib/wgprobe"
)

type probe struct {
	Name   string `json:"name"`
	ExitIP string `json:"exitIp"`
	Error  string `json:"error"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: exitcheck file.conf [file.conf ...]")
		os.Exit(2)
	}
	fmt.Printf("%-22s %-16s %-16s %-28s %-8s %-10s %s\n", "config", "entry", "exit", "network", "hosting", "proxy", "type / operator")
	for _, path := range os.Args[1:] {
		name := filepath.Base(path)
		text, err := os.ReadFile(path) // #nosec G304 G703 -- a file named on the command line by the user
		if err != nil {
			fmt.Printf("%-22s read failed: %v\n", name, err)
			continue
		}
		entry := "?"
		if l, err := proxylink.Parse(string(text)); err == nil {
			entry = l.Host
		} else if cfg, err := wgconf.Parse(string(text)); err == nil && len(cfg.Peers) > 0 {
			if h, _, err := net.SplitHostPort(cfg.Peers[0].Endpoint); err == nil {
				entry = h
			}
		}
		// One tunnel at a time, so each config's key runs alone.
		s := wgprobe.NewProber(nil)
		if err := s.AddTunnel(name, string(text)); err != nil {
			fmt.Printf("%-22s %-16s tunnel failed: %v\n", name, entry, err)
			continue
		}
		var res []probe
		_ = json.Unmarshal([]byte(s.ProbeAll("", 20)), &res)
		s.StopAll()
		if len(res) != 1 || res[0].ExitIP == "" {
			msg := "no exit IP"
			if len(res) == 1 && res[0].Error != "" {
				msg = res[0].Error
			}
			fmt.Printf("%-22s %-16s probe failed: %s\n", name, entry, msg)
			continue
		}
		// The exit IP comes from a server reached through the tunnel: only a
		// real address goes into the lookup URLs below.
		addr, err := netip.ParseAddr(strings.TrimSpace(res[0].ExitIP))
		if err != nil {
			fmt.Printf("%-22s %-16s probe failed: the answer was not an IP address\n", name, entry)
			continue
		}
		ip := addr.String()
		netw, hosting := ipAPI(ip)
		proxy, kind := proxyCheck(ip)
		fmt.Printf("%-22s %-16s %-16s %-28s %-8s %-10s %s\n", name, entry, ip, trunc(netw, 28), hosting, proxy, kind)
		time.Sleep(1500 * time.Millisecond) // stay well under ip-api's 45 requests/min
	}
}

var client = &http.Client{Timeout: 15 * time.Second}

func getJSON(url string, v any) error {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }() // read-only body
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// ipAPI returns "AS… org" and whether ip-api.com calls the IP hosting.
func ipAPI(ip string) (network, hosting string) {
	var r struct {
		Status  string `json:"status"`
		AS      string `json:"as"`
		Hosting bool   `json:"hosting"`
		Country string `json:"countryCode"`
		City    string `json:"city"`
	}
	// ip-api's free endpoint is HTTP only.
	if err := getJSON("http://ip-api.com/json/"+ip+"?fields=status,countryCode,city,as,hosting", &r); err != nil || r.Status != "success" {
		return "lookup failed", "?"
	}
	return r.Country + " " + r.City + " " + r.AS, strconv.FormatBool(r.Hosting)
}

// proxyCheck returns proxycheck.io's proxy verdict and "type / operator".
func proxyCheck(ip string) (proxy, kind string) {
	var r map[string]json.RawMessage
	if err := getJSON("https://proxycheck.io/v2/"+ip+"?vpn=1&asn=1", &r); err != nil {
		return "?", "lookup failed"
	}
	var e struct {
		Proxy    string `json:"proxy"`
		Type     string `json:"type"`
		Operator struct {
			Name string `json:"name"`
		} `json:"operator"`
	}
	if err := json.Unmarshal(r[ip], &e); err != nil {
		return "?", "lookup failed"
	}
	k := e.Type
	if e.Operator.Name != "" {
		k += " / " + e.Operator.Name
	}
	return e.Proxy, strings.TrimSpace(k)
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}
