package tvroute

// Health check: finds out now and then whether every country's own server is
// still there.
//
// The tunnel watch (tunnelwatch.go) judges a server by what a tunnel sends
// and hears, and an idle tunnel sends nothing. Without this check, a server
// that died while no app used its country would be noticed only once an app
// needs it, and the spare config would start only then.
//
// A VPN server gets a handshake. Through a proxy goes the small DNS request
// that its client also sends when apps get no answer (proxyclient.Client.Ask),
// to the DNS server its apps use. Whether the server answered shows in the tunnel's
// counters, where the tunnel watch looks.

import "time"

// Package variables so tests can run the check quickly.
var (
	healthFirst = 15 * time.Second // routing and the network have settled by then
	healthEvery = 5 * time.Minute
	healthFresh = 2 * time.Minute // a server heard this lately is there; WireGuard itself renews a busy tunnel's keys this often
)

// needsHealthCheck takes the seconds since the server was last heard, -1 for
// never.
func needsHealthCheck(age int64) bool {
	return age < 0 || time.Duration(age)*time.Second >= healthFresh
}

// watchHealth asks every country's server until stop is closed.
func (r *Router) watchHealth(stop <-chan struct{}) {
	defer r.wg.Done()
	defer func() {
		if p := recover(); p != nil {
			r.logf("health check stopped: %v", p)
		}
	}()
	next := time.NewTimer(healthFirst)
	defer next.Stop()
	for {
		select {
		case <-stop:
			return
		case <-next.C:
		}
		for _, t := range r.countryTunnels() {
			t.askServer()
		}
		next.Reset(healthEvery)
	}
}

// askServer has the server show that it is there, unless it just did. It
// doesn't wait for the answer.
func (t *tunnel) askServer() {
	if t.noAddr.Load() {
		return // its name is being looked up (spares.go)
	}
	if age, _ := t.heard(); !needsHealthCheck(age) {
		return
	}
	if t.proxy != nil {
		t.proxy.Ask()
		return
	}
	t.dev.AskPeer(t.serverKey())
}
