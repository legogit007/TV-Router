# Location check

*Countries › Location check* shows which country public IP-location services
place each country's exit IP in, and whether one lists it as a VPN or hosting
address. Streaming apps that block VPNs or check your location often use the
same kind of data. If a service places your India tunnel's exit IP in
Singapore, an app that uses similar data may treat you as being in Singapore.

It's **off by default**. While it's off, nothing is sent. While it's on,
requests are sent only when you select *Check locations*, unless you also turn
on its exit IP log.

## Exit IP log

*Exit IP log* appears under *Location check* while that is on, and is off until
you turn it on. While routing is on, it asks Cloudflare's trace page
(`https://1.1.1.1/cdn-cgi/trace`) through each country's tunnel or proxy: about
15 seconds after it starts, then every 5 minutes. It notes the exit IP and the
country Cloudflare places it in, so a "not available in your location" error
can be matched to the exit IP at that moment.

*Diagnostics › Routing status* shows the log. It holds the last 300 checks, in
memory only, and is erased when you turn it, *Location check* or routing off.
The first exit IP of each country, each change and failed checks are also written
to the diagnostics log, which is in memory only, while the app runs.
Turning *Location check* on again doesn't turn the log on again.

Whether a server still answers is checked without it: a VPN server gets a
handshake, and a proxy is sent the DNS request described in
[interfaces.md](interfaces.md#dns-server-of-a-proxy-link)
(`golib/tvroute/healthcheck.go`).

## What Check locations sends, and to whom

For each country, through that country's own tunnel (routing on or off), so
each service sees only the tunnel's exit IP, never your home address:

| Service       | Request                              | What it says                                                                                                     | Free use (read 2026-12-11)                                                                                                         |
| ------------- | ------------------------------------ | ---------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| Cloudflare    | `https://1.1.1.1/cdn-cgi/trace`      | `loc=`: the country Cloudflare places the IP in. Also gives the exit IP used below                               | No key                                                                                                                             |
| country.is    | `https://api.country.is/`            | The country in MaxMind GeoLite2, a database many services use                                                    | No key; "No quotas"; says it doesn't log requests                                                                                  |
| ipapi.is      | `https://api.ipapi.is/`              | Its own database's country and network                                                                           | No key: 30 lookups per IP per day; VPN flags need a key, so none are used                                                          |
| proxycheck.io | `https://proxycheck.io/v3/<exit IP>` | Country, and whether the IP is known as a VPN, proxy or hosting address, with the VPN operator's name when known | No key: 100 queries per IP per day. Its terms ask client software to let users supply their own key: *proxycheck.io key* does that |

Host names are looked up with DNS over HTTPS at `1.1.1.1` (Cloudflare's JSON
API), through the same tunnel, so no DNS request leaves outside it. Redirects
aren't followed. Answers are capped at 64 KiB each and checked: only
two-letter country codes are kept, text is shortened and control characters
removed.

A VPN exit IP is shared by many people, so a keyless daily limit can already
be used up by others. That service then shows an error, and the others still
answer.

Services not used, and why (terms and docs read on 2026-12-11):

- ip-api.com: free use is HTTP only and non-commercial.
- ipinfo.io: VPN and hosting flags only on paid plans, and its licence needs a
  separate agreement to use the data in a distributed product.
- ipwho.is: flags only on paid plans, and its terms limit use to personal or
  internal business purposes.
- ip2location.io: needs a key, which may not be embedded in distributed apps.
- iplocate.io: no keyless use or terms found.

## What is kept

Nothing on disk. Results are shown under each country and written to the
log in memory. Turning the switch off clears them. Your proxycheck.io key, if
you save one, stays in the app's private storage, is excluded from Android
backups, and is sent only to proxycheck.io (in the request URL, over HTTPS).
Error messages never include it.

## Implementation

`golib/internal/geocheck` makes the requests through whatever dialer it's
given:

- **Routing on:** `tvroute.Router.CheckLocations` uses the check stack the
  exit IP log uses (local ports 1000–1023, which no Android app can bind), so
  the requests leave exactly like routed apps' traffic and don't touch their
  flows.
- **Routing off:** `wgprobe.Prober.CheckLocations` starts each country's
  tunnel in userspace, as *Check exit IPs* does.

`geocheck_test.go` covers parsing, DoH, limits, refused answers and keeping
the key out of errors.
