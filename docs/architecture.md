# Architecture

How TV Router is put together: the parts, how a packet travels, and the
decisions behind the design. Inputs and outputs (config format, adb paths,
desktop tools) are in [interfaces.md](interfaces.md); building and testing are
in [building.md](building.md).

## Goals

- **Per-app countries on one TV.** Each app the user picks leaves through the
  WireGuard tunnel, or the proxy, of its own country. Every other app stays on the normal
  connection.
- **No leaks.** An app that has a country never falls back to the home
  connection. If its tunnel is down, its traffic is dropped.
- **Blocking without a server.** Ads and trackers are filtered on the TV,
  using lists built into the APK.
- **Runs unattended for weeks.** Routing comes back after a reboot, an app
  update or a crash. A dead server fails over to a spare, and route changes
  never leave a gap.
- **Nothing secret leaves the TV.** Configs are encrypted at rest and can't be
  read back. Logs and status output never contain keys. See
  [PRIVACY.md](../PRIVACY.md).
- **Usable with a remote.** The TV screen works with a D-pad and TalkBack.
  Typing is done on a phone or over adb.

## Repository layout

```
golib/             Go library, bound to Android with gomobile
  tvroute/         the router: TUN, per-app routing, NAT, DNS, blocking
  wgprobe/         WireGuard tunnels, exit-IP check and speed test
  phonesend/       the Send from phone receiver
  filter/          DNS, TLS SNI and QUIC SNI parsing; blocklists
  internal/        config and link parsers, proxy client, signed list bundles, test helpers
  cmd/listsign/    builds and signs list updates (desktop tool)
  cmd/exitcheck/   checks configs from a computer (desktop tool)
android/           the Android TV app
branding/          logo and image sources, rendered with Swift on macOS
docs/              architecture, building, interfaces, the Send from phone design, the location check
scripts/           sign and install, and check the app on a TV over adb
```

## The parts

```mermaid
flowchart LR
  subgraph TV["Android TV"]
    subgraph App["TV Router app process"]
      UI["MainActivity + RouterViewModel<br/>(Compose for TV)"]
      VPN["RouterVpnService"]
      State["RoutingState"]
      Stores["ConfigStore · RouteStore · Settings"]
      Prov["ImportProvider (adb)"]
      Phone["PhoneImport"]
      subgraph Go["golib.aar (gomobile)"]
        Router["tvroute.Router"]
        Filter["filter"]
        Probe["wgprobe"]
        Recv["phonesend.Receiver"]
      end
    end
    Guard["GuardService<br/>(:guard process)"]
    Apps["Routed apps"]
  end
  Apps -- "TUN packets" --> Router
  Router -- "WireGuard UDP<br/>(normal network)" --> Servers["WireGuard servers"]
  Router -- "Shadowsocks, SOCKS5, Hysteria 2<br/>(normal network)" --> Proxies["Proxy servers"]
  Router -- "direct exit" --> Net["Normal connection"]
  UI --> VPN --> Router
  VPN --> State --> UI
  Prov --> Stores
  Phone --> Recv
  Recv <-- "LAN http" --> PhoneBrowser["Phone browser"]
  Guard -. "restarts after a crash" .-> VPN
```

TV Router has two halves:

- **`golib/`, the Go library**, does everything that touches packets. gomobile
  binds three of its packages into `golib.aar`, and their exported API uses
  only gobind types: `tvroute` (the router), `wgprobe` (stand-alone tunnels
  for the exit-IP check, the speed test and the location check) and
  `phonesend` (the Send from phone receiver). Every exported method recovers
  from panics, so no panic crosses into Kotlin.
- **`android/`, the Kotlin app**, owns everything Android: the VPN interface,
  storage, permissions, the screen and the system services.

### Go library

| Package                                           | Role                                                                                                                                                                           |
| ------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `tvroute`                                         | The router. Reads the TUN, keeps a flow table, maps each flow's owner UID to a country, applies NAT and the DNS redirect, filters, and writes into the country's WireGuard device |
| `filter`                                          | Hashed domain lists, plus parsers for DNS, the TLS ClientHello and the QUIC Initial. Fuzzed                                                                                     |
| `wgprobe`                                         | WireGuard tunnels on their own userspace stacks, apart from routing: exit IP, speed test, location check                                                                        |
| `phonesend`                                       | A short-lived LAN http server for config upload and backup ([send-from-phone.md](send-from-phone.md))                                                                           |
| `internal/wgconf`                                 | wg-quick `.conf` parser with AmneziaWG's settings, shared by the router and the prober. Its errors never include keys                                                          |
| `internal/wgengine`                               | Runs a config on wireguard-go, or on amneziawg-go when it has AmneziaWG settings that are on                                                                                   |
| `internal/memtun`                                 | The in-memory tunnel side of a check: its own network stack, with names looked up at the config's DNS servers                                                                  |
| `internal/proxylink`                              | Reads `ss://`, `socks5://` and `hysteria2://` links. Its errors are fixed text, so they never repeat a password                                                               |
| `internal/proxyclient`                            | Shadowsocks, SOCKS5 and Hysteria 2 client: TCP, UDP, DNS over TCP, and whether the proxy still answers. Connects to the proxy server only                                     |
| `internal/dnsmatch`                               | Tells whether a DNS message answers a query. Used by the router and the proxy client. Fuzzed                                                                                  |
| `internal/boringssl`                              | ChaCha20-Poly1305 for 32-bit ARM: BoringSSL's files, unchanged, behind Go's package. Its README says how the build uses it                                                       |
| `internal/listbundle`                             | Builds and checks signed blocklist bundles, and checks the lists the app downloads                                                                                             |
| `internal/geocheck`                               | IP-location lookups through a tunnel ([location-check.md](location-check.md))                                                                                                  |
| `internal/leakcheck`, `internal/quictest`, `internal/wgtest`, `internal/proxytest` | Test helpers, never in the APK: goroutine leak detection, an independent QUIC Initial writer, and WireGuard, AmneziaWG, Shadowsocks, SOCKS5 and Hysteria 2 servers |
| `cmd/listsign`, `cmd/exitcheck`                   | Desktop tools. Not in the APK                                                                                                                                                  |

Inside `tvroute`:

- **Routing core**: `router.go`, `packet.go`, `fragments.go`, `mtu.go`, `tunneldns.go`,
  `icmp.go`, `pipetun.go`, `ipv6.go`.
- **Filtering**: `adblock.go` for the DNS, TLS SNI and QUIC SNI hooks, and
  `direct.go` for the direct exit.
- **Proxy countries**: `proxy.go`, on the same stack as the direct exit.
- **Stitched ads**: `stitch.go` holds the rules and `split.go` the adb-only
  experiment.
- **Staying up**: `tunnelwatch.go`, `healthcheck.go` and `spares.go`.
- **Diagnostics**: `exitlog.go`, `blockedrecent.go`,
  `candidates.go` and `connlog.go`.
- **List updates**: `listupdate.go`.

### Android app

| Class                                     | Role                                                                                                                                                       |
| ----------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `RouterVpnService`                        | Builds the VPN interface, starts the Go router, and swaps the interface on route changes. The only writer of `RoutingState`                                |
| `RoutingState`                            | A process-wide snapshot of what routing is doing, read by the screen, the adb provider, blocking and the updater                                           |
| `MainActivity`, `RouterViewModel`, `ui/`  | The two-pane TV screen. The view model holds state and actions. The activity keeps only what needs an Activity: system dialogs, Settings and the lifecycle |
| `ConfigStore`                             | Configs and spares, encrypted with AES-256-GCM under a Keystore key. The country code is bound in as associated data                                       |
| `RouteStore`, `Settings`                  | App-to-country map (`routes.conf`) and switches (Preferences DataStore)                                                                                    |
| `ImportProvider`                          | The adb interface. Accepts only the shell or root UID. Configs go in and never come out                                                                    |
| `PhoneImport`, `Backup`                   | Wrap `phonesend`. Nothing is stored until the user confirms on the TV                                                                                      |
| `Blocking`                                | Blocking levels, lists, the allow list, signed and downloaded list updates                                                                                 |
| `AutoStart`, `GuardService`               | Bring routing back after a reboot, an update or the process being killed                                                                                   |
| `LocalNetwork`, `Privacy`, `Permissions`  | Home-network exclusions, location-leak checks and the permissions pane                                                                                     |
| `Updater`, `UpdateLogic`                  | In-app updates from immutable GitHub releases, checked before install                                                                                      |
| `Licences`                                | Reads the bundled licence texts for the Licences screen                                                                                                    |

## How a packet travels

1. `RouterVpnService` builds one VPN interface whose allowed list holds the
   apps that have a country, plus apps without one that the user set to a
   blocking level. TV Router itself is never on the list, so its own WireGuard
   UDP and its connections to proxies use the normal network and need no `protect()`.
2. A packet from an allowed app arrives on the TUN. One in fragments is put
   together first (`fragments.go`), so that its owner is known and the filter reads
   all of it, and split again on its way out. For a new TCP or UDP flow
   the router asks Android which app owns it (`getConnectionOwnerUid`), then
   looks up that UID's country. The answer is cached in the flow table. An open
   TCP connection stays there for 2 hours 4 minutes without traffic (RFC 5382),
   anything else for 5 minutes. A full table drops flows quiet for 5 minutes
   before it refuses a new one.
3. The filter sees the first bytes: DNS queries on port 53 to any address,
   the TLS ClientHello, the QUIC Initial. A blocked name gets `0.0.0.0` or
   `::` (UDP DNS), a RST (TCP) or "port unreachable" (QUIC). Every failure path forwards
   the packet unchanged, so filtering can't stop routing.
4. DNS sent to the VPN's DNS address goes to the chosen tunnel's own DNS
   server. With several, or one that has an IPv6 address, `tunneldns.go` asks one
   after another in the same way as the direct exit (6). A config without one that
   its tunnel reaches uses `1.1.1.1`, through the tunnel.
5. The source address is rewritten to the tunnel's address, because configs
   may all share one interface address, and the packet is written into that
   country's wireguard-go or amneziawg-go device. Replies are rewritten back.
6. An app with no country but a blocking level maps to the **direct exit**
   instead. A gVisor stack ends each of its flows and opens it again with an
   ordinary socket on the normal connection, after the same filter. If the
   network has several DNS servers, the next is asked when one fails or takes
   more than a second. The first is then checked by itself, and only if it stays
   silent is the other one asked first, for 5 minutes.
7. A **proxy country** ends each flow in the same kind of stack, but opens it again
   through the proxy: only the proxy server is ever connected to, so a proxy that
   fails leaves nothing that could go out directly. UDP DNS becomes DNS over
   TCP. While the proxy isn't known to carry UDP, other UDP is answered with
   ICMP port unreachable, so apps change to TCP at once.
8. The VPN interface's MTU is the smallest of all countries, but at least 1280, which
   IPv6 needs. For a tunnel with less, the router lowers the segment size TCP
   connections agree on, and tells an app that sends too large a packet its limit
   (`mtu.go`).
9. ICMP errors that come through a WireGuard tunnel go to the app if they quote a packet
   of one of its connections, with the app's addresses put back (`icmp.go`). They
   neither end a connection nor keep it open. Each app has a limit on the
   errors it gets.
10. If an app's country config has no IPv6, or is a proxy, AAAA lookups get NODATA. Packets
   to an address outside the config's `AllowedIPs`, or of an IP version it has no
   address for, get a RST or an ICMP error at once. Without that, apps would wait for a
   timeout before falling back to IPv4.

## Staying up

- **Route changes without a gap.** A change builds and establishes the new
  interface first, hands it to the running router (`Router.replaceTUN`, which
  keeps the tunnels up), and only then closes the old descriptor.
- **Apps installed again.** Android makes a VPN interface for uids, and an app
  that is installed again has a new one. The service hears of the install and
  makes a new interface. Android looks up the uids only when the list of apps
  differs from the last one, so if only a uid has changed, one app is named twice.
  If none of the interface's apps is left, it stays for when one comes back. After
  a restart with none installed there is nothing to make an interface for:
  routing is off, and the watchdog tries again every 15 minutes. The same goes when
  only apps on the normal connection are left and blocking is turned off.
- **An interface the router can't take.** Android has ended the previous one by
  then, so the new one is held open with nobody reading it, which blocks its apps,
  and a new one is tried every 30 seconds. The same happens when reading the
  interface fails (`Router.HostLost`).
- **An app that isn't in the interface.** If the news of an install was missed, or
  the change after it failed, the app uses the normal connection. The service
  looks for such apps every 30 seconds and makes a new interface.
- **A change Android refuses.** The previous interface stays, with the previous
  apps in it, while the router already follows the change. An app that lost its
  country has no network then, and one that was given blocking isn't filtered. So
  any change that fails, also one to what *Local network access* lets bypass the
  VPN, is tried again every 30 seconds until one works. The screen shows the
  failure once, and takes it away when a try works.
- **Network changes.** When the TV moves to another network, `Router.Rebind`
  re-opens WireGuard's sockets on it. A connection through a proxy can't move, so
  `Router.ReconnectProxies` ends them all and apps connect again at once. The
  service asks Android for the best network that isn't a VPN. The *default*
  network won't do: to the app that owns a VPN, that is the VPN itself, so nothing
  about the home network would arrive while routing is on.
- **No network at boot.** With always-on VPN, routing can start before the TV has a
  network. Filtering for apps on the normal connection then starts without DNS
  servers, and gets them when the network arrives. The VPN interface
  stays as it is, unless *Local network access* is on: what bypasses the VPN depends
  on the network.
- **Dead servers.** `tunnelwatch` flags a country whose tunnel keeps sending without
  getting a handshake back. A proxy has no handshakes: when nothing comes back through
  it, it's asked for a DNS answer from the link's DNS server, or `1.1.1.1`, so a dead
  proxy is told from a site that doesn't answer. A dead DNS server is told from a dead
  proxy where the proxy says that it's there (`internal/proxyclient/linkdns.go`).
  An idle tunnel sends nothing, so `healthcheck` asks every country's own server
  every 5 minutes: a handshake for a VPN server, that DNS request for a proxy.
  `spares` first looks the endpoint name up again (dynamic DNS), then moves the country
  to its next spare config. The app-to-country map stays the same.
- **Starting offline.** A tunnel whose server name can't be looked up yet starts
  without an address, and its apps stay blocked. `spares` looks the name up every
  5 seconds for 2 minutes, then every 30 seconds, in turns with trying the spares.
- **One key, one device.** The checks in the app run a country's tunnels
  themselves while routing is off. `KeyGate` ends them however routing starts, and waits
  until their tunnels are closed. It does the same for a VPN service that is still
  stopping when Android starts a new one.
- **Process death.** `GuardService` runs in its own `:guard` process, bound
  by the VPN service. When the main process dies, Android unbinds it, and it
  restarts routing within about a second, because Android doesn't restart a
  VPN service that died with its process. `WatchdogJob` and `BootReceiver`
  cover reboots, app updates and anything the guard misses. All three may
  start in the background because the app holds the VPN app-op.
- **Background work can't crash the VPN.** App work runs on `SafeExecutor`,
  which reports exceptions instead of letting them end the process.

## Key decisions and trade-offs

| Decision                                                  | Why                                                                                                    | Cost                                                                                         |
| --------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------- |
| One VPN interface, many WireGuard devices inside it       | Android runs one VPN at a time. Routing by owner UID gives per-app countries without root              | The app has to do NAT, DNS redirect and flow tracking itself                                 |
| Userspace WireGuard (wireguard-go) and gVisor, in Go      | Runs without root or kernel modules; one tested stack for tunnels, the direct exit and probes          | More CPU than kernel WireGuard; a gomobile `.aar` in the build                               |
| A second engine (amneziawg-go) only for AmneziaWG configs | Plain WireGuard configs keep running on wireguard-go itself                                            | About 0.4 MB more library per CPU type                                                       |
| Proxy countries reuse the direct exit's stack             | The filter, speeds, checks and spares work the same for them                                           | No IPv6; UDP only where the proxy carries it; two more libraries                             |
| DNS of a proxy country always goes over TCP               | Works on proxies without UDP, and reaches a DNS server only the proxy can                              | `1.1.1.1` answers unless the link names another (`dns=`), which must take TCP                 |
| Leak rule: a routed app is always on the allowed list     | A broken tunnel must not reveal the real location                                                      | That app has no network until its tunnel works                                               |
| Apps filtered on the normal connection fail open          | They'd use the normal connection anyway                                                                | If the direct exit can't start, they run unfiltered                                          |
| Blocking by name on the TV (DNS, SNI) with bundled lists  | No server, no extra traffic, works for every app                                                       | Ads served from the same host as the content can't be told apart by name; `stitch.go` covers some cases by ALPN |
| Configs go in only over adb or a confirmed phone upload   | Typing keys with a remote is impractical, and a TV has no file picker                                  | Needs a computer or a phone on the same network                                              |
| Plain http plus in-page hybrid post-quantum HPKE (X-Wing) for the phone page | Phones show no certificate warning; the config is sealed before it leaves the phone, and a recording can't be opened later by a quantum computer | Relies on the TV's on-screen code to defeat an active attacker ([threat model](send-from-phone.md#threat-model)) |
| Signed list bundles, and newer APK lists win              | An update can only add; a bad list can't outlive an app update                                         | The signing key lives on a computer                                                          |
| Everything opt-in that sends data                         | Location check, list downloads and update checks are off by default                                    | Users have to find and turn them on                                                          |

## Security design

- Configs are validated, then encrypted with AES-256-GCM under an Android
  Keystore key (StrongBox when the TV has it). Error messages never contain keys
  or proxy passwords.
- Send from phone and Back up with phone encrypt on the phone with hybrid
  post-quantum HPKE (X-Wing: ML-KEM-768 + X25519, ChaCha20-Poly1305), so a
  recorded upload can't be opened later by a quantum computer. The phone page's
  crypto library, noble-post-quantum, is not independently audited.
- Backups and device-to-device transfer are blocked.
- Release builds aren't debuggable, are shrunk with R8, and log nothing below
  warning level.
- The `adb` import provider accepts only the shell or root user.
- In-app updates install only an APK for this package, newer than the one
  running, whose SHA-256 matches the immutable GitHub release and which is
  signed with the release certificate.
- Every exported Go method recovers from panics, so nothing crosses the
  gomobile boundary.

To report a vulnerability, see [SECURITY.md](../SECURITY.md).

## Testing

- **Go**: unit tests, fuzzing of every parser, and a leak check in each
  package that starts goroutines.
- **Android**: local unit tests, Compose screenshot tests, and on-device
  tests that drive the screen with D-pad keys and run the Accessibility Test
  Framework on every pane. CI runs these on an x86_64 Android TV emulator, with an x86_64 build of
  `golib.aar` that is never released.
- **Real TV**: `scripts/test-on-tv.sh` checks an installed build over adb.

The commands are in [building.md](building.md).
