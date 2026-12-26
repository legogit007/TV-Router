# Interfaces reference

Everything TV Router takes in and gives out, in one place. Each section links
to the page with the full detail. For installing and first use, start with the
[README](../README.md#set-it-up).

## On the TV

The app is used with the remote. Its panes are *Routing*, *Your apps*,
*Countries*, *Privacy check*, *Permissions* and *Diagnostics*; the
[README](../README.md#set-it-up) walks through them. Every network request the
app can make, when it makes it and what it sends is listed in
[PRIVACY.md](../PRIVACY.md).

## WireGuard config files (input)

A country is a standard WireGuard `.conf` file (the wg-quick format), parsed by
[`golib/internal/wgconf`](../golib/internal/wgconf/wgconf.go). Keys and section
names are case-insensitive; `#` starts a comment.

| Section | Key | Accepted |
|---|---|---|
| `[Interface]` | `PrivateKey` | **Required.** 32-byte key in base64. |
| `[Interface]` | `Address` | **Required.** One or more IPv4 or IPv6 addresses, with or without a prefix length, comma-separated. |
| `[Interface]` | `DNS` | Optional. IPv4 and IPv6 addresses are used, in this order: the next is asked when one fails or takes more than a second. Names (search domains), and addresses outside `AllowedIPs`, are ignored. With none left, `1.1.1.1` is asked through the tunnel, or `2606:4700:4700::1111` if only that can be reached. If neither can, names don't resolve. |
| `[Interface]` | `MTU` | Optional, 576 to 65535. Below 1280 the country has no IPv6, which needs that much. Default 1420 (1500 minus WireGuard's 80 bytes), or less with [AmneziaWG's `S4`](#amneziawg-settings). |
| `[Peer]` | `PublicKey` | **Required.** 32-byte key in base64. |
| `[Peer]` | `Endpoint` | **Required.** `host:port`; a host name is looked up on the normal network. |
| `[Peer]` | `PresharedKey` | Optional. 32-byte key in base64. |
| `[Peer]` | `AllowedIPs` | Optional. Prefixes, comma-separated. Apps can reach only these addresses; anything else is refused at once. IPv6 needs both an IPv6 `Address` and IPv6 prefixes here, such as `::/0`. |
| `[Peer]` | `PersistentKeepalive` | Optional. Seconds, 0 to 65535, or `off`. A range such as `20-30`, not from 0, works too and needs AmneziaWG. |

At least one `[Peer]` is required. Other `[Interface]` keys (`ListenPort`,
`Table`, `PostUp` and the like) are host settings for wg-quick and are ignored.
Any other section, or a line that isn't `key = value`, is refused. A file may
be up to 64 KiB. Error messages give the line number and key, never a key's
value.

### AmneziaWG settings

AmneziaWG is a version of WireGuard that changes how its packets look on the
network. Its `.conf` files are WireGuard ones with more `[Interface]` keys. When
at least one of them is on, the country runs on
[amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go); otherwise it runs on
wireguard-go like any other. The router's log says `AmneziaWG` after `tunnel up`
for the first kind.

| Key | Accepted | Must match the server |
|---|---|---|
| `Jc` | Junk packets before a handshake, 0 to 122 | No |
| `Jmin`, `Jmax` | Their smallest and largest size, 0 to 65507, `Jmin` not above `Jmax` | No |
| `I1` to `I5` | Packets to send before a handshake, written as tags: `<b 0xc0ff>` (these bytes), `<r 16>`, `<rc 16>`, `<rd 16>` (random bytes, letters, digits), `<t>` (the time) | No |
| `S1`, `S2`, `S3`, `S4` | Bytes of padding on each kind of packet, up to what fits in one | Yes |
| `H1`, `H2`, `H3`, `H4` | Type numbers of the packets, or ranges such as `100-200`, that don't overlap | Yes |
| `HeaderProtectionKey` | 32-byte key in base64. Needs `S1` to `S4` of 12 or more | Yes |
| `RandomTrailers` | `on` or `off` | Yes |
| `ContentPaddingAddition` | Bytes, or a range, 0 to 65535 | No |
| `RekeyAfterTime`, `RekeyTimeout`, `RejectAfterTime`, `KeepaliveTimeout` | Seconds, 0 to 65535, or a range that doesn't start at 0 | No |
| `MaxHandshakeAttempts` | A number or a range, 0 to 65535 | No |
| `DisableCookies` | `on` or `off` | No |

- **Off** is `0`, `off` or nothing after the `=`. `H1` to `H4` are also off at 1,
  2, 3 and 4, WireGuard's own numbers.
- `S4` makes every data packet larger, so without an `MTU` line the default is
  1420 minus `S4`, but not below 1280. An `MTU` in the file is used as it is.
  With `S4` above 140 (160 if the server's address is IPv4), or a large `MTU`, a
  full packet no longer fits in 1500 bytes. It is then split on the way, which is
  slower, and some networks drop the pieces.
- A value that can't be used is refused when you import the file. In a config
  stored before TV Router read these settings, or restored from a backup, one
  such value turns all its AmneziaWG settings off, as before, and the log says why.
- Settings that can be used now are used, in stored configs too. **A country whose
  config has settings that must match the server, but whose server is a plain
  WireGuard one, stops connecting.** It worked before only because the settings
  were ignored. Import the server's WireGuard config instead.
- When a country with such settings doesn't answer, the log says that they must
  match the server's. TV Router doesn't try plain WireGuard by itself.
- Only `.conf` files are read, not Amnezia's `vpn://` keys.

## Proxy links (input)

Instead of a config file, a country or a spare can be one proxy link, pasted on
the phone page or in a text file. It's read by
[`golib/internal/proxylink`](../golib/internal/proxylink/proxylink.go).

| Link | Form |
|---|---|
| Shadowsocks | `ss://METHOD:PASSWORD@host:port`, with the part before `@` percent-encoded or in base64. A 2022 cipher and its key must be percent-encoded. |
| SOCKS5 | `socks5://host:port` or `socks5://USER:PASSWORD@host:port`, percent-encoded, each at most 255 bytes. |
| Hysteria 2 | `hysteria2://PASSWORD@host:port/?setting=value`, or `hy2://`, percent-encoded. For a server with user names, `USER:PASSWORD`. |

- **Host and port** are both required, except that a Hysteria 2 link without a
  port uses 443. The host is an IP address (IPv6 in brackets) or a name, which is
  looked up on the normal network.
- **Shadowsocks ciphers:** `aes-128-gcm`, `aes-256-gcm`,
  `chacha20-ietf-poly1305`, `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`
  and `2022-blake3-chacha20-poly1305`. The 2022 ones take a base64 key of 16
  bytes (`2022-blake3-aes-128-gcm`) or 32 bytes instead of a password; the two AES
  ones also take several, `KEY:KEY`. They need the TV's clock to be right.
  Older stream ciphers and `none` are refused, because they don't protect the
  traffic.
  If you choose the server's cipher, take a `chacha20` one: many TVs run 32-bit
  apps only, where the AES ones are several times slower (on a Google TV
  Streamer, about 6 MB/s per processor core against 33).
- **Hysteria 2 ports:** a link can give several, such as `443,5000-6000`. One is
  chosen at random for each connection to the server, and doesn't change while
  that connection lasts.
- **Hysteria 2 settings:** `sni`, `obfs` (`salamander` or `gecko`) with
  `obfs-password`, `pinSHA256` (the SHA-256 fingerprint of the server's
  certificate) and `insecure`. With `insecure=1` the certificate is checked
  against the pin only, so a link with that and no pin is refused. Links with
  ECH (`ech`), Realm links and version 1 links (`hysteria://`) are refused too.
  Other settings are ignored; there are none for bandwidth.
- **DNS server (optional):** `dns=`, the same for every kind of link. See
  [below](#dns-server-of-a-proxy-link).
- **Other settings:** a SOCKS5 link can have none besides `dns`, so a mistyped one
  is refused. Shadowsocks links ignore others.
- A name after `#` is ignored. Shadowsocks plugins (`plugin=`) are refused, and so
  are other links (`http://`, `vmess://` and the like).
- Error messages never repeat any part of the link.

### DNS server of a proxy link

Add `dns=` and one IP address after a `?`, before any `#name`, to choose the DNS
server for the country's apps. If the link already has a `?`, use `&dns=`:

```text
socks5://192.168.1.10:1080?dns=192.168.1.5
ss://METHOD:PASSWORD@host:port/?dns=9.9.9.9#name
hysteria2://PASSWORD@host:port/?sni=example.com&dns=192.168.1.5
```

- Without it, the DNS server is `1.1.1.1`.
- The proxy connects to this address, not the TV. It can be a private address on the
  proxy's network, and `127.0.0.1` is the proxy's own machine. Lookups always go
  through the proxy, over TCP port 53, so the server must answer there. They never
  go directly from the TV, and never to `1.1.1.1` instead.
- It takes one IPv4 or IPv6 address, with no port or brackets. A name, a second
  `dns`, an address that can't be a server (such as `0.0.0.0`) and a `dns` after
  the `#` are refused. For an IPv6 address, the proxy needs IPv6.
- It is the DNS server for apps that use the TV's own, which most do. An app that
  asks a public DNS server by itself still gets that one, through the proxy. Other
  private addresses, and other ports on the DNS server, stay refused, so a home
  device whose name the DNS server knows can't be opened this way.
- TV Router's checks of the proxy, *Check exit IPs* and the speed test use it too.
  The exit IP log, off by default, doesn't need DNS and still goes to
  `https://1.1.1.1/cdn-cgi/trace`, through the proxy, and so does the location
  check's own DNS.
- **A DNS server at home can give answers for your home.** Many services pick a
  server, or decide what you can watch, by where the lookup came from. If the
  proxy is in another country, a DNS server there, or a public one, usually fits
  better.
- **If the DNS server doesn't answer,** apps can't look up names. The country can
  show *Not responding* and move to a spare if it has one, as for a dead proxy. For
  SOCKS5 and Hysteria 2 the country's row, the app's page and the log say that it's
  the DNS server and not the proxy. A Shadowsocks server doesn't say why nothing came
  back, so the two can be told apart only while other traffic gets through. Otherwise
  the screen says the server doesn't answer, and the log names both.
- If the DNS server answers over TCP but not UDP, TV Router can't tell whether the
  proxy carries UDP. It then treats it as not carrying any, and apps use TCP.

**Encryption.** Shadowsocks and Hysteria 2 encrypt the traffic to the proxy
server. SOCKS5 doesn't: your internet provider, and anyone else between the TV and
the proxy, can see which sites you use, anything an app doesn't encrypt itself, and the proxy's
username and password.

**What a proxy country carries**

| Traffic | What happens |
|---|---|
| TCP over IPv4 | Goes through the proxy |
| DNS (UDP port 53) | Goes through the proxy as DNS over TCP, so it works on a proxy without UDP. The country's DNS server is the link's `dns`, or `1.1.1.1` |
| Other UDP, such as QUIC | Goes through the proxy if it carries UDP. Otherwise it's refused at once, and apps use TCP. The log says which |
| IPv6 | Refused at once; the proxy server itself may have an IPv6 address |
| Ping and other protocols | Dropped, as for every country |

A proxy that doesn't answer is treated like a WireGuard server that doesn't: the
country shows *Not responding*, its apps get no network, and it moves to a spare if
it has one. The same goes for a proxy the TV's network has no way to, such as an
IPv6 address on an IPv4 network, but not while the TV has no network at all.
Nothing is sent around the proxy.

When the TV moves to another network, open connections through a proxy end and
apps connect again.

Hysteria 2 carries everything over one QUIC connection, which is UDP. It is made
when the country starts and kept open with a small packet about every 10 s. On a
network that blocks UDP the country shows *Not responding*; there is no other way
to the server. Up to 32 MiB can wait for apps to read it, and at most 2 MiB of that
for each of their connections. So a download an app has paused holds up nothing
else, but about 16 that are stalled completely stop the country until one goes on.
An older TV Router can't read a Hysteria 2 link, or a backup with one. 0.24.0
and older also refuse a backup with sites you blocked yourself.

## Countries and spares

Each country is named by a two-letter code (`A`–`Z`, for example `IN`). A
country holds one config or proxy link and up to four spares, of any kind. On
the TV, *Countries* › a country lists them, makes a spare the main one, and
removes one or all.

## Send from phone and Back up with phone (input and output)

Both open a short-lived page on the local network that a phone reaches by QR
code. A config is encrypted on the phone before it's sent; a backup is an
[age](https://age-encryption.org/v1) file encrypted with a passphrase of at
least 15 characters, and opens with any age tool. The HTTP requests, the
encryption, the limits and the threat model are in
[send-from-phone.md](send-from-phone.md).

## adb (input and output)

Release builds take configs and list updates over `adb`, through a content
provider that only the adb shell or root can call (every other app gets a
`SecurityException`). Nothing stored can be read back: configs and keys never
leave the TV. Source:
[`ImportProvider.kt`](../android/app/src/main/java/io/github/legogit007/tvrouter/ImportProvider.kt).

All URIs start with `content://io.github.legogit007.tvrouter.import/`.

| Path | `content write` (stdin) | `content read` | `content delete` |
|---|---|---|---|
| `CC` (country code) | Import or replace the country's config or proxy link | — | Remove it (refused while an app uses it) |
| `spare/CC` | Add a spare config or proxy link | — | Remove all of the country's spares |
| `lists` | Install a signed list bundle (`.tvrl`, up to 32 MiB) | — | — |
| `status` | — | Routing status as JSON: `routing`, `router`, `blocking`, `exits` (exit IP log; empty while it is off), `routes`, `filteredHome`, `log`. No keys or configs. | — |
| `candidates` | — | *Find new trackers* table as JSON (`on`, `dropped`, `hosts`, `connections`) | Empty the table |
| `split` | Session split experiment, one line: `pkg=APP;mode=trace\|h2\|noh2;minutes=1–240;hosts=a.example,b.example` (up to 8 hosts) | Its state and trace as JSON | Turn it off |

In `connections`, `fromLookup` counts the connections named only from the app's
latest lookup of that address, so for those the name is a guess. `lastBytes` is
how much the server sent on the latest connection; times are unix seconds.

Example:

```bash
adb shell 'content write --uri content://io.github.legogit007.tvrouter.import/IN' < IN.conf
```

For a proxy, `IN.conf` is a text file with the link in it. The TV asks nothing
before an adb import, so for a SOCKS5 link the warning that it isn't encrypted is
written to the log and shown in *Countries*. In `status`, each country has a `kind`
(`wireguard`, `amneziawg`, `shadowsocks`, `socks5` or `hysteria2`), and a proxy's
`handshakeAgeSec` is the time since its last answer. `dnsNotResponding` is true when
a proxy answers but the DNS server in its link doesn't. `stalls` counts the times
since routing started that a tunnel in use stopped receiving, `stallsServerSilent`
those in which its server didn't answer either, and `longestStallMs` is the longest.

Writes run in the background; the result appears in *Diagnostics › Log*, and
list updates also show a notice on the TV. Full steps are in
[building.md](building.md#5-install-and-import-configs).

## Signed list updates (input)

A list bundle carries any of six list files (`hagezi-pro.txt`,
`hagezi-doh.txt`, `hagezi-doh-ips.txt`, `tv-extras.txt`, `tv-doh-ips.txt`,
`tv-ad-decision.txt`) and an Ed25519 signature. The TV takes it only if it's
signed with the key built into the app, at least one list is newer than the
one in use and none is older. The format is a short text header (one line per
file with its size and SHA-256, then the signature) followed by the files; see
[`listbundle.go`](../golib/internal/listbundle/listbundle.go). *Update
lists now* and the optional daily check fetch the three HaGeZi files from
jsDelivr, with the same checks except the signature, and TV Router's own as a
signed bundle: `lists.tvrl` on this repository's `lists` branch, if there is one. Details:
[building.md](building.md#6-signed-blocklist-updates).

## Desktop tools

Both run on a computer from `golib/`; neither is part of the app.

**`listsign`** makes the signing key and builds bundles:

```
go run ./cmd/listsign keygen -key FILE -pub FILE
go run ./cmd/listsign build -key FILE (-fetch | -own-only | -from DIR) [-own DIR] [-out FILE]
```

| Flag | Meaning |
|---|---|
| `-key` | Private key file. `keygen` never overwrites one. |
| `-pub` | Public key file to write (it goes into the APK). |
| `-fetch` | Download HaGeZi's current files from jsDelivr and add TV Router's own lists from `-own`. |
| `-own-only` | Bundle only TV Router's own lists from `-own`. |
| `-own` | Folder with TV Router's own lists. Default `../android/app/src/main/assets/blocklists`; `""` leaves them out of `-fetch`. |
| `-from` | Bundle whichever of the six list files are in this folder. |
| `-out` | Bundle to write. Default `lists.tvrl`. |

**`exitcheck`** connects to each config in turn through a userspace stack
(nothing on the computer is rerouted) and prints one line per config: entry
address, exit IP, network, and whether public IP databases list the exit as
hosting or proxy. Files with a proxy link work too. Keys and passwords are
never printed.

```
go run ./cmd/exitcheck IN.conf DE.conf ...
```

## Go library (for developers)

The app reaches the Go code through three gomobile packages: `tvroute` (the
router), `wgprobe` (tunnels, exit-IP check and speed test) and `phonesend`
(the phone page). Their exported functions are documented in the source and
can be read with `go doc`, for example (how the packages fit together is in
[architecture.md](architecture.md)):

```bash
cd golib && go doc -all ./tvroute | less
```
