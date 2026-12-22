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
| `[Interface]` | `DNS` | Optional. IP addresses are used; names (search domains) are ignored. |
| `[Interface]` | `MTU` | Optional, 576 to 65535. Default 1420 (1500 minus WireGuard's 80 bytes). |
| `[Peer]` | `PublicKey` | **Required.** 32-byte key in base64. |
| `[Peer]` | `Endpoint` | **Required.** `host:port`; a host name is looked up on the normal network. |
| `[Peer]` | `PresharedKey` | Optional. 32-byte key in base64. |
| `[Peer]` | `AllowedIPs` | Optional. Prefixes, comma-separated. |
| `[Peer]` | `PersistentKeepalive` | Optional. Seconds, 0 to 65535, or `off`. |

At least one `[Peer]` is required. Other `[Interface]` keys (`ListenPort`,
`Table`, `PostUp` and the like) are host settings for wg-quick and are ignored.
Any other section, or a line that isn't `key = value`, is refused. A file may
be up to 64 KiB. Error messages give the line number and key, never a key's
value.

Each country is named by a two-letter code (`A`–`Z`, for example `IN`). A
country holds one config and up to four spares.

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
| `CC` (country code) | Import or replace the country's config | — | Remove it (refused while an app uses it) |
| `spare/CC` | Add a spare config | — | Remove all of the country's spares |
| `lists` | Install a signed list bundle (`.tvrl`, up to 32 MiB) | — | — |
| `status` | — | Routing status as JSON: `routing`, `router`, `blocking`, `exits` (exit-IP log), `routes`, `filteredHome`, `log`. No keys or configs. | — |
| `candidates` | — | *Find new trackers* table as JSON (`on`, `dropped`, `hosts`, `connections`) | Empty the table |
| `split` | Session split experiment, one line: `pkg=APP;mode=trace\|h2\|noh2;minutes=1–240;hosts=a.example,b.example` (up to 8 hosts) | Its state and trace as JSON | Turn it off |

In `connections`, `fromLookup` counts the connections named only from the app's
latest lookup of that address, so for those the name is a guess. `lastBytes` is
how much the server sent on the latest connection; times are unix seconds.

Example:

```bash
adb shell 'content write --uri content://io.github.legogit007.tvrouter.import/IN' < IN.conf
```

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
[`listbundle.go`](../golib/internal/listbundle/listbundle.go). The optional
daily download fetches only the three HaGeZi files, from jsDelivr, with the
same checks except the signature. Details:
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
hosting or proxy. Keys are never printed.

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
