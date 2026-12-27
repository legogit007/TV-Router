# Changelog

All notable changes to TV Router. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0.0, any release may change
how things work.

## [Unreleased]

### Fixed
- Turning routing off, or removing or changing a country, no longer looks stuck
  for about two minutes when a server answered an app at that very moment. That
  could happen with the direct exit and proxy countries.

### Security
- On a proxy country, an answer to a DNS lookup that names another name, type or
  class than was asked for is no longer passed on to the app. Before, it was
  enough that the answer had the lookup's number.
- The same goes for the normal network with several DNS servers, and for a
  WireGuard config with several or with one that has an IPv6 address. Before, the
  normal network passed on anything that came from a DNS server's address, and a
  WireGuard config answers of another class or that couldn't be read. These no
  longer end the lookup either, nor make a DNS server that is off look as if it
  works.
- The lookups that TV Router uses to check a proxy, or a DNS server that went
  silent, have numbers that can't be predicted. Those for a proxy came from the
  TV's clock before.

## [0.25.1] - 2026-12-27

### Fixed
- Packets that arrive in pieces (IP fragments) now get through. Before, only the
  first piece did, so apps that send or receive large UDP packets lost them, and
  names with very long DNS answers didn't resolve.
- Routing starts with a WireGuard config whose `MTU` is below 1280. Android
  refused the VPN before. Such a country has no IPv6, which needs 1280, and its
  apps use IPv4.
- "Android didn't allow the VPN" is shown only when the VPN isn't allowed. Any
  other failure to start says that routing couldn't start.
- Connections that a WireGuard config can't carry end at once, so apps try
  another address instead of waiting. That is so for addresses outside
  `AllowedIPs`, such as IPv6 when only `0.0.0.0/0` is listed, and for IPv4 with a
  config that has only an IPv6 `Address`.
- Names resolve with a WireGuard config whose DNS server has an IPv6 address, or
  whose first DNS server is off: all of the config's servers are used now, in
  order. Before, lookups were dropped or went only to the first IPv4 one.
- Apps that send IPv6 over UDP learn at once that their country has no IPv6.
- Apps hear from a WireGuard country that a server can't be reached, or that the
  path takes only smaller packets. Before, they waited for an answer, and uploads
  over such a path could stop.
- With blocking on, apps are told at once that QUIC to a listed site or DNS over
  QUIC is refused, so they change to another way without waiting.
- With `AllowedIPs` that hold private IPv6 addresses but none on the internet,
  names with such an address still resolve to it.
- Test servers tries only what apps can reach through the config, asks the same
  DNS servers, and tries every address of a server whose name has several.
- On the direct exit and proxy countries, a UDP connection to a port from 1024 up,
  such as a game or a call, may be quiet for two minutes instead of one before it
  ends.
- Answers that TV Router gives to lookups itself, for a blocked name or for IPv6
  that a country doesn't have, are complete: they say for how long to remember
  that a name has no address, and, to apps that use EDNS, that it was filtered.
- A Shadowsocks proxy on the TV itself that has stopped is noticed, so its country
  moves to a spare. TV Router could take its own packets for the proxy's answers.

### Changed
- A WireGuard config without a DNS server, or with none that its tunnel can
  reach, now uses Cloudflare's `1.1.1.1` through the country's tunnel. Before, no
  name resolved. See [PRIVACY.md](PRIVACY.md).
- A config with only an IPv6 `Address` and an `MTU` below 1280 is refused, because
  nothing could go through it.

### Security
- A DNS lookup sent in pieces can no longer pass the ad and tracker filter.
- Nor can a DNS lookup over 4096 bytes, one for a name with unusual characters
  under a listed one, one with more than one question, or one whose name is
  compressed. The last two are refused.

## [0.25.0] - 2026-12-26

### Added
- Select a country under *Countries* to see its configs, make a spare the main
  one, remove a config, or remove the country. Removing asks first, and names the
  apps that use the country.
- *Update lists now* on the Routing pane fetches newer ad and tracker lists when
  you ask, and says what it found.
- *Block a site* on the Routing pane blocks a site the lists don't, for every app
  with blocking on. Backups include these sites.
- TV Router's own lists can now be updated without a new version of the app. They
  are signed, and used only if the signature is right.

### Changed
- Encryption on TVs that run 32-bit apps, such as the Google TV Streamer, is much
  faster: 5.8 times on that TV for full-size packets, with WireGuard, AmneziaWG
  and Shadowsocks. It uses BoringSSL's ChaCha20-Poly1305. How much faster your
  connection gets depends on the VPN server and the distance to it.
- The speed test now uses several connections for longer, tests spares too, and
  shows the delay. It uses more data: up to 100 MB per config.
- The phone page now says that a second config for a country can replace the main
  one or be added as a spare, and when all four spares are taken.
- Diagnostics over adb count the moments a tunnel stopped receiving.
- The exit IP log is now off until you turn it on, under *Location check* on the
  Countries pane. TV Router no longer asks Cloudflare for each country's exit IP
  every 5 minutes by itself. If you use the log, turn it on after updating.
- Every few minutes, TV Router now asks each country's own VPN server or proxy
  whether it still answers, so a dead one is still noticed, and a spare used,
  before you open an app.
- A backup that holds sites you blocked, or was made with the exit IP log on, can't
  be restored by TV Router 0.24.0 or older.

### Fixed
- With Android's always-on VPN, apps on the normal connection weren't filtered
  after a restart, because routing starts before the TV has a network. Filtering
  now starts as soon as the network is there.
- TV Router didn't notice when the TV moved between Wi-Fi and Ethernet, or got new
  DNS servers, while routing was on. It now moves its tunnels and lookups at once.
- If Android refused the VPN change after you took an app off its country, that app
  had no internet until the next change. An app on the normal connection that you
  had just turned blocking on for stayed unfiltered. TV Router now tries again every
  30 seconds, and takes the message away once it works.
- If routing fails while TV Router is closed, opening the app now says why, and the
  log in Diagnostics has what happened meanwhile.
- A power cut just after a change can no longer lose which app uses which country,
  or leave a cut-off block list.
- With several `[Peer]` sections in a config, only the server that carries internet
  traffic now decides whether a country is responding. Another one could hide a dead
  server, or make a working one look dead.
- A backup's file name and the date shown before a restore use the TV's own date.
  They could be a day off.

### Security
- An app with a country that was uninstalled and installed again while routing was
  on used your normal connection until the next route change, though TV Router
  showed its country. It now goes back through its country as soon as it's
  installed. Updating an app never had this problem.
- If Android interrupts the VPN during a change, TV Router now keeps its apps
  blocked and reconnects by itself. They could end up on your normal connection.
- With *Local network access* on, if Android refused the VPN change after the TV
  moved to another network, or after you turned the setting off, what bypasses the
  VPN stayed out of date until the next change. After a move, a routed app could
  then ask the new router's DNS outside the VPN. TV Router now tries again every 30
  seconds.
- Moving to a new device could copy TV Router's data, although it says it
  doesn't. Every kind of stored data is now left out. Your configs were encrypted
  with a key that can't leave the TV.

## [0.24.0] - 2026-12-24

### Added
- AmneziaWG config files. A country, or a spare, can use one like any WireGuard
  config, from a phone or over adb. AmneziaWG changes how WireGuard's packets
  look, which can help on a network that blocks WireGuard, though not on every
  one. Most of its settings need a server that uses the same ones. The accepted
  settings are in [docs/interfaces.md](docs/interfaces.md#amneziawg-settings).
  Plain WireGuard configs run as before.
- Shadowsocks (`ss://`) and SOCKS5 (`socks5://`) proxy links. A country, or a
  spare, can use one instead of a config file: paste it on the phone page, or
  import it over adb. Shadowsocks encrypts the traffic to the proxy server.
  **SOCKS5 isn't encrypted**, and TV Router says so when you add one. If a
  proxy stops answering, its apps get no network or move to a spare, as with
  WireGuard. What works and what doesn't is in
  [docs/interfaces.md](docs/interfaces.md#proxy-links-input).
- Hysteria 2 (`hysteria2://` or `hy2://`) proxy links, for a country or a spare
  in the same way. Hysteria 2 encrypts the traffic to the proxy server and
  carries it over UDP, so it doesn't work on a network that blocks UDP. Links
  that turn off the certificate check work only with a certificate pin
  (`pinSHA256`).
- An optional DNS server in a proxy link of any kind, such as
  `socks5://192.168.1.10:1080?dns=192.168.1.5`. It can be on a private network,
  because it's only ever asked through the proxy, over TCP. Without it, lookups go
  to `1.1.1.1` as before. A DNS server at home may give answers for your home
  rather than the country. If it stops answering, TV Router says so where it can
  tell it from a dead proxy. Details are in
  [docs/interfaces.md](docs/interfaces.md#dns-server-of-a-proxy-link).
- *Find new trackers* also notes whether each filtered app's connections opened,
  were refused or got no answer, to help find why an app stopped working. It
  stays in memory and is read over adb.

### Changed
- AmneziaWG settings in a config you already imported were ignored and are now
  used. If such a country stops connecting because its server is a plain
  WireGuard one, import the server's WireGuard config instead.
- [PRIVACY.md](PRIVACY.md) and the licences in the app cover AmneziaWG and
  proxies. For WireGuard and AmneziaWG countries, what TV Router stores and sends
  is the same. A proxy country's DNS lookups go to Cloudflare's `1.1.1.1`, or to the
  DNS server in its link, through the proxy. The same server is also asked now and
  then to see whether the proxy still works.
- A backup that holds a proxy link can't be restored by an older TV Router.
- The app is a smaller download, about 20 MB, and takes up less room on the TV
  than the same version would have before.
- Apps with a proxy country, and apps filtered on the normal connection, use less
  memory and processor time while downloading and looking up addresses.
- *How it works* has a page of its own, opened from *Diagnostics* like *Licences*,
  so the log is now right under the tools. *Clear log* moved next to the log.

### Fixed
- A fast download through the normal connection, in an app with no country, could
  slow to a crawl when the TV was busy.
- A country whose server has a name, such as `nz.example.com`, stayed without
  network if the TV was still offline when routing started. It now connects by
  itself once the name can be looked up.
- A connection an app left open but unused for five minutes, such as one waiting
  for notifications, was cut. It now stays open for at least two hours.
- An app without a country whose blocking is on had no internet when the first of
  your network's DNS servers didn't answer. The next one is now asked.
- Turning routing on or off no longer waits for a speed test, an exit IP check, a
  location check or a list download to finish. Turning it on ends a running
  speed test, exit IP check or location check.
- Stopping a speed test, exit IP check or location check while data was coming in
  could crash the app.
- Turning routing off and quickly on again could leave it off, with "Routing
  couldn't start". Turned on and quickly off, it could come back by itself after a
  restart.
- A site you allowed, or ad blocking you turned off, could be blocked again if
  a list update finished at the same moment.
- If the TV's clock was wrong when it last checked for updates or lists, the next
  check could be put off for as long as the clock had been ahead.
- Ad blocking now also checks a new connection that reuses the port of an earlier
  one to the same server. Before, it could skip the check.
- Two spare configs sent to a country at the same moment are both kept. Before,
  one could be lost.
- Installing an update right after an earlier one was given up could say *it was
  cancelled* while the new one was still downloading.
- A WireGuard config that starts with a byte-order mark, as some Windows programs
  save it, can be imported over adb too. From a phone it already worked.
- The explanation under a pane's list stayed large after a long one had been
  shown. It now fits the text of the row you're on.

## [0.23.1] - 2026-12-22

### Fixed
- In *Countries*, the notes about preshared keys under *Location check* were cut
  off, and the remote couldn't scroll to them. Press Down to read them.
- Text taller than its pane, such as long release notes under
  *Diagnostics › What's new*, now scrolls with Up and Down. Before, Down skipped
  the middle of it.
- At the largest text size with a message showing, Down on the last note in a
  pane could jump to the list on the left. It now stays in the pane.

## [0.23.0] - 2026-12-22

### Added
- Each release also carries `tv-router.apk`, the same signed APK under a name
  without the version, so
  `https://github.com/legogit007/tv-router/releases/latest/download/tv-router.apk`
  always downloads the newest release. The README's Downloader steps use it.
- A route line for each app: solid when it's connected, dashed while it
  connects or routing is off, broken when it's blocked or its country's server
  doesn't answer. An app's pane also
  shows the trackers blocked along the way, and the Routing pane draws every
  route from the TV to its countries.
- In an app's pane, moving over the choices under *Connect through* shows the
  route each one would give, before you pick it.
- An app that isn't connected says why, and what to do about it.
- *Diagnostics › Licences* shows TV Router's licence and the licences of
  everything included in it, readable with the remote and with TalkBack.

### Changed
- *Your apps* is now one row on the left that opens the list of apps, each with
  its route and speed. Select an app to open it; Back returns to its row. The
  left side stays the same length however many apps you add.
- *Updates* moved into *Diagnostics*, which says when a new version is
  available.
- *Countries* lists the countries in use first, with the apps that use each,
  then the tools. *Add a country* is at the top; it was *Send from phone* under
  the tools.
- While routing is on, the status at the top right also says when there's
  something to review in Privacy check, and counts every app without network.
- Brighter main colour, and the pane on the right sits on its own panel.
- *Get started* stays until Android has allowed the VPN.
- TalkBack says whether a switch is on and which choice is picked, and reads
  out changes of the routing status.
- "Check exit IPs" while routing is on, and "Clear log", now show a message.

### Fixed
- The third-party notices list every library and icon the app ships. Protocol
  Buffers, Okio, a few small libraries and part of gVisor's notice were missing.
- An app whose country's server had stopped answering still looked connected.
- Opening an app put focus on *Normal connection* when its country was far down
  the list, one press from taking the app off its country.
- A country that couldn't connect said "Not in use".
- A failed update always blamed the internet, even when the download was
  refused for another reason.
- Coming back to TV Router with Home put focus on *Routing*, one press from
  turning it off.
- Focus could be lost after dismissing a message or removing the last app.

## [0.22.0] - 2026-12-20

### Security
- Send from phone and Back up with phone now encrypt with hybrid post-quantum
  HPKE (X-Wing: ML-KEM-768 + X25519), replacing the X25519 box. A recorded
  upload can't be opened later by a quantum computer, and X25519 still
  protects it if a flaw were found in ML-KEM. The phone page's crypto library
  (noble-post-quantum) is not independently audited. The page needs a browser
  from about 2020 or later. Backup files are unchanged.
- The QR code now carries a hash of the TV's session key (`#h=`) instead of the
  key, and the page refuses to send if its key doesn't match.

### Added
- When TV Router was installed from F-Droid (with F-Droid, Droid-ify or Neo
  Store), the Updates pane says so: installing from there downloads from
  GitHub and skips F-Droid's own checks.
- Countries show "quantum-resistant" when every config of a country has a
  WireGuard preshared key, and otherwise say how many configs lack one. The
  Send from phone confirmation shows whether the config has one. A preshared
  key makes the tunnel itself quantum-resistant only if it reached you safely
  and is also on the server.
- With TalkBack on, pane titles, group headers and the app's name with its
  routing status take focus and are read as headings. The Send from phone and
  proxycheck.io key screens are announced by name when they open, and the key
  field says what to type.
- On-device tests: CI runs the app's screen on an Android TV emulator,
  pressing remote keys, checking accessibility on every pane at normal and
  the largest text size, and opening the real app (docs/building.md,
  On-device tests).

### Changed
- Right on a row in the left list now always lands on the pane's chosen
  control, as OK does. With TalkBack on it could land on the pane's title.
- The explanation under a pane's list sizes itself to its text: a long one
  shows more lines (up to half the pane) instead of cutting off after four.
  With a larger text size on the TV, a short one also leaves more room for
  the list.
- A focused row scrolled into view now stops clear of the list's faded
  edge, so the fade never dims the row you're on.
- The build runs on any JDK 21 instead of only Temurin 21, so F-Droid can
  build TV Router with Debian's JDK and get the same APK.
- The repository is now `legogit007/TV-Router`. Releases from 0.22.0 on are
  attested by `legogit007/TV-Router/.github/workflows/release.yml`, so the
  commands in docs/building.md (Verify a release) name it that way; 0.21.1 and
  earlier keep `legogit007/tv-router`.

### Fixed
- An exit-IP or location check right after another one through the same
  country could time out after 20 seconds: it could reuse the last check's
  local port while the server still held that connection. Checks now take
  their ports in turn, and several location checks within a minute, which
  come back to a port, are let in by the server too.
- The README's Obtainium badge added TV Router with the release's unsigned
  APK, which Android won't install. The badge now tells Obtainium to take
  only the signed `tv-router-<version>.apk`.

## [0.21.1] - 2026-12-12

The first release with the changes below. Version 0.21.0 was tagged but never
released: the release script stopped before uploading it.

### Added
- Releases also carry the APK unsigned, built and attested by GitHub Actions
  from the release's commit (SLSA build provenance), its SBOM and the signed
  attestations. The signed APK is that APK plus the release signature, which
  anyone can check (docs/building.md, Verify a release).
- The release APK is reproducible: building the same commit again gives a
  byte-identical APK (docs/building.md, Reproducible builds).

### Changed
- The main screen's state now lives in a ViewModel instead of the screen
  itself, so a speed test, location check or the log carry on if Android
  recreates the screen (for example after you change the TV's language). No
  change to what you see or how routing works.
- The app starts about 31% faster (median cold start on a Google TV
  Streamer), using a Baseline Profile recorded on the TV.
- Settings are now stored with Jetpack DataStore. Existing settings move over
  on the first start after updating.
- Loading the blocklists needs less memory: peak about 11 MB instead of
  16-18 MB.
- Updated the network stack (gVisor) used by the routing engine, the Android
  NDK it is built with (r30), and the other libraries and build tools to their
  latest stable releases.

### Fixed
- The computer commands shown in Countries and Diagnostics now name this
  copy of the app, so a separate test copy no longer points them at the
  installed app.
- On an iPhone, tapping the phone page's "Paste the text instead" box no
  longer zooms the page in and leaves it cut off at the edges.
- After making a backup on the phone page, Back now shows the backup form
  with its passphrase hint cleared and the passphrases hidden again.
- The release script names the repository when it uploads a release, so the
  upload no longer fails with "not a git repository". If an upload fails after
  the tag is pushed, it now keeps the signed files and prints how to retry.

## [0.20.0] - 2026-12-11

### Added
- Location check (Countries, off by default): shows which country Cloudflare,
  MaxMind (via country.is), ipapi.is and proxycheck.io place each country's
  exit IP in, and whether proxycheck.io lists it as a VPN or hosting address.
  Every request goes through that country's tunnel, only when you select
  Check locations. A country placed elsewhere is shown in words. You can save
  your own proxycheck.io key for more checks a day.
- Updates: TV Router checks this project's GitHub releases and installs a newer
  release itself, with the remote. It downloads the APK itself (not with
  Android's download manager, which can hang on Google TV) and installs it only
  if the release is published and immutable, its SHA-256 matches GitHub's and
  the release's `SHA256SUMS`, and it's signed with the release certificate.
  Android asks once to let TV Router install apps. "Check daily" is off by
  default; PRIVACY.md lists the requests.
- Back up with phone (Countries): save your countries, WireGuard keys, apps,
  blocking levels, allowed sites and settings to a file on your phone, or
  restore one. You choose a passphrase on the phone (at least 15 characters);
  the TV encrypts the backup with it in the standard age format (scrypt), so
  the file opens only with that passphrase, also with the age tool on a
  computer. A backup is made only after Allow on the TV, with a code to compare
  with the phone, and a restore shows what it holds and waits for Restore.

### Changed
- New logo: a TV showing a world map, with country pins and a tracker-blocking
  shield, in deep teal and amber. The launcher icon (with a monochrome layer
  for themed icons), the TV banner, the app's colours and the Send from phone
  page use it.

## [0.19.1] - 2026-12-11

### Security
- A routed app could occasionally have its DNS lookups (or a new connection)
  follow another app's route, out the normal connection or another country,
  when Android gave it a local port that app had just used. The router now
  checks the owner again whenever a port may have changed hands.
- Go 1.27.5 and `golang.org/x/net` 0.64.0, with this month's Go security fixes
  (several reach the Send from phone server).
- Automatic list downloads (unsigned) are refused when their version is dated in
  the future, so a made-up version can't outrank later lists.
- Strict mode now notices a routed app gaining location access within about 30
  seconds, not only when the TV Router screen is open.
- A network security configuration replaces `usesCleartextTraffic`, which
  Android plans to deprecate.

### Changed
- README explains the short gap while TV Router isn't running (boot, update,
  crash); PRIVACY.md lists the notification and app-list permissions and drops
  one the app never asked for; the Send from phone threat model no longer
  overstates the page's key check.
- D-pad focus lands only on things you can act on: explanations, intros and
  hints no longer take focus (they do again while TalkBack is on, so they're
  read out), and each pane opens on its most useful control.

## [0.19.0] - 2026-12-06

### Changed
- New package name, `io.github.legogit007.tvrouter`. Android treats it as a new
  app: install it alongside or instead of the old build, then import your
  configs again (they were encrypted for the old app and can't be moved).
  The adb import address is now `content://io.github.legogit007.tvrouter.import/`.
- Faster on the TV: the app ships its own baseline profile, and updates installed
  with `scripts/sign-and-install.sh` are compiled at install instead of overnight.
- The helper scripts moved to `scripts/`, read the package name from the build,
  and take their SDK, JDK and keystore paths from the environment when set.
- Moving Up or Down a list shows the focus highlight at once and builds the right
  pane a frame later, so holding a key no longer lags.

### Fixed
- Turning routing off could hang if it happened just as the router's idle-flow
  cleanup was starting another round.

## 0.18.2 - 2026-12-03

### Added
- Spare configs: a country can hold up to four spare WireGuard configs. If its
  server stops answering, its apps move to the next spare by themselves.
- Server names are looked up again when a server stops answering, so a
  dynamic-DNS name that moved to a new address keeps working.
- Optional daily download of the HaGeZi lists over HTTPS (off by default).

## 0.18.1 - 2026-12-03

### Changed
- Recently blocked sites are listed on each app's pane; you can allow a site
  there for every app.

## 0.18.0 - 2026-12-01

### Changed
- Send from phone is a plain http page that encrypts the config on the phone
  before sending it, so phones no longer show a certificate warning.

### Fixed
- Uploads from real phone browsers were refused with 403.

## 0.17.9 - 2026-12-01

### Added
- Exit-IP log: Diagnostics shows the exit address each country's tunnel used.

## Earlier versions (0.5.0 – 0.17.8, November 2026)

### Added
- First TV interface (Compose for TV): two panes, a country per app.
- Configs encrypted with an Android Keystore key; backups and device-to-device
  transfer blocked.
- Send from phone: import a WireGuard config by scanning a QR code.
- Ad and tracker blocking with the HaGeZi Multi PRO list and TV Router's own
  lists, at a level per app (Off, Trackers, Trackers and ads). Encrypted DNS,
  DNS over QUIC and other ways around the filter are closed.
- Blocking for apps without a country: they're filtered and leave over the
  normal connection (off by default).
- Signed blocklist updates over adb.
- Local network access, so routed apps can still cast on the home network.
- Privacy check, Permissions pane, speed test per country, and Find new
  trackers (off by default).
- Own colour scheme, a status pill in the header, and the logo.
- Restart after a crash.

The first versions were a prototype: a Go router bound to Android with
gomobile, one VPN carrying only chosen apps, one WireGuard tunnel per country,
and the leak rule (an app whose country can't connect gets no network).

[Unreleased]: https://github.com/legogit007/tv-router/compare/v0.25.1...HEAD
[0.25.1]: https://github.com/legogit007/tv-router/compare/v0.25.0...v0.25.1
[0.25.0]: https://github.com/legogit007/tv-router/compare/v0.24.0...v0.25.0
[0.24.0]: https://github.com/legogit007/tv-router/compare/v0.23.1...v0.24.0
[0.23.1]: https://github.com/legogit007/tv-router/compare/v0.23.0...v0.23.1
[0.23.0]: https://github.com/legogit007/tv-router/compare/v0.22.0...v0.23.0
[0.22.0]: https://github.com/legogit007/tv-router/compare/v0.21.1...v0.22.0
[0.21.1]: https://github.com/legogit007/tv-router/compare/v0.20.0...v0.21.1
[0.20.0]: https://github.com/legogit007/tv-router/compare/v0.19.1...v0.20.0
[0.19.1]: https://github.com/legogit007/tv-router/compare/v0.19.0...v0.19.1
[0.19.0]: https://github.com/legogit007/tv-router/releases/tag/v0.19.0
