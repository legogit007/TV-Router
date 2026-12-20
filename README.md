<div align="center">

<img src="branding/readme-hero.jpg" width="860" alt="TV Router: a TV lists four apps. The video app's route leaves for the United Kingdom and the sports app's for Japan; a tracker branching off the video app's route is blocked. The music and news apps' routes join and use the normal connection.">

<p><strong>Give each app on your Android TV its own WireGuard connection, and block the trackers that ride along.</strong></p>

<p>
  <a href="https://github.com/legogit007/tv-router/releases/latest"><img src="https://img.shields.io/github/v/release/legogit007/tv-router?label=Download%20APK&logo=android&logoColor=white&color=0E3B43&style=for-the-badge" height="60" alt="Download the latest APK"></a>
  &nbsp;
  <a href="https://apps.obtainium.imranr.dev/redirect?r=obtainium://app/%7B%22id%22%3A%22io.github.legogit007.tvrouter%22%2C%22url%22%3A%22https%3A%2F%2Fgithub.com%2Flegogit007%2Ftv-router%22%2C%22author%22%3A%22legogit007%22%2C%22name%22%3A%22TV%20Router%22%2C%22additionalSettings%22%3A%22%7B%5C%22apkFilterRegEx%5C%22%3A%5C%22%5Etv-router-%5B0-9.%5D%2B%5C%5C%5C%5C.apk%24%5C%22%7D%22%7D"><img src="branding/badge-obtainium.png" height="60" alt="Get it on Obtainium"></a>
</p>

<p>
  <a href="https://github.com/legogit007/tv-router/releases/latest">Download</a>
  &nbsp;&nbsp;|&nbsp;&nbsp;
  <a href="#set-it-up">Set it up</a>
  &nbsp;&nbsp;|&nbsp;&nbsp;
  <a href="PRIVACY.md">Privacy</a>
  &nbsp;&nbsp;|&nbsp;&nbsp;
  <a href="CHANGELOG.md">Changelog</a>
</p>

<p>
  <a href="https://github.com/legogit007/tv-router/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/legogit007/tv-router/ci.yml?branch=main&label=CI&style=flat-square" alt="CI status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-GPL--3.0--only-0E3B43?style=flat-square" alt="Licence: GPL-3.0-only"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/legogit007/tv-router"><img src="https://img.shields.io/ossf-scorecard/github.com/legogit007/tv-router?label=OpenSSF%20Scorecard&style=flat-square" alt="OpenSSF Scorecard"></a>
  <img src="https://img.shields.io/badge/Android%20TV-10%2B-0E3B43?style=flat-square" alt="Android TV 10 or later">
</p>

<table>
  <tr>
    <td width="33%"><a href="fastlane/metadata/android/en-US/images/tvScreenshots/1.png"><img src="fastlane/metadata/android/en-US/images/tvScreenshots/1.png" alt="TV Router's main screen: routing is on, with three apps listed, two of them on a country, and the tracker blocking settings on the right."></a></td>
    <td width="33%"><a href="fastlane/metadata/android/en-US/images/tvScreenshots/2.png"><img src="fastlane/metadata/android/en-US/images/tvScreenshots/2.png" alt="An app's pane: its speed, data used and trackers blocked, the country it connects through, and its blocking level."></a></td>
    <td width="33%"><a href="fastlane/metadata/android/en-US/images/tvScreenshots/5.png"><img src="fastlane/metadata/android/en-US/images/tvScreenshots/5.png" alt="Send from phone: a QR code to scan with a phone on the same Wi-Fi, which sends a WireGuard config to the TV."></a></td>
  </tr>
  <tr>
    <td align="center">Choose apps and turn routing on</td>
    <td align="center">A country and blocking level per app</td>
    <td align="center">Send a config from your phone</td>
  </tr>
</table>

</div>

## What it does

TV Router is one Android VPN that carries only the apps you choose. You give an
app a country, and its traffic leaves through that country's WireGuard server.
Every app you don't choose keeps your normal connection, untouched.

- **A country per app.** Each country is a WireGuard config you bring from your
  own VPN provider or server. Configs are stored encrypted with an Android
  Keystore key.
- **No silent fallback.** If a country can't connect, its apps get no network
  rather than leaking onto your home connection.
- **One gap to know about.** While TV Router itself isn't running (the TV is
  still starting up, TV Router is being updated, or it crashed or was
  force-stopped), Android has no VPN to send routed apps to, so they use your
  normal connection until routing starts again. TV Router restarts routing
  after boot, after an update and after a crash, and a background check runs
  about every 15 minutes (the shortest interval Android allows for it, and
  Android may run it later) in case all of those miss. Android's *Always-on
  VPN* with *Block connections without VPN* closes the gap fully, where your
  TV offers it, but then every app without a country loses its internet too.
- **Spares that take over.** A country can hold up to four spare configs. If its
  server stops answering, its apps move to the next one by themselves.
- **Tracker and ad blocking.** DNS, TLS and QUIC names are checked against the
  HaGeZi lists and TV Router's own TV lists, at a level you pick per app: Off,
  Trackers, or Trackers and ads. Encrypted DNS and other ways around the filter
  are closed.
- **Allow a site in one step.** Each app's pane lists what was blocked for it
  recently, so a broken site can be allowed where you noticed it.
- **Ad jump for YouTube.** Moves YouTube's player past ads using its media
  session. Needs notification access; no notification is ever read.
- **Checks you can run on the TV:** a privacy check of how an app could still
  learn your real location, an exit-IP log, a speed test per country, an
  opt-in location check (which country IP-location services place each exit
  in, and whether they flag it as a VPN), and a diagnostics log.

Built for the remote: two panes, large focus targets, everything reachable with
the D-pad. Designed around Google's TV design guidelines.

### What it isn't

- **Not a VPN service.** TV Router brings no servers or accounts. It routes
  through WireGuard servers you already have.
- **Not an anonymity tool.** It changes where an app's traffic leaves from. An
  app can still know who you are from your sign-in, payment details or device.
- **Not affiliated with any streaming service.** Some services' terms forbid
  VPNs or ad blocking. Whether routing or
  blocking an app is allowed where you watch is between you and that service.

## Install

Needs Android TV or Google TV on Android 10 or later. Tested on a Google TV
Streamer. Pick whichever way suits you; the first two need only the remote.

### With Downloader, on the TV

1. Install *Downloader by AFTVnews* from the Play Store on the TV.
2. Open it and enter this address in its *Home* box:

   ```
   https://github.com/legogit007/tv-router/releases/latest/download/tv-router.apk
   ```

   <!-- TODO: once a release carries tv-router.apk, make a code for the address above at go.aftvnews.com and add it here as "Or enter the code NNNNN." A code can't be edited later. -->

3. Downloader downloads the newest release and offers to install it.

### With Obtainium, on the TV

[Obtainium](https://github.com/ImranR98/Obtainium) is a free app that installs
apps from their GitHub releases and keeps them updated. Install Obtainium on
the TV, choose *Add app* and enter `https://github.com/legogit007/tv-router`.
Obtainium is made for touch screens, so a few of its screens can be awkward
with a remote.

<a href="https://apps.obtainium.imranr.dev/redirect?r=obtainium://app/%7B%22id%22%3A%22io.github.legogit007.tvrouter%22%2C%22url%22%3A%22https%3A%2F%2Fgithub.com%2Flegogit007%2Ftv-router%22%2C%22author%22%3A%22legogit007%22%2C%22name%22%3A%22TV%20Router%22%2C%22additionalSettings%22%3A%22%7B%5C%22apkFilterRegEx%5C%22%3A%5C%22%5Etv-router-%5B0-9.%5D%2B%5C%5C%5C%5C.apk%24%5C%22%7D%22%7D"><img src="branding/badge-obtainium.png" height="60" alt="Get it on Obtainium"></a>

### With a USB stick or a computer

Download the APK from the [latest release](https://github.com/legogit007/tv-router/releases/latest).
Or [build it from source](docs/building.md).

- **USB stick.** Copy the APK to a USB stick, plug it into the TV and open the
  APK with a file manager app from the TV's Play Store.
- **adb.** Turn on USB or wireless debugging on the TV and run
  `adb install tv-router-X.Y.Z.apk`.

The first time you install an APK from Downloader, Obtainium or a file
manager, Android asks you to allow that app to install unknown apps. Allow it
for that app only. Google Play Protect may also offer to
[scan the app](https://support.google.com/androidtv/answer/12188351).

> [!IMPORTANT]
> Only install TV Router from this repository's Releases. Builds from APK mirror
> sites aren't ours and may have been changed. Every release is signed with the
> same key, whose certificate SHA-256 is:
>
> `06429726bc4c24beec2c38cf47051ebd98cd500de1f9875c0454a0a2f88d068d`

<details>
<summary><strong>Check a download</strong></summary>

To check a download, compare the certificate with `apksigner` (Android SDK
build-tools), and check the file against the release with the
[GitHub CLI](https://cli.github.com). Releases are immutable: their files can't
be changed after publishing.

```bash
apksigner verify --print-certs tv-router-X.Y.Z.apk
```

```bash
gh release verify-asset vX.Y.Z tv-router-X.Y.Z.apk -R legogit007/tv-router
```

Each release also carries the same APK unsigned, built and attested by GitHub
Actions from the release's commit (SLSA build provenance), and its SBOM. The
maintainer signs it only after building the same commit and getting a
byte-identical APK. [Verify a release](docs/building.md#verify-a-release)
shows how to check the attestation and that the signed APK is that APK plus
the signature.

</details>

### Get updates

TV Router can update itself, with the remote. Open *Updates* and
choose *Check for updates*; if there's a newer release, choose *Install*. The
first time, Android asks you to let TV Router install apps (*Install unknown
apps*); TV Router opens that screen for you. *Check daily* (off by default)
looks for a new release once a day.

Before installing, TV Router checks that the release is published and
immutable, that the APK's SHA-256 matches GitHub's and the release's
`SHA256SUMS`, and that it's signed with the release certificate above. Android
then checks the signature again. TV Router closes while Android replaces it,
and routing starts again by itself. Only official releases update this way; a
build you signed yourself doesn't.

Obtainium, if you installed with it, also checks for new releases. You can
also watch this repository on GitHub (*Watch*, then *Custom*, then
*Releases*) to get an email for each release.

## Set it up

1. **Add a country.** In *Countries*, choose *Send from phone* and scan the QR
   code with a phone on the same Wi-Fi. Pick a WireGuard `.conf` file on the
   phone; it's encrypted on the phone before it's sent
   ([how it works](docs/send-from-phone.md)). You can also push a config over
   `adb`. A country whose configs all have a WireGuard `PresharedKey` shows
   "quantum-resistant" in the list, which holds only if the key reached you
   safely; for the others, the list says how many configs lack one.
2. **Give apps a country.** Under *Your apps*, select an app and pick its
   country. Apps you leave alone stay on the normal connection.
3. **Turn routing on.** Select *Routing*. Android asks once to allow the VPN.
   The status pill in the header says whether routing is on, and how many apps
   are blocked because their country can't connect.
4. **Choose blocking.** On each app's pane, pick a blocking level. Apps on the
   normal connection can be filtered too (off by default).

**Keep a backup.** *Countries › Back up with phone* saves your countries, keys,
apps and settings to a file on your phone, encrypted with a passphrase you
choose there (the [age](https://age-encryption.org) format), and restores it
on this or another TV ([how it works](docs/send-from-phone.md#backup-and-restore)).

## Privacy and permissions

TV Router has no analytics, no ads and no account. It makes no network calls of
its own except the ones you turn on, such as the exit-IP check, the speed test,
the update check and the optional daily list download, and each is listed with where it goes in
[PRIVACY.md](PRIVACY.md).

| Permission | Why |
|---|---|
| VPN (asked once by Android) | To carry the routed apps' traffic. |
| Internet, network state | To connect the tunnels and notice when the network changes. |
| Foreground service, notifications | To keep routing running and show that it is. |
| Start at boot | So routed apps aren't left on the normal connection after a restart or update. |
| Install unknown apps (granted in Settings when you first install an update) | Only for *Updates*, to install a newer official release of TV Router itself. |
| Update without asking again | Only for *Updates*: after you select Install, Android doesn't ask a second time. |
| Local network (Android 17 and later) | Only for Send from phone and Back up with phone, which listen on your Wi-Fi while their QR code is shown. |
| Notification access (optional, granted in Settings) | Only for Ad jump, to see YouTube's media session. Every notification type is switched off for TV Router. |

TV Router lists only apps that appear on the TV's home screen; it doesn't ask
to see every installed package.

The *Permissions* pane on the TV shows what Android currently allows TV Router
to do.

## Blocklists

| List | Source | Licence |
|---|---|---|
| Multi PRO, and the encrypted DNS and DoH lists | [HaGeZi/dns-blocklists](https://github.com/hagezi/dns-blocklists) | GPL-3.0 |
| TV extras and TV ad-decision lists | this repository (`android/app/src/main/assets/blocklists/`) | GPL-3.0-only |

The lists ship inside the app. They update with the app, by a signed list
update over `adb`, or once a day from jsDelivr if you turn on *Update lists
automatically* (off by default). If blocking breaks a site or app, report it
with the [Blocked site form](https://github.com/legogit007/tv-router/issues/new?template=2-blocked-site.yml).

## Build from source

TV Router is two parts: a Go library (`golib/`) that does the routing, bound to
Android with gomobile, and the Android TV app (`android/`) in Kotlin with
Compose for TV.

```
golib/             Go library, bound to Android with gomobile
  tvroute/         the router: TUN, per-app routing, NAT, DNS, blocking
  wgprobe/         WireGuard tunnels, exit-IP check and speed test
  phonesend/       the Send from phone receiver
  filter/          DNS, TLS SNI and QUIC SNI parsing; blocklists
  internal/        config parser, signed list bundles, test helpers
  cmd/listsign/    builds and signs list updates (desktop tool)
  cmd/exitcheck/   checks configs from a computer (desktop tool)
android/           the Android TV app
branding/          logo and image sources, rendered with Swift on macOS
docs/              architecture, building, interfaces, the Send from phone design, the location check
scripts/           sign and install, and check the app on a TV over adb
```

[docs/architecture.md](docs/architecture.md) explains how the parts fit and
why. [docs/interfaces.md](docs/interfaces.md) lists everything the app takes in and
gives out: config files, adb commands, list updates and the desktop tools.
[docs/building.md](docs/building.md) has the toolchain and the full steps: tests
and fuzzing, building `golib.aar`, `./gradlew assembleRelease`, signing with
your own key and installing on a TV. `scripts/sign-and-install.sh` signs and
installs in one step, and `scripts/test-on-tv.sh` checks the result over adb. A
build you sign yourself has a different signature, so it installs alongside or
instead of an official release, not as an update to it.

### Security design

- Configs are validated, then encrypted with AES-256-GCM under an Android
  Keystore key (StrongBox when the TV has it). Error messages never contain keys.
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

Found a vulnerability? Please report it privately: see [SECURITY.md](SECURITY.md).

## Contributing

Bug reports, blocked-site reports and small, well-tested pull requests are
welcome. Please open an issue before starting anything larger. The checks to run
are in [CONTRIBUTING.md](CONTRIBUTING.md). Everyone taking part follows the
[code of conduct](CODE_OF_CONDUCT.md); for help, see [SUPPORT.md](SUPPORT.md).

## Credits

TV Router builds on [wireguard-go](https://git.zx2c4.com/wireguard-go/),
[gVisor](https://gvisor.dev/)'s network stack,
[HaGeZi's DNS blocklists](https://github.com/hagezi/dns-blocklists),
[Jetpack Compose for TV](https://developer.android.com/jetpack/androidx/releases/tv),
the [noble](https://github.com/paulmillr/noble-post-quantum) cryptography libraries (post-quantum, hashes, ciphers) and Google's Material icons.
Every third-party licence is in
[THIRD-PARTY-NOTICES.txt](android/app/src/main/assets/licenses/THIRD-PARTY-NOTICES.txt)
and can be read in the app. The Obtainium badge
(`branding/badge-obtainium.png`) is from the
[Obtainium project](https://github.com/ImranR98/Obtainium) under GPL-3.0.

"WireGuard" is a registered trademark of Jason A. Donenfeld. TV Router isn't
affiliated with or endorsed by the WireGuard project.

## Licence

TV Router is free software: you can redistribute and modify it under the terms
of the [GNU General Public License v3.0 only](LICENSE).

The name "TV Router" and its logo aren't covered by that licence. You can
use them to refer to this project, but a fork or redistribution under the same
name or logo needs written permission: see [TRADEMARKS.md](TRADEMARKS.md).

Copyright © 2026 legogit007
