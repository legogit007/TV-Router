<div align="center">

<img src="branding/readme-hero.png" width="100%" alt="TV Router. Every app on your TV takes its own route: pick a country for each app over WireGuard, and block ads and trackers on the way. A TV lists three apps. Video goes to the United Kingdom, with its trackers blocked on the way, Sport goes to Japan, and Music uses the normal connection.">

<p>A free, open-source app for Android TV and Google TV.<br>No account, no analytics, no root.</p>

<p>
  <a href="https://github.com/legogit007/tv-router/releases/latest"><img src="branding/badge-download.png" height="64" alt="Download the latest TV Router APK"></a>
  <a href="https://apps.obtainium.imranr.dev/redirect?r=obtainium://app/%7B%22id%22%3A%22io.github.legogit007.tvrouter%22%2C%22url%22%3A%22https%3A%2F%2Fgithub.com%2Flegogit007%2Ftv-router%22%2C%22author%22%3A%22legogit007%22%2C%22name%22%3A%22TV%20Router%22%2C%22additionalSettings%22%3A%22%7B%5C%22apkFilterRegEx%5C%22%3A%5C%22%5Etv-router-%5B0-9.%5D%2B%5C%5C%5C%5C.apk%24%5C%22%7D%22%7D"><img src="branding/badge-obtainium.png" height="64" alt="Get it on Obtainium"></a>
</p>

<p>
  <a href="#install"><strong>Install</strong></a>
  &nbsp;&nbsp;|&nbsp;&nbsp;
  <a href="#set-it-up"><strong>Set it up</strong></a>
  &nbsp;&nbsp;|&nbsp;&nbsp;
  <a href="#if-something-isnt-working"><strong>Fix a problem</strong></a>
  &nbsp;&nbsp;|&nbsp;&nbsp;
  <a href="PRIVACY.md"><strong>Privacy</strong></a>
  &nbsp;&nbsp;|&nbsp;&nbsp;
  <a href="CHANGELOG.md"><strong>What's new</strong></a>
</p>

<table>
  <tr>
    <td width="50%"><a href="fastlane/metadata/android/en-US/images/tvScreenshots/1.png"><img src="fastlane/metadata/android/en-US/images/tvScreenshots/1.png" alt="The Routing pane: routing is on, and lines run from the TV to the United Kingdom, New Zealand, Japan and the normal connection, each with the app that uses it."></a></td>
    <td width="50%"><a href="fastlane/metadata/android/en-US/images/tvScreenshots/2.png"><img src="fastlane/metadata/android/en-US/images/tvScreenshots/2.png" alt="An app's pane: a line from the app to its country with the trackers blocked on the way, its speed and data used, and the choice of country."></a></td>
  </tr>
  <tr>
    <td align="center">See where every app connects</td>
    <td align="center">Pick a country for one app</td>
  </tr>
  <tr>
    <td width="50%"><a href="fastlane/metadata/android/en-US/images/tvScreenshots/3.png"><img src="fastlane/metadata/android/en-US/images/tvScreenshots/3.png" alt="The Countries pane: the countries in use, the apps that use each one, and whether each is connected."></a></td>
    <td width="50%"><a href="fastlane/metadata/android/en-US/images/tvScreenshots/5.png"><img src="fastlane/metadata/android/en-US/images/tvScreenshots/5.png" alt="Send from phone: a QR code to scan with a phone on the same Wi-Fi, which sends a WireGuard config to the TV."></a></td>
  </tr>
  <tr>
    <td align="center">Check each country's connection</td>
    <td align="center">Add a country from your phone</td>
  </tr>
</table>

</div>

## What it does

- **A country for each app.** Send one app through the United Kingdom and
  another through Japan. Apps you don't choose keep your normal connection.
- **No quiet fallback.** If a country can't connect, its apps get no network
  instead of using your home connection. [One gap to know about](#good-to-know).
- **Blocks ads and trackers.** Choose Off, Trackers, or Trackers and ads for
  each app. If something breaks, allow the site from that app's pane.
- **Spare servers.** Give a country up to four spares. If its server stops
  answering, its apps move to the next one by themselves.
- **Checks on the TV.** Test each country's speed, see which address your apps
  show, and find other ways an app could learn your real location.
- **Made for the remote.** Built for the D-pad, with TalkBack support.

## What you need

- A TV or streaming device with **Android TV or Google TV, Android 10 or
  later**. Tested on a Google TV Streamer.
- A **WireGuard config file** (`.conf`) for each country, from your VPN provider
  or your own server. TV Router doesn't include servers or a VPN subscription.
  [AmneziaWG](https://docs.amnezia.org/documentation/amnezia-wg/) config files
  work too, and so do [Shadowsocks, SOCKS5 and Hysteria 2 proxy links](#good-to-know).

## Install

### On the TV, with Downloader

1. Install *Downloader by AFTVnews* from the Play Store on the TV.
2. Open it and enter the code **`3683030`** in its *Home* box. After a short
   countdown it downloads the newest release. The code stands for this address,
   which you can enter instead:

   ```
   https://github.com/legogit007/tv-router/releases/latest/download/tv-router.apk
   ```

3. When Android asks, allow Downloader to install unknown apps, then choose
   *Install*.

<details>
<summary><strong>Other ways: Obtainium, a USB stick or a computer</strong></summary>

<br>

- **Obtainium.** [Obtainium](https://github.com/ImranR98/Obtainium) installs
  apps from their GitHub releases and keeps them updated. Install it on the TV,
  choose *Add app* and enter `https://github.com/legogit007/tv-router`. It's
  made for touch screens, so a few of its screens can be awkward with a remote.
- **USB stick.** Copy the APK from the
  [latest release](https://github.com/legogit007/tv-router/releases/latest) to a
  USB stick, plug it into the TV and open it with a file manager app from the
  TV's Play Store.
- **Computer.** Turn on USB or wireless debugging on the TV and run
  `adb install tv-router-X.Y.Z.apk`.
- **From source.** See [Building TV Router](docs/building.md).

Allow installing unknown apps only for the app you install with. Google Play
Protect may also offer to
[scan the app](https://support.google.com/androidtv/answer/12188351).

</details>

<details>
<summary><strong>Check that a download is genuine</strong></summary>

Only install TV Router from this repository's Releases. Copies on APK mirror
sites aren't ours and may have been changed. Every release is signed with the
same key, whose certificate SHA-256 is:

`06429726bc4c24beec2c38cf47051ebd98cd500de1f9875c0454a0a2f88d068d`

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

Since 0.21.1, each release also carries the same APK unsigned, built and attested by GitHub
Actions from the release's commit (SLSA build provenance), and its SBOM. The
maintainer signs it only after building the same commit and getting a
byte-identical APK. [Verify a release](docs/building.md#verify-a-release)
shows how to check the attestation and that the signed APK is that APK plus
the signature.

</details>

## Set it up

1. **Add a country.** Open *Countries › Add a country* and scan the QR code with
   a phone on the same Wi-Fi. Choose your WireGuard or AmneziaWG `.conf` file on the phone,
   or paste a Shadowsocks (`ss://`), SOCKS5 (`socks5://`) or Hysteria 2
   (`hysteria2://`) link. It's encrypted before it leaves the phone
   ([how it works](docs/send-from-phone.md)).
2. **Give an app that country.** Open *Your apps*, choose *Add an app*, then pick
   the country under *Connect through*. Pick a blocking level there too.
3. **Turn routing on.** Select *Routing*. Android asks once to allow the VPN.

The status at the top right says whether routing is on, how many apps have no
network, and whether *Privacy check* has something to review.

**Keep a backup.** *Countries › Back up with phone* saves your countries, keys,
apps and settings to a file on your phone, encrypted with a passphrase you
choose. It restores them on this or another TV
([how it works](docs/send-from-phone.md#backup-and-restore)).

**Get updates.** Open *Diagnostics* and choose *Check for updates*, or turn on
*Check daily* (off by default). TV Router checks that an update is an official
release before installing it.

## If something isn't working

| What you see | What to do |
|---|---|
| An app has no network | Open it under *Your apps*. Its pane says why. If its country can't connect, turn routing off and on, or choose another country. |
| A site or part of an app is broken | Open the app under *Your apps*, find what was blocked recently and allow it. Then [report it](https://github.com/legogit007/tv-router/issues/new?template=2-blocked-site.yml) so it can be fixed for everyone. |
| An app still knows where you are | Open *Privacy check* for the TV's location, time zone and each app's access. An app can also know from your account or payment details. |
| An app can't reach devices at home | Turn on *Local network access*. It lets routed apps connect to devices on your home network directly. |

Still stuck? [SUPPORT.md](SUPPORT.md) says where to ask.

## Good to know

> [!IMPORTANT]
> While TV Router isn't running, routed apps use your normal connection. That
> can happen while the TV starts up, while TV Router updates, or after it
> crashes or is force-stopped. TV Router then restarts routing by itself.

Android's *Always-on VPN* with *Block connections without VPN* closes that gap
where your TV offers it, but every app without a country then loses its internet
too. As a fallback, a background check runs about every 15 minutes, though
Android may run it later.

- **It isn't a VPN service.** It routes through WireGuard or AmneziaWG servers, or
  proxies, you already have.
- **AmneziaWG may help where WireGuard is blocked.** It changes how WireGuard's
  packets look, so a network that blocks WireGuard may let it through. It can't
  get past every block, and most of its settings only work with a server that uses
  the same ones. Check the rules that apply where you are.
- **SOCKS5 isn't encrypted.** Your internet provider, and anyone else between the
  TV and the proxy, can see which sites you use and anything an app doesn't
  encrypt itself. The proxy's username and password are sent readable too.
  Shadowsocks and Hysteria 2 encrypt the traffic to the proxy server.
- **Proxies carry less than a VPN.** A proxy country has no IPv6, and UDP other
  than DNS works only if the proxy carries it.
  Hysteria 2 itself runs over UDP, so a network that blocks UDP blocks it.
  Lookups go to `1.1.1.1` through the proxy, or to a DNS server you name in the
  link (`?dns=192.168.1.5`).
  [What proxy links support](docs/interfaces.md#proxy-links-input).
- **It doesn't make you anonymous.** It changes where an app's traffic leaves
  from. An app can still know you from your sign-in, payment details or device.
- **It isn't affiliated with any streaming service.** Some services' terms
  forbid VPNs or ad blocking. Whether to use one where you watch is between you
  and that service.

## Privacy

TV Router has no analytics, ads or account. While routing is on, it checks every
few minutes that each country's own VPN server or proxy still answers. For a proxy,
that is a small DNS request through it, to the DNS server its link names or, without
one, to Cloudflare's `1.1.1.1`, which sees the proxy's address and not yours. Other
requests of its own are for things you turn on or start, such as a speed test or
an update check, or to find a country's server by name.
[PRIVACY.md](PRIVACY.md) lists each one, where it goes, and what every
permission is for. The *Permissions* pane shows what Android allows right now.

Blocking uses [HaGeZi's DNS blocklists](https://github.com/hagezi/dns-blocklists)
(GPL-3.0) and TV Router's own TV lists. They ship inside the app. *Update lists
now* fetches newer ones, and *Update lists automatically* (off by default) does so
once a day. You can also block sites of your own, and allow one that a list blocks.

## For developers

<p>
  <a href="https://github.com/legogit007/tv-router/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/legogit007/tv-router/ci.yml?branch=main&label=CI&style=flat-square" alt="CI status"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/legogit007/tv-router"><img src="https://img.shields.io/ossf-scorecard/github.com/legogit007/tv-router?label=OpenSSF%20Scorecard&style=flat-square" alt="OpenSSF Scorecard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-GPL--3.0--only-006877?style=flat-square" alt="Licence: GPL-3.0-only"></a>
</p>

TV Router is a Go library (`golib/`) that does the routing and a Kotlin app
(`android/`) built with Compose for TV.

| Read | For |
|---|---|
| [Architecture](docs/architecture.md) | how the parts fit, how a packet travels, and the security design |
| [Building](docs/building.md) | the toolchain, tests, signing, releases and reproducible builds |
| [Interfaces](docs/interfaces.md) | config files, adb commands, list updates and desktop tools |
| [Contributing](CONTRIBUTING.md) | the checks to run before a pull request |

Bug reports, blocked-site reports and small, well-tested pull requests are
welcome. Please open an issue before starting anything larger. Everyone taking
part follows the [code of conduct](CODE_OF_CONDUCT.md). Report a vulnerability
privately: see [SECURITY.md](SECURITY.md).

## Credits

TV Router builds on [wireguard-go](https://git.zx2c4.com/wireguard-go/),
[amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go),
[sing](https://github.com/SagerNet/sing) and
[sing-shadowsocks2](https://github.com/SagerNet/sing-shadowsocks2),
[Hysteria](https://github.com/apernet/hysteria),
[gVisor](https://gvisor.dev/)'s network stack,
[HaGeZi's DNS blocklists](https://github.com/hagezi/dns-blocklists),
[Jetpack Compose for TV](https://developer.android.com/jetpack/androidx/releases/tv),
the [noble](https://github.com/paulmillr/noble-post-quantum) cryptography libraries (post-quantum, hashes, ciphers) and Google's Material icons.
Every third-party licence is in
[THIRD-PARTY-NOTICES.txt](android/app/src/main/assets/licenses/THIRD-PARTY-NOTICES.txt)
and in the app, under *Diagnostics › Licences*. The Obtainium badge
(`branding/badge-obtainium.png`) is from the
[Obtainium project](https://github.com/ImranR98/Obtainium) under GPL-3.0.

"WireGuard" and the "WireGuard" logo are registered trademarks of
[Jason A. Donenfeld](https://www.wireguard.com/). Android is a trademark of
Google LLC. TV Router isn't affiliated with, endorsed by or sponsored by the
WireGuard project, Amnezia, the Shadowsocks project, SagerNet, the Hysteria project, Google, YouTube or
any VPN or proxy provider. Other names belong to
their owners and only say what TV Router works with.

## Licence

TV Router is free software: you can redistribute and modify it under the terms
of the [GNU General Public License v3.0 only](LICENSE).

The name "TV Router" and its logo aren't covered by that licence. You can
use them to refer to this project, but a fork or redistribution under the same
name or logo needs written permission: see [TRADEMARKS.md](TRADEMARKS.md).

Copyright © 2026 legogit007
