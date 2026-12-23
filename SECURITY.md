# Security policy

TV Router handles WireGuard and AmneziaWG private keys and proxy passwords, and decides which network every routed
app's traffic uses, so security reports get priority.

## Supported versions

Only the latest release gets security fixes. Update before reporting, if you can.

## Reporting a vulnerability

Please **don't open a public issue**. Report it privately through GitHub:
[Report a vulnerability](https://github.com/legogit007/tv-router/security/advisories/new).

Include:

- the TV Router version (Diagnostics shows it) and your device and Android version
- what an attacker can do, and from where (another app on the TV, the home
  network, a malicious VPN server, a blocklist update)
- steps to reproduce, or a proof of concept

You'll get a reply within 7 days. Fixes are released as a new version with a
[security advisory](https://github.com/legogit007/tv-router/security/advisories)
that credits you, unless you'd rather not be named.

## Verifying a release

Every release's unsigned APK is built and attested by GitHub Actions, and the
signed APK must be exactly that APK plus the release signature.
[Verify a release](docs/building.md#verify-a-release) has the commands.

## In scope

- Keys or config contents leaving the encrypted store, the logs or the TV
- Traffic from a routed app leaving outside its tunnel or proxy (a leak), including when
  that is down or routing restarts
- Blocking bypasses that let a routed app reach a host on a blocklist
- The Send from phone page: anything that lets another device on the network read
  or replace a config
- Back up with phone: anything that reads a backup without its passphrase,
  gets a backup made without **Allow** on the TV, or changes the TV's setup
  without **Restore**
- Signed list updates: anything that gets an unsigned or altered list accepted
- In-app updates: anything that gets an APK installed that isn't an official
  release signed with the release key, or an older version
- Release builds: anything that gets an attestation from the Release build
  workflow for an APK it didn't build from the attested commit, or a release
  whose signed APK isn't the attested unsigned APK plus the signature

## Out of scope

- The security of your VPN provider's servers or of other apps on the TV
- Attacks that need root, adb access or physical access to an unlocked TV
- SOCKS5 traffic being readable between the TV and the proxy: SOCKS5 has no
  encryption, and the app says so when you add a link
- Streaming services detecting a VPN: that's a limitation, not a vulnerability
