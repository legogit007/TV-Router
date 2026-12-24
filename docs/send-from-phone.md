# Send from phone: design and threat model

Send from phone moves a WireGuard or AmneziaWG config, or a proxy link, from a phone to the TV over
the home network, without a companion app and without typing a key on a remote. The
config is encrypted on the phone before it leaves, and nothing is stored until
someone confirms on the TV.

## How it works

1. On the TV, **Countries › Add a country** starts a short-lived http server
   on the TV's own Wi-Fi or Ethernet address and shows a QR code, the address,
   two steps and a countdown. The TV shows when a phone has opened the page.
2. On the phone, scanning the QR code opens a page in the browser. You pick or
   paste a WireGuard or AmneziaWG `.conf` file, or a Shadowsocks (`ss://`),
   SOCKS5 (`socks5://`) or Hysteria 2 (`hysteria2://`) link. The page checks that it looks like one, shows a link's
   server but not its username, password or name, warns that SOCKS5 isn't
   encrypted, suggests a country from a two-letter code in the file
   name (`IN` in `tv-IN-12.conf`), and lists the countries already on the TV.
   **Send to TV** encrypts the country and config on the phone and sends only
   the encrypted blob.
3. The TV shows the country, the server endpoint, the interface address and
   whether the config has a preshared key. For a proxy it shows the server, and for
   SOCKS5 the same warning. Focus is on **Don't import**. Only **Import** stores it. For a
   country the TV already has, the choices are **Replace it** and **Add as a
   spare**. The phone shows the outcome as soon as you answer.
4. The server stops when you leave the screen or the app, after 10 minutes,
   after 10 bad requests, or 2 minutes after the 10th config.

Any current phone browser with JavaScript works.

## Why plain http with encryption in the page

Browsers only trust certificates for public names, so an https page served
from a TV's LAN address always shows a certificate warning, and some phones
won't get past it. A plain http page on a private address opens without a
warning in current browsers. The config's confidentiality comes from
encryption in the page instead of from TLS.

`http://192.168.x.x` is not a secure context, so WebCrypto (`crypto.subtle`)
isn't available. The page carries its own crypto instead: one script,
`phonecrypto.min.js`, allowed by a CSP hash. It needs only
`crypto.getRandomValues()` and a browser with BigInt (ES2020); an older browser
says it can't encrypt.

## Encryption

The session key is a hybrid post-quantum key, so a recording of the upload
can't be opened later by a quantum computer. The scheme is HPKE
([RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html)) in base mode:

| Part | Value |
|---|---|
| KEM | X-Wing: ML-KEM-768 + X25519 (HPKE id 0x647a, `MLKEM768X25519`) |
| KDF | HKDF-SHA256 |
| AEAD | ChaCha20-Poly1305 |
| `info` | `tv-router phonesend v2` |

The hybrid holds if either half holds: X25519 still protects the session if a
flaw were found in ML-KEM, and ML-KEM protects it against a quantum computer.

- For each session the TV makes a key pair (Go's `crypto/hpke`). The QR code is
  `http://<ip>:<port>/<code>#h=<hash, base64url>`, where the hash is the
  SHA-256 of the TV's 1216-byte public key. The key itself is too large for a
  QR code, so the page carries it in `data-key`. A URL fragment is never sent
  to a server (RFC 3986 §3.5), so `#h=` never crosses the network in a request.
- The page refuses to send if the SHA-256 of `data-key` differs from `#h=`, or
  if `#h=` is malformed. (This guards against a changed key only, not a changed
  page: see the threat model.) An address typed by hand has no `#h=`; the page
  then uses `data-key`. If `getRandomValues` or BigInt is missing, it says the
  browser can't encrypt.
- For each upload the page seals the JSON `{"country","config"}` with a new
  encapsulation to the session key, one message per context. It posts one
  multipart field, `sealed` = base64(`enc` (1120 bytes) ‖ ciphertext).
- The TV opens it with `crypto/hpke`. A blob for another session, a truncated
  one or a damaged one is refused. Plain `country`, `file` or `text` fields are
  refused, and the page's inputs have no `name`, so the page without its
  script posts nothing readable.

**The page's crypto.** `phonecrypto.min.js` is a reproducible
[esbuild](https://esbuild.github.io/) bundle of
[@noble/post-quantum](https://github.com/paulmillr/noble-post-quantum) 0.8.0
(with @noble/curves), [@noble/hashes](https://github.com/paulmillr/noble-hashes)
2.5.1 and [@noble/ciphers](https://github.com/paulmillr/noble-ciphers) 2.5.0,
plus about 40 lines of this project's own, the RFC 9180 key schedule
(`golib/phonesend/crypto/entry.js`). `npm run build:crypto`
(`scripts/build-phone-crypto.sh`) rebuilds it, and CI fails if the committed
file differs. noble-post-quantum has not been independently audited. The hybrid design is the safeguard: a flaw in the
ML-KEM part would still leave X25519.

## Preshared keys

The session key protects the upload on the way to the TV. The tunnel is a
separate matter: WireGuard's handshake uses Curve25519, which a quantum
computer could break, so someone who records the tunnel's traffic today could
read it later. A WireGuard `PresharedKey` mixes a 32-byte secret into the
handshake and closes that gap. It helps only if it reached you safely and the
same key is on the server. The confirmation shows **Preshared key: yes** or
**no**, and the Countries list shows which countries are covered (see
[Countries](../README.md#set-it-up)).

## Threat model

Assets: the WireGuard **private key** in the config or the **password** in a proxy link, and the **integrity of
routing** (a planted config would send apps through someone else's server).

| Attacker | Outcome |
|---|---|
| Anyone outside the home network | Can't reach the server: it binds only to the TV's private (RFC 1918) LAN address and refuses to start on a public one. |
| Another device on the network, listening | Sees the page and the code in the address, but the config travels only sealed to the TV's post-quantum session key. The key hash in `#h=` never travels in a request. |
| Another device on the network, guessing | Needs the 128-bit code. Ten bad requests end the session. |
| A listener who copies the code and sends its own config | Possible, because the code and the page's public key cross the network. The TV shows the sender's address, the country, the server and the tunnel address, and stores nothing without **Import**. Only import a file you just sent. |
| A website open on the phone (CSRF, DNS rebinding) | Needs the code. `Host` must equal the TV's `ip:port`, and a foreign `Origin` or `Sec-Fetch-Site` is refused. |
| An active man-in-the-middle on the network (ARP spoofing, a compromised router) while you send | **Not prevented.** It can serve a changed page that sends the file elsewhere, and a changed page can also leave out the check that compares its key's hash with `#h=`, because that check is part of the page it serves over plain HTTP. So the key check only catches an attacker that swaps the key and leaves the script alone. What limits this attack: the window is 10 minutes while you watch, and the TV's confirmation shows the endpoint, address and sender, so a config swapped for another can be spotted before **Import**. Nothing on the TV can tell if the file was also copied. If you suspect this, revoke the WireGuard key where it was created, or change the proxy's password. |
| Someone who can see the TV screen | Gets the code and the key hash, but still needs **Import** on the TV. |
| Another app on the TV | Can connect like a LAN device, with the same code requirement. Can't read the config store, which is app-private and encrypted with a Keystore key. |

Residual risks:

- Between upload and **Import**, the config is in plain text in the app's
  memory, as with an adb import.
- The phone keeps the `.conf` file it downloaded, or the link where you copied it
  from; the page reminds you to delete it.

## Implementation

The receiver is the Go package `golib/phonesend`, built into `golib.aar`. Go's
`net/http` is mature and fuzzed, where a hand-written HTTP parser in the app
would be new attack surface.

| Control | Value |
|---|---|
| Transport | http only; a TLS attempt fails at once |
| Code | 16 random bytes (`crypto/rand`), base64url, in the URL path; compared in constant time |
| Bind | One private IPv4 LAN address and a random port, taken from the active non-VPN Wi-Fi or Ethernet network |
| Lifetime | 10 minutes, or until the screen or app is left, 10 bad requests, or 2 minutes after the 10th config |
| Limits | Body 64 KiB, headers 8 KiB, 4 concurrent connections, header timeout 10 s, read and write 30 s, idle 30 s |
| Parsing | Multipart read in memory, never to temporary files; country `^[A-Z]{2}$`; config or link checked by the same parser as the adb import; errors never contain key text |
| Headers | `Content-Security-Policy: default-src 'none'; style-src 'sha256-…'; script-src 'sha256-…' 'sha256-…'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`, `Referrer-Policy: same-origin`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` |
| Same-origin check | `Origin` must be absent, `http://<ip:port>`, or `null` together with `Sec-Fetch-Site: same-origin`. `Sec-Fetch-Site`, when present, must be `same-origin` (`none` only for opening the page). `Referrer-Policy: same-origin` keeps browsers from sending `Origin: null` on uploads |
| Endpoints | `/<code>`: the page (GET) and upload (POST). `/<code>/status?id=N`: GET, JSON `waiting`, `imported`, `declined` or `failed` |
| One at a time | While a confirmation is open on the TV, further uploads get HTTP 409 |
| Storage | Only after **Import**, in the same encrypted store as the adb import (AES-256-GCM, Android Keystore) |
| Logs | Country and phone IP only, never config text |
| Page | `page.css`, `page.js` and `phonecrypto.min.js`, embedded with `go:embed`. The script never uses `innerHTML` |

On Android 17 and later, apps targeting API 37 need the runtime permission
`ACCESS_LOCAL_NETWORK` to accept incoming connections. TV Router asks for it
just before the server starts, and only on those versions.

The QR code is drawn with [ZXing](https://github.com/zxing/zxing) core.

## Backup and restore

*Countries › Back up with phone* opens the same kind of session in backup
mode: the same server, code, session key, limits and checks, with a page that
makes a backup or restores one. The backup holds every country's configs (the
WireGuard private keys) and proxy links, the apps and their countries, the per-app blocking
levels, the allowed and blocked sites and the settings (your proxycheck.io key for the
location check is left out). It's JSON with a format name and
version; the TV encrypts it, so the plain backup never leaves the TV.

**Encryption.** The file is an [age](https://age-encryption.org/v1) file
(C2SP age v1) with one scrypt recipient, made with `filippo.io/age` 1.4.0:
scrypt (N = 2^18, r = 8, p = 1) derives the file key wrap from the passphrase,
and the payload is ChaCha20-Poly1305 in 64 KiB chunks. N = 2^18 is age's
default and above OWASP's scrypt minimum (N = 2^17); it took 3.5 s on a Google
TV Streamer. The page only seals the passphrase to the TV, as it seals a config; the
backup file itself is unchanged by the post-quantum session key. Any age tool (`age -d`) opens the file on a
computer, and a file re-encrypted with `age -p` (binary or `-a` armoured)
restores, as long as its work factor is at most 18; a higher one is refused,
which caps the memory a file can make the TV use at 256 MiB.

**Passphrase.** Typed on the phone, never with the remote. At least 15
characters, counted as Unicode code points, at most 1024, no composition rules
(NIST SP 800-63B-4). It isn't normalised, so the same bytes open it in any age
tool. *Suggest one* makes 20 characters from 32 (100 random bits) with
`crypto.getRandomValues`. Nobody can recover a lost passphrase.

**Making a backup.**

1. The page seals `{"action":"backup","passphrase"}` to the session key and
   shows a 6-digit code: the first 4 bytes of SHA-512 of that request's
   `enc` (the 1120-byte encapsulation), modulo 10^6. The TV computes the same code from the
   sealed request.
2. The TV shows the code and the phone's address, with focus on
   **Don't allow**. Matching codes show that this request came from your phone,
   not another device that copied the session code.
3. On **Allow** the TV builds the backup, checks it, encrypts it and forgets
   the passphrase. The page offers it at `/<code>/backup?id=N`
   (`Content-Disposition: attachment`, `tv-router-backup-YYYY-MM-DD.age`, the TV's own date), at
   most 5 downloads, only while the session is open.

**Restoring.** The page seals `{"action":"restore","passphrase","file"}` (the
file base64, at most 1.5 MiB). The TV decrypts it (one at a time), checks it
strictly (format and version, unknown fields refused, every config through the
config parser, country codes, at most 1 + 4 configs per country, app and site
names, blocking levels 0 to 2, known setting names only, 1 MiB at most), then
shows what it holds: when and with which version it was made, countries and
config counts, which countries have a SOCKS5 link (with the warning that it isn't
encrypted), apps and routes. No key material is shown. Nothing changes
before **Restore** (focus on **Don't restore**). Restore replaces everything:
countries not in the backup are removed, and routing restarts if it's on.
If writing fails part way, the TV writes its previous setup back.
A TV Router too old to know proxy links refuses a backup that holds one.
Five wrong passphrases end the session.

Threat model, beyond the table above:

| Attacker | Outcome |
|---|---|
| Someone who gets the backup file | Needs the passphrase; each guess costs a scrypt run (256 MiB, seconds). Use a long or suggested passphrase. |
| A listener who copies the code and asks for a backup | The TV shows a code its phone page doesn't show, and the backup is made only after **Allow**. The download needs that request's id and the session code. |
| A listener who sends a backup to restore | Gets the restore summary in front of you, and nothing changes without **Restore**. |
| An active man-in-the-middle while you back up | **Not prevented**, as for a config: a changed page can send your passphrase elsewhere and download the file too. Same limits: 10 minutes while you watch. If you suspect it, make a new backup with a new passphrase and revoke the keys. |

The decrypted backup is in the app's memory only between the check and your
answer.

## Tests

`golib/phonesend/phonesend_test.go` (run with `-race`) runs the served page and
its crypto bundle in Node and has the TV open what they seal. It covers the CSP hashes, the `#h=` key hash,
refused plain fields, refused TLS, the origins real browsers and curl send,
status reporting, wrong codes, busy sessions, bad countries and configs,
truncated blobs, oversize bodies, expiry and the upload limit. `FuzzReadForm`
and `FuzzUnseal` fuzz the multipart reader and the unsealing.

`golib/phonesend/crypto/hpke.test.js` (`node --test`) checks the key schedule
against the RFC 9180 A.2.1 test vectors. CI also rebuilds the bundle and fails if it differs from the committed
one.
