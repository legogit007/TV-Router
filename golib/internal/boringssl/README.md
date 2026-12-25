# ChaCha20-Poly1305 on 32-bit ARM

WireGuard, AmneziaWG and Shadowsocks encrypt every packet with
ChaCha20-Poly1305. Go's version is written for the processor on 64-bit ARM, but
on 32-bit ARM, which many TVs run, it is plain Go. There the app uses
BoringSSL's, which uses the processor's vector instructions (NEON).

| | |
| --- | --- |
| `src/` | BoringSSL's files, unchanged. `release.txt` names the release and commit, `files.txt` lists them. |
| `*_linux_arm.cc`, `*_linux_arm.S` | Compile one file of `src/` each: cgo compiles only this folder. |
| `boringssl_linux_arm.go` | Calls BoringSSL's own seal and open. There is no cipher code here. |
| `chacha20poly1305_noasm.go.txt` | Stands in for one file of `golang.org/x/crypto` in the app's build (`scripts/speed-up-crypto.sh`) and lets `accel/` put these functions behind that package. Go's checks of nonces, lengths and overlapping buffers stay. |

Other processors use Go's package as it is.

To update: put the new release's tag and commit in `release.txt`, run
`scripts/update-boringssl.sh`, then the tests. CI fetches the files again and
fails if any differs from Google's.

The tests need a 32-bit ARM processor. CI runs them with QEMU
(`scripts/test-boringssl.sh`), and `scripts/test-boringssl.sh --tv` runs them on
the TV that adb is connected to.
