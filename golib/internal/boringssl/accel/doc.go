// Package accel, imported for its effect, makes golang.org/x/crypto's
// ChaCha20-Poly1305 use BoringSSL on 32-bit ARM. It does so only in builds with
// the copy scripts/speed-up-crypto.sh makes, which set the tag boringssl.
package accel
