#!/usr/bin/env bash
# Tests the 32-bit ARM encryption (golib/internal/boringssl) as 32-bit ARM code.
#
#   scripts/test-boringssl.sh          on Linux, with QEMU (g++-arm-linux-gnueabihf
#                                      and qemu-user must be installed)
#   scripts/test-boringssl.sh --tv     on the TV adb is connected to; add --bench
#                                      to measure it against Go's own
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
export GOARCH=arm GOARM=7 CGO_ENABLED=1
if [ "${1:-}" = --tv ]; then
  : "${ANDROID_HOME:?set ANDROID_HOME to the Android SDK}"
  ndk=$(sed -n 's/^NDK_VERSION=\([0-9.]*\).*/\1/p' "$ROOT/scripts/build-golib.sh")
  cc=$(echo "$ANDROID_HOME/ndk/$ndk"/toolchains/llvm/prebuilt/*/bin/armv7a-linux-androideabi29-clang)
  export GOOS=android CC="$cc" CXX="$cc++"
else
  export GOOS=linux CC=arm-linux-gnueabihf-gcc CXX=arm-linux-gnueabihf-g++
  # The vector instructions, which Android's compiler uses by itself.
  export CGO_CFLAGS="-O2 -g -mfpu=neon" CGO_CXXFLAGS="-O2 -g -mfpu=neon"
fi

"$ROOT/scripts/speed-up-crypto.sh" "$ROOT/golib" "$out/crypto"
cd "$ROOT/golib"
cp go.mod go.sum "$out/"
go mod edit -replace "golang.org/x/crypto=$out/crypto" "$out/go.mod"
go test -c -o "$out/cipher.test" ./internal/boringssl
go test -c -tags boringssl -modfile "$out/go.mod" -o "$out/accel.test" ./internal/boringssl/accel
vectors=src/third_party/wycheproof_testvectors
if [ "${1:-}" = --tv ]; then
  dir=/data/local/tmp/tvrouter-boringssl
  adb shell "rm -rf $dir && mkdir -p $dir/$vectors"
  adb push "$out/cipher.test" "$out/accel.test" "$dir/" > /dev/null
  adb push "internal/boringssl/$vectors/." "$dir/$vectors/" > /dev/null
  adb shell "cd $dir && ./cipher.test && ./accel.test ${2:+-test.bench . -test.benchtime 0.4s}"
  adb shell "rm -rf $dir"
else
  cd internal/boringssl
  qemu-arm -L /usr/arm-linux-gnueabihf "$out/cipher.test"
  qemu-arm -L /usr/arm-linux-gnueabihf "$out/accel.test"
fi
