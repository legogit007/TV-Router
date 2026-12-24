#!/usr/bin/env bash
# Builds android/app/libs/golib.aar from golib/ with gomobile, so that one
# commit gives the same bytes on every machine: CI, the maintainer's Mac and
# F-Droid's build server. CI, docs/building.md and release builds all use it.
#
#   scripts/build-golib.sh              the library releases ship (ARM only)
#   scripts/build-golib.sh --emulator   also x86_64, for the CI emulator tests
#
# Needs go, python3, a JDK 21 javac (JAVA_HOME or PATH) and the Android SDK at
# ANDROID_HOME with platforms;android-37.1 and the NDK below.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NDK_VERSION=30.0.16248370 # also android/gradle/libs.versions.toml (ndk)

# gomobile writes the absolute folder it builds the Go module in into the
# library (a `replace` line it generates, which Go keeps in the build info
# even with -trimpath). Building in the same folder everywhere keeps that
# line, and so the library, the same. It is not under $HOME, so no user name
# ends up in the APK.
BUILD_DIR=/tmp/tvrouter-build

die() { echo "$*" >&2; exit 1; }

# Android TV emulators on CI's x86_64 runners need an x86_64 copy of the
# library, which releases leave out. That build is never released: its bytes
# differ from the release library's, and the app packages it only with
# -PemulatorAbi (android/app/build.gradle.kts).
targets=android/arm64,android/arm
case "${1:-}" in
  "") ;;
  --emulator) targets="$targets,android/amd64" ;;
  *) die "usage: $0 [--emulator]" ;;
esac

: "${ANDROID_HOME:?set ANDROID_HOME to the Android SDK}"
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/$NDK_VERSION"
[ -d "$ANDROID_NDK_HOME" ] || die "NDK $NDK_VERSION not found at $ANDROID_NDK_HOME"
if [ -n "${JAVA_HOME:-}" ]; then
  export PATH="$JAVA_HOME/bin:$PATH"
fi
# gomobile compiles its Java classes with the javac on PATH, and other javac
# releases write different class files.
javac_version=$(javac -version 2>&1) || die "javac not found on PATH or in JAVA_HOME"
[[ $javac_version == "javac 21."* ]] ||
  die "Needs javac 21 on PATH or in JAVA_HOME (found: $javac_version)"

# gomobile builds in a module it generates, without go.mod's toolchain line,
# so whatever go is installed would compile the library. Use exactly the
# toolchain go.mod names (Go downloads it if needed).
GOTOOLCHAIN=$(sed -n 's/^toolchain //p' "$ROOT/golib/go.mod")
[ -n "$GOTOOLCHAIN" ] || die "golib/go.mod has no toolchain line"
export GOTOOLCHAIN

# One build at a time: two runs would delete each other's folder.
LOCK="$BUILD_DIR.lock"
mkdir "$LOCK" 2>/dev/null || die "Another build is using $BUILD_DIR (or one was stopped: remove $LOCK)"
trap 'rm -rf "$LOCK"' EXIT

rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR/bin"
cp -R "$ROOT/golib" "$BUILD_DIR/golib"
cd "$BUILD_DIR/golib"

# gomobile and gobind at the version go.mod pins, in a folder of their own
# that comes first on PATH. `gomobile init` is not run: it reinstalls gobind
# at @latest, and binding for Android doesn't need it.
GOBIN="$BUILD_DIR/bin" go install tool
export PATH="$BUILD_DIR/bin:$PATH"

# Encryption for 32-bit ARM, much faster than Go's own there.
"$ROOT/scripts/speed-up-crypto.sh" . "$BUILD_DIR/crypto"
go mod edit -replace "golang.org/x/crypto=$BUILD_DIR/crypto"

# Only the ABIs the app ships (abiFilters in android/app/build.gradle.kts),
# plus x86_64 with --emulator.
# --build-id=none: Go asks the linker for a build ID only if a test link
# for the host (not Android) accepts the flag, which it does on Linux and not
# on macOS. A build ID computed by the linker would also cover the .comment
# section removed below, so the library has none on any host. -buildid=
# leaves out Go's own build ID, which hashes in the C compiler's version
# text, and that differs between the macOS and Linux NDKs.
gomobile bind -target="$targets" -androidapi 29 -trimpath -tags boringssl \
  -ldflags="-s -w -buildid= -extldflags=-Wl,--build-id=none" \
  -o "$BUILD_DIR/gomobile.aar" ./wgprobe ./tvroute ./phonesend

# The NDK links its own prebuilt crtbegin_so.o into the library, and the
# macOS and Linux NDKs ship it with different compiler descriptions in its
# .comment section, which nothing at run time reads. So .comment is removed
# from each library, and the .aar written again with the same entries in the
# same order, fixed dates and no compression, so no zlib version can change
# its bytes.
case "$(uname -s)" in
  Darwin) ndk_host=darwin-x86_64 ;;
  Linux) ndk_host=linux-x86_64 ;;
  *) die "No NDK host folder known for $(uname -s)" ;;
esac
mkdir "$BUILD_DIR/aar"
unzip -q "$BUILD_DIR/gomobile.aar" 'jni/*' -d "$BUILD_DIR/aar"
for so in "$BUILD_DIR"/aar/jni/*/libgojni.so; do
  "$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$ndk_host/bin/llvm-objcopy" --remove-section=.comment "$so"
done
python3 -I - "$BUILD_DIR/gomobile.aar" "$BUILD_DIR/golib.aar" "$BUILD_DIR/aar" <<'PY'
import sys, zipfile
src, dst, jni_dir = sys.argv[1:]
with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, "w", zipfile.ZIP_STORED) as zout:
    for entry in zin.infolist():
        if entry.filename.startswith("jni/"):
            with open(f"{jni_dir}/{entry.filename}", "rb") as f:
                data = f.read()
        else:
            data = zin.read(entry)
        zout.writestr(zipfile.ZipInfo(entry.filename, date_time=(1980, 1, 1, 0, 0, 0)), data)
PY

# The folders gomobile recorded must be the fixed ones. On macOS /tmp is a
# link to /private/tmp, and the recorded name depends on how the shell
# reached it.
unzip -p "$BUILD_DIR/golib.aar" jni/arm64-v8a/libgojni.so > "$BUILD_DIR/libgojni.so"
recorded=$(go version -m "$BUILD_DIR/libgojni.so" | sed -n 's/^[[:space:]]*=>[[:space:]]*\([^[:space:]]*\).*/\1/p' | sort | tr '\n' ' ')
[ "$recorded" = "$BUILD_DIR/crypto $BUILD_DIR/golib " ] ||
  die "golib.aar records the build folders as '$recorded', not $BUILD_DIR/crypto and $BUILD_DIR/golib"

# Nothing would fail if the fast encryption were left out, so look for it.
"$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$ndk_host/bin/llvm-readelf" --dynamic "$BUILD_DIR/aar/jni/armeabi-v7a/libgojni.so" > "$BUILD_DIR/needs.txt"
grep -q 'e_chacha20poly1305.cc' "$BUILD_DIR/aar/jni/armeabi-v7a/libgojni.so" || die "The 32-bit library lacks BoringSSL's encryption"
if grep -q 'libc++' "$BUILD_DIR/needs.txt"; then
  die "The 32-bit library needs a C++ library the app doesn't have"
fi

mkdir -p "$ROOT/android/app/libs"
cp "$BUILD_DIR/golib.aar" "$ROOT/android/app/libs/golib.aar"
cd "$ROOT"
rm -rf "$BUILD_DIR"
# Hashes to compare with a build made elsewhere, and the javac that made
# the Java classes, as the JDK's patch release isn't pinned.
echo "$javac_version"
shasum -a 256 android/app/libs/golib.aar
for abi in arm64-v8a armeabi-v7a; do
  echo "$(unzip -p android/app/libs/golib.aar "jni/$abi/libgojni.so" | shasum -a 256 | cut -d' ' -f1)  jni/$abi/libgojni.so"
done
