#!/usr/bin/env bash
# Checks the store listing F-Droid reads (fastlane/metadata/android/en-US)
# against F-Droid's limits, and that its TV screenshots are still the
# screenshot tests' reference images, so the listing shows the app as it is.
#
#   scripts/check-fastlane.sh               the listing (CI)
#   scripts/check-fastlane.sh <versionCode> also that release's changelog
#                                           (scripts/release.sh)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIR="$ROOT/fastlane/metadata/android/en-US"
REF="$ROOT/android/app/src/screenshotTestDefaultDebug/reference/io/github/legogit007/tvrouter/ui/ScreenPreviewsKt"
# tvScreenshots/<n>.png is a copy of this preview's reference image.
SHOTS=(RoutingOn AppDetail Countries PrivacyCheck SendFromPhone UpdateAvailable)

failed=0
fail() { echo "$*" >&2; failed=1; }

# Length in characters, not bytes: the descriptions use curly quotes.
chars() { python3 -I -c 'import sys; print(len(open(sys.argv[1], encoding="utf-8").read().rstrip("\n")))' "$1"; }

# file, the most characters it may have
check_text() {
  local f="$DIR/$1" n
  # A file of only spaces and newlines says nothing, so it counts as empty.
  grep -qs '[^[:space:]]' "$f" || { fail "Missing or empty: ${f#"$ROOT"/}"; return; }
  n=$(chars "$f")
  [ "$n" -le "$2" ] || fail "${f#"$ROOT"/} has $n characters; F-Droid allows $2."
}

check_text title.txt 50
check_text short_description.txt 79
check_text full_description.txt 4000
if [ -s "$DIR/short_description.txt" ] && [[ $(<"$DIR/short_description.txt") == *. ]]; then
  fail "short_description.txt ends with a full stop; F-Droid asks for none."
fi

for f in images/icon.png images/tvBanner.png; do
  [ -s "$DIR/$f" ] || fail "Missing: fastlane/metadata/android/en-US/$f"
done

for i in "${!SHOTS[@]}"; do
  shot="$DIR/images/tvScreenshots/$((i + 1)).png"
  refs=("$REF/${SHOTS[$i]}_"*.png)
  if [ "${#refs[@]}" -ne 1 ] || [ ! -f "${refs[0]}" ]; then
    fail "Expected one reference image for the ${SHOTS[$i]} preview in ${REF#"$ROOT"/}"
  elif ! cmp -s "$shot" "${refs[0]}"; then
    fail "tvScreenshots/$((i + 1)).png isn't the ${SHOTS[$i]} reference image. Copy it again: cp \"${refs[0]#"$ROOT"/}\" ${shot#"$ROOT"/}"
  fi
done

if [ $# -gt 0 ]; then
  [[ $1 =~ ^[0-9]+$ ]] || { echo "usage: $0 [versionCode]" >&2; exit 2; }
  check_text "changelogs/$1.txt" 500
fi

exit "$failed"
