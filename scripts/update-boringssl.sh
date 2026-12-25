#!/usr/bin/env bash
# Fetches the BoringSSL files the app compiles, unchanged, at the commit named
# in golib/internal/boringssl/release.txt, from Google's repository. To move to a
# newer release, edit release.txt (its tag and commit) and run this. CI runs it too
# and fails if any file here differs from Google's.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../golib/internal/boringssl"
read -r tag commit < release.txt
[[ $commit =~ ^[0-9a-f]{40}$ ]] || { echo "release.txt has no commit" >&2; exit 1; }
echo "BoringSSL $tag ($commit)"
# GitHub also serves commits of other people's forks under this address, so the
# commit must be the one Google's tag names.
tagged="$(git -c http.lowSpeedLimit=1 -c http.lowSpeedTime=30 ls-remote https://github.com/google/boringssl "refs/tags/$tag^{}" | cut -f1)"
[ "$tagged" = "$commit" ] || { echo "Google's tag $tag is commit '$tagged'" >&2; exit 1; }

new="$(mktemp -d)"
trap 'rm -rf "$new"' EXIT
while read -r file; do
  printf 'url = "https://raw.githubusercontent.com/google/boringssl/%s/%s"\noutput = "%s/%s"\n' \
    "$commit" "$file" "$new" "$file"
done < files.txt > "$new.urls"
# A server that is down can ask for a long wait before the next try. Past the
# limit curl gives up, and can then report success, so the files are counted.
curl --fail --silent --show-error --proto '=https' --connect-timeout 15 --max-time 60 \
  --retry 5 --retry-max-time 180 --remove-on-error --create-dirs --parallel --config "$new.urls"
rm -f "$new.urls"
while read -r file; do
  [ -s "$new/$file" ] || { echo "$file did not arrive" >&2; exit 1; }
done < files.txt
# Swapped in only once everything has arrived, so a file dropped from files.txt goes too.
rm -rf src
mkdir src
cp -R "$new"/. src/
