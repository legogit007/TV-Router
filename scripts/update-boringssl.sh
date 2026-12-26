#!/usr/bin/env bash
# Fetches the BoringSSL files the app compiles, unchanged, at the commit named
# in golib/internal/boringssl/release.txt, from Google's repository. To move to a
# newer release, edit release.txt (its tag and commit) and run this. CI runs it too
# and fails if any file here differs from Google's.
set -euo pipefail

limit=180 # seconds for the whole download, every try included
tries=5

cd "$(dirname "${BASH_SOURCE[0]}")/../golib/internal/boringssl"
read -r tag commit < release.txt
[[ $commit =~ ^[0-9a-f]{40}$ ]] || { echo "release.txt has no commit" >&2; exit 1; }
echo "BoringSSL $tag ($commit)"

files="$PWD/files.txt"
tmp="$(mktemp -d)"
new="$tmp/boringssl"
job=
stop_download() {
  [ -z "$job" ] || kill -KILL -- "-$job" 2>/dev/null || true
  [ -z "$job" ] || wait "$job" 2>/dev/null || true
  job=
}
trap 'stop_download; rm -rf "$tmp"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Asks for the tag by name, because GitHub also serves commits of other people's
# forks from Google's address. Git checks what arrives against the commit's own
# hashes. Only the listed files are downloaded, all together: a request for each is
# more likely to be refused when many share an address, as CI runners do.
fetch() {
  rm -rf "$new" &&
    # No template, whose hooks could change files. Google's repository uses SHA-1.
    git init -q --template= --object-format=sha1 "$new" &&
    mkdir -p "$new/.git/info" &&
    # Google's bytes as they are, whatever line endings or filters are configured.
    echo '* -text -ident -filter -working-tree-encoding' > "$new/.git/info/attributes" &&
    git -C "$new" -c http.lowSpeedLimit=1 -c http.lowSpeedTime=30 fetch -q --depth=1 \
      --filter=blob:none https://github.com/google/boringssl "refs/tags/$tag" &&
    sed 's|^|/|' "$files" | git -C "$new" sparse-checkout set --no-cone --stdin &&
    git -C "$new" -c http.lowSpeedLimit=1 -c http.lowSpeedTime=30 checkout -q FETCH_HEAD
}

download() {
  local try pause=5
  for ((try = 1; ; try++)); do
    fetch && return
    ((try < tries)) || { echo "BoringSSL could not be downloaded in $tries tries" >&2; return 1; }
    echo "Try $try of $tries failed, trying again in $pause seconds" >&2
    sleep "$pause"
    pause=$((pause * 2))
  done
}

# In a process group of its own, so that everything git starts can be stopped too.
export GIT_TERMINAL_PROMPT=0
SECONDS=0
set -m
download < /dev/null &
job=$!
set +m
while kill -0 "$job" 2>/dev/null; do
  if ((SECONDS >= limit)); then
    echo "BoringSSL did not arrive within $limit seconds, giving up" >&2
    exit 1
  fi
  sleep 0.2
done
wait "$job" || { job=; exit 1; }
job=

tagged="$(git -C "$new" rev-parse HEAD)"
[ "$tagged" = "$commit" ] || { echo "Google's tag $tag is commit '$tagged'" >&2; exit 1; }
while read -r file || [ -n "$file" ]; do
  [ -s "$new/$file" ] || { echo "$file did not arrive" >&2; exit 1; }
  # A hook in the user's own git settings can change a file after git has checked it.
  google="$(git -C "$new" rev-parse "HEAD:$file")"
  [ "$(git -C "$new" hash-object --no-filters -- "$file")" = "$google" ] ||
    { echo "$file is not Google's" >&2; exit 1; }
done < files.txt
# Swapped in only once everything has arrived, so a file dropped from files.txt goes too.
rm -rf "$new/.git" src
mkdir src
cp -R "$new"/. src/
