#!/usr/bin/env bash
# Copies the golang.org/x/crypto that golib/go.mod pins, with one small file
# changed so that its ChaCha20-Poly1305 can be sped up from outside
# (golib/internal/boringssl/README.md). The build points go.mod at the copy.
#
#   scripts/speed-up-crypto.sh <golib folder> <folder to create>
#
# If an update changed that file, this fails: compare the two, then put the new
# hash here.
set -euo pipefail

golib="$(cd "$1" && pwd)"
copy="$2"
upstream_sha256=0ff7a84348991f03aa8c9a74472b112036cb8149218aa284ed034c2ea011afc6
version="$(cd "$golib" && go list -m golang.org/x/crypto | cut -d' ' -f2)"
# Downloads it if needed and checks it against go.sum.
from="$(cd "$golib" && go mod download -json "golang.org/x/crypto@$version" | sed -n 's/^[[:space:]]*"Dir": "\(.*\)",*$/\1/p')"
file=chacha20poly1305/chacha20poly1305_noasm.go
found="$(shasum -a 256 "$from/$file" | cut -d' ' -f1)"
[ "$found" = "$upstream_sha256" ] || { echo "$from/$file has changed upstream ($found): see $0" >&2; exit 1; }
mkdir "$copy"
cp -R "$from"/. "$copy/"
chmod -R u+w "$copy"
cp "$golib/internal/boringssl/chacha20poly1305_noasm.go.txt" "$copy/$file"
