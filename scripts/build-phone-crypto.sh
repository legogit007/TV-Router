#!/usr/bin/env bash
# Builds golib/phonesend/phonecrypto.min.js, the Send-from-phone page's crypto,
# from golib/phonesend/crypto/entry.js and the pinned noble packages. The
# output is committed and CI rebuilds it and checks for a diff, so the same
# package-lock.json must give the same bytes on every machine.
#
#   npm ci && npm run build:crypto
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Run from the repository root with relative paths so no machine's folder
# names end up in the bundle. --legal-comments=eof keeps noble's licence
# comments, which MIT requires to travel with the code.
exec node_modules/.bin/esbuild golib/phonesend/crypto/entry.js \
  --bundle --minify --format=iife --target=es2020 --platform=browser \
  --legal-comments=eof --charset=utf8 \
  --outfile=golib/phonesend/phonecrypto.min.js
