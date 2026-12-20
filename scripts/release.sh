#!/usr/bin/env bash
# Publishes a GitHub Release of the current version. GitHub Actions builds the
# unsigned release APK and attests it; this script checks that attestation,
# builds the same commit here, and signs only if both APKs are byte-identical.
# Then it tags main, uploads everything to a draft release and publishes the
# draft once you've looked at it.
#
#   scripts/release.sh             make the release
#   scripts/release.sh --dry-run   every check and both builds, on the current
#                                  branch, then stop before signing
#
# Before running it:
#   1. versionCode and versionName are bumped in android/app/build.gradle.kts,
#      and CHANGELOG.md has a "## [X.Y.Z] - date" section for that version.
#   2. That commit is on main and pushed, and your checkout is clean.
#   3. The toolchain in docs/building.md is installed. The script builds the
#      APK itself.
#
# The steps:
#   1. The Release build workflow (.github/workflows/release.yml) builds
#      this commit on a GitHub-hosted runner, with SLSA build provenance and
#      an SBOM attestation. A successful run for this commit is reused.
#   2. Meanwhile this Mac builds the same commit.
#   3. `gh attestation verify` checks that the workflow's APK and SBOM were
#      attested by that workflow, in this repository, for this commit and
#      branch, on a GitHub-hosted runner.
#   4. The two APKs must have the same SHA-256, or nothing is signed.
#   5. apksigner signs it with your key, which never leaves this Mac.
#   6. The tag is pushed, and `gh release create --verify-tag` makes a draft
#      with the signed APK, the attested unsigned APK, the SBOM, both
#      attestation bundles and SHA256SUMS. The draft is published only after
#      that, as GitHub recommends when release immutability is on. Nothing is
#      published without your "y".
#
# apksigner asks for the keystore password (typing shows nothing); it's never
# stored. TVROUTER_KEYSTORE and TVROUTER_KEY_ALIAS work as in
# sign-and-install.sh.
set -euo pipefail

DRY_RUN=0
case "${1:-}" in
  "") ;;
  --dry-run) DRY_RUN=1 ;;
  *) echo "Usage: scripts/release.sh [--dry-run]" >&2; exit 2 ;;
esac

# gomobile compiles the Go library's Java classes with this JDK's javac. The
# Release build workflow uses Temurin 21, and the Mac builds with the same
# JDK so a difference between the two APKs points at the build, not the JDK.
# Use JAVA_HOME if it is Temurin 21, otherwise the Temurin 21 Gradle
# downloads (docs/building.md, Toolchain).
is_temurin21() {
  grep -q '^IMPLEMENTOR="Eclipse Adoptium"' "$1/release" 2>/dev/null &&
    grep -q '^JAVA_VERSION="21\.' "$1/release"
}
if [ -z "${JAVA_HOME:-}" ] || ! is_temurin21 "$JAVA_HOME"; then
  JAVA_HOME=$(find "$HOME/.gradle/jdks" -maxdepth 4 -type d -path '*/eclipse_adoptium-21-*/jdk-21*/Contents/Home' 2>/dev/null | sort | tail -1)
fi
if [ -z "$JAVA_HOME" ] || ! is_temurin21 "$JAVA_HOME"; then
  echo "Needs Temurin 21: set JAVA_HOME to it (docs/building.md, Toolchain)." >&2
  exit 1
fi
export JAVA_HOME

# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
cd "$ROOT"

# The attestation must come from this repository's own release workflow.
WORKFLOW=.github/workflows/release.yml

KEYSTORE="${TVROUTER_KEYSTORE:-$HOME/.tvrouter/release.jks}"
ALIAS="${TVROUTER_KEY_ALIAS:-tvrouter}"
UNSIGNED="$ROOT/android/app/build/outputs/apk/release/app-release-unsigned.apk"

die() { echo "$*" >&2; exit 1; }
ask() { read -r -p "$1 [y/N] " a; [ "$a" = y ] || [ "$a" = Y ]; }

command -v gh >/dev/null || die "Needs the GitHub CLI (gh): https://cli.github.com"
gh api user --jq .login >/dev/null 2>&1 || die "gh isn't logged in. Run: gh auth login"
# GitHub writes the repository's name into the attestation as spelled when
# the release builds, and gh compares the workflow case-sensitively, so take
# the current spelling from GitHub: a rename (tv-router became TV-Router)
# can't break it.
REPO=$(gh api repos/legogit007/tv-router --jq .full_name) ||
  die "Couldn't read the repository's name from GitHub."

VERSION=$(sed -n 's/^ *versionName *= *"\([^"]*\)".*/\1/p' android/app/build.gradle.kts | head -1)
[[ $VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
  die "Couldn't read an X.Y.Z versionName from android/app/build.gradle.kts"
TAG="v$VERSION"
APK_NAME="tv-router-$VERSION.apk"
UNSIGNED_NAME="tv-router-$VERSION-unsigned.apk"
SBOM_NAME="tv-router-$VERSION.cdx.json"
LATEST_NAME="tv-router.apk"

# --- The checkout is exactly what's on GitHub --------------------------------
BRANCH=$(git rev-parse --abbrev-ref HEAD)
if [ "$DRY_RUN" = 1 ]; then
  [ "$BRANCH" != HEAD ] || die "Check out a branch first."
else
  [ "$BRANCH" = main ] || die "Switch to main first."
fi
[ -z "$(git status --porcelain)" ] || die "The checkout has uncommitted changes."
git fetch --quiet origin "$BRANCH" --tags
[ "$(git rev-parse HEAD)" = "$(git rev-parse "origin/$BRANCH")" ] ||
  die "$BRANCH differs from origin/$BRANCH. Push or pull first."
COMMIT=$(git rev-parse HEAD)
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  [ "$DRY_RUN" = 1 ] || die "Tag $TAG already exists. Bump versionName for a new release."
  echo "Tag $TAG already exists (fine for a dry run)."
fi

# --- The changelog has this version, and its text becomes the notes ----------
NOTES_BODY=$(awk -v v="$VERSION" '
  $0 ~ "^## \\[" v "\\]" { on = 1; next }
  on && /^## / { exit }
  on { print }' CHANGELOG.md)
[ -n "$(printf '%s' "$NOTES_BODY" | tr -d '[:space:]')" ] ||
  die "CHANGELOG.md has no \"## [$VERSION]\" section."

# --- F-Droid's store listing, with this version's changelog -------------------
VERSION_CODE=$(sed -n 's/^ *versionCode *= *\([0-9]*\).*/\1/p' android/app/build.gradle.kts | head -1)
[ -n "$VERSION_CODE" ] || die "Couldn't read versionCode from android/app/build.gradle.kts"
scripts/check-fastlane.sh "$VERSION_CODE" ||
  die "Fix the store listing above (fastlane/metadata/android/en-US/changelogs/$VERSION_CODE.txt is this release's notes in F-Droid, at most 500 characters)."
[ "$DRY_RUN" = 1 ] || [ -f "$KEYSTORE" ] || die "No keystore at $KEYSTORE (docs/building.md, section 4)."

OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
mkdir "$OUT/ci" "$OUT/attestations"

# --- 1. The workflow's build of this commit -----------------------------------
# Any run of the workflow for this commit will do: its attestation is
# checked below whatever started it.
find_run() {
  gh run list -R "$REPO" --workflow release.yml --branch "$BRANCH" --commit "$COMMIT" \
    "$@" --json databaseId --jq '.[0].databaseId // empty'
}
# A run's files are kept for 30 days; an older run can't be used.
has_files() {
  [ "$(gh api "repos/$REPO/actions/runs/$1/artifacts" \
    --jq '[.artifacts[] | select(.expired | not) | .name] | (index("release-build") != null and index("attestations") != null)')" = true ]
}
RUN=$(find_run --status success)
if [ -n "$RUN" ] && ! has_files "$RUN"; then
  RUN=
fi
if [ -n "$RUN" ]; then
  echo "Using Release build run $RUN, which built $COMMIT."
else
  echo "Starting the Release build workflow on $BRANCH ($COMMIT)."
  previous=$(find_run)
  started=$(gh workflow run release.yml -R "$REPO" --ref "$BRANCH" 2>&1) || die "$started"
  RUN=$(printf '%s\n' "$started" | sed -n 's|.*/actions/runs/\([0-9][0-9]*\).*|\1|p' | head -1)
  # Older gh releases don't print the new run's URL; it is then the newest
  # run for this commit, once that is a different run from before.
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
    [ -n "$RUN" ] && break
    sleep 5
    RUN=$(find_run)
    [ "$RUN" != "$previous" ] || RUN=
  done
  [ -n "$RUN" ] || die "Couldn't find the run just started. Check the Actions tab."
  echo "Run: https://github.com/$REPO/actions/runs/$RUN"
fi

# --- 2. This Mac's build, while the workflow runs ------------------------------
echo
echo "Building $COMMIT here."
scripts/build-golib.sh
(cd android && ./gradlew clean assembleRelease)
[ -f "$UNSIGNED" ] || die "The build left no $UNSIGNED."

echo
echo "Waiting for the Release build workflow."
gh run watch "$RUN" -R "$REPO" --exit-status --compact --interval 30 >/dev/null ||
  die "The Release build run failed: https://github.com/$REPO/actions/runs/$RUN"
[ "$(gh run view "$RUN" -R "$REPO" --json headSha --jq .headSha)" = "$COMMIT" ] ||
  die "Run $RUN built a different commit than $COMMIT."
gh run download "$RUN" -R "$REPO" -n release-build -D "$OUT/ci"
gh run download "$RUN" -R "$REPO" -n attestations -D "$OUT/attestations"
CI_APK="$OUT/ci/$UNSIGNED_NAME"
SBOM="$OUT/ci/$SBOM_NAME"
PROVENANCE="$OUT/attestations/tv-router-$VERSION.provenance.sigstore.json"
SBOM_ATT="$OUT/attestations/tv-router-$VERSION.sbom.sigstore.json"
for f in "$CI_APK" "$SBOM" "$PROVENANCE" "$SBOM_ATT"; do
  [ -f "$f" ] || die "Run $RUN has no $(basename "$f")."
done

# --- 3. Its attestations -------------------------------------------------------
# Signed by this repository's release workflow, for exactly this commit on
# this branch, on a GitHub-hosted runner. Checked against GitHub's
# attestation store and again against the bundle files the release will
# carry, so those verify offline too.
verify() {
  gh attestation verify "$1" --repo "$REPO" --signer-workflow "$REPO/$WORKFLOW" \
    --source-ref "refs/heads/$BRANCH" --source-digest "$COMMIT" \
    --deny-self-hosted-runners "${@:2}" >/dev/null ||
    die "Attestation check failed: gh attestation verify $*"
}
verify "$CI_APK"
verify "$SBOM"
verify "$CI_APK" --predicate-type https://cyclonedx.org/bom
verify "$CI_APK" --bundle "$PROVENANCE"
verify "$CI_APK" --bundle "$SBOM_ATT" --predicate-type https://cyclonedx.org/bom
echo "Attestations verified: provenance of the APK and the SBOM, and the SBOM of the APK."

# --- 4. Both builds are the same APK -------------------------------------------
CI_SHA=$(shasum -a 256 "$CI_APK" | cut -d' ' -f1)
LOCAL_SHA=$(shasum -a 256 "$UNSIGNED" | cut -d' ' -f1)
echo "  workflow  $CI_SHA"
echo "  this Mac  $LOCAL_SHA"
if [ "$CI_SHA" != "$LOCAL_SHA" ]; then
  diff <(unzip -v "$CI_APK" | awk 'NR>3 {print $7, $8}') <(unzip -v "$UNSIGNED" | awk 'NR>3 {print $7, $8}') || true
  die "The APKs differ (entries whose CRC-32 differs are listed above). Nothing was signed. Compare them with diffoscope (docs/building.md, section 9)."
fi
echo "The APKs are identical."

if [ "$DRY_RUN" = 1 ]; then
  echo
  echo "Dry run: stopping before signing. Nothing was signed, tagged or uploaded."
  exit 0
fi

# --- 5. Sign, check, and hash ---------------------------------------------------
APK="$OUT/$APK_NAME"

# --alignment-preserved: without it apksigner re-pads every stored entry, so
# the signed APK is no longer the attested unsigned APK plus a signature,
# which is what apksigcopier and F-Droid's reproducible-build check compare.
"$BUILD_TOOLS/apksigner" sign --alignment-preserved --ks "$KEYSTORE" --ks-key-alias "$ALIAS" --out "$APK" "$CI_APK"
rm -f "$APK.idsig" # v4 signature file, only used by incremental adb installs

CERTS=$("$BUILD_TOOLS/apksigner" verify --print-certs "$APK")
[ "$(printf '%s\n' "$CERTS" | grep -c 'certificate SHA-256 digest')" = 1 ] ||
  die "Expected exactly one signer:"$'\n'"$CERTS"
CERT_SHA=$(printf '%s\n' "$CERTS" | sed -n 's/.*certificate SHA-256 digest: //p')
grep -q "Android Debug" <<<"$CERTS" && die "Signed with a debug key."
"$BUILD_TOOLS/zipalign" -c -P 16 4 "$APK" || die "zipalign check failed (16 KB pages)."

cp "$CI_APK" "$SBOM" "$PROVENANCE" "$SBOM_ATT" "$OUT/"
# The same signed APK under a name without the version, so
# releases/latest/download/tv-router.apk always fetches the newest one: a
# Downloader short code can't be edited, and Downloader's browser runs no
# JavaScript by default, so it needs a link that never changes and is the
# file itself.
cp "$APK" "$OUT/$LATEST_NAME"
ASSETS=("$APK_NAME" "$LATEST_NAME" "$UNSIGNED_NAME" "$SBOM_NAME" "$(basename "$PROVENANCE")" "$(basename "$SBOM_ATT")")
(cd "$OUT" && shasum -a 256 "${ASSETS[@]}" > SHA256SUMS)
APK_SHA=$(shasum -a 256 "$APK" | cut -d' ' -f1)

# The signing certificate must stay the same from release to release, or
# Android won't install the update over the old version.
# shellcheck disable=SC2016 # the backticks are literal Markdown
PREV_CERT=$(gh release view -R "$REPO" --json body --jq .body 2>/dev/null |
  sed -n 's/.*Signing certificate SHA-256: `\([0-9a-f]*\)`.*/\1/p' | head -1 || true)
if [ -n "$PREV_CERT" ] && [ "$PREV_CERT" != "$CERT_SHA" ]; then
  die "Signing certificate differs from the latest release ($PREV_CERT)."
fi

cat > "$OUT/notes.md" <<EOF
${NOTES_BODY}

### Install

Download \`$APK_NAME\` and sideload it with \`adb install $APK_NAME\` or a file
manager on the TV. Needs Android TV or Google TV on Android 10 or later.
\`$LATEST_NAME\` is the same file as \`$APK_NAME\`.

### Verify

- APK SHA-256: \`$APK_SHA\`
- Signing certificate SHA-256: \`$CERT_SHA\`
- Built from commit \`$COMMIT\`

\`\`\`bash
shasum -a 256 --ignore-missing -c SHA256SUMS
\`\`\`

\`\`\`bash
apksigner verify --print-certs $APK_NAME
\`\`\`

The certificate digest is the same for every release. If it isn't, don't
install the APK.

\`\`\`bash
gh release verify-asset $TAG $APK_NAME -R $REPO
\`\`\`

GitHub Actions built \`$UNSIGNED_NAME\` from this commit and attested it
(SLSA build provenance, and the SBOM \`$SBOM_NAME\`). \`$APK_NAME\` is that
APK plus the signature, which apksigcopier checks. See docs/building.md,
section 9, for building it yourself.

\`\`\`bash
gh attestation verify $UNSIGNED_NAME --repo $REPO --signer-workflow $REPO/$WORKFLOW --source-ref refs/heads/main --source-digest $COMMIT --deny-self-hosted-runners
\`\`\`

\`\`\`bash
apksigcopier compare $APK_NAME --unsigned $UNSIGNED_NAME
\`\`\`
EOF

echo
echo "Release $TAG from $(git rev-parse --short HEAD)"
echo "  $APK_NAME  $APK_SHA"
echo "  $UNSIGNED_NAME  $CI_SHA (attested)"
echo "  signing certificate  $CERT_SHA"
echo
ask "Tag $TAG, push the tag and upload a draft release?" || die "Stopped. Nothing was tagged or uploaded."

git tag -a "$TAG" -m "TV Router $VERSION"
git push origin "refs/tags/$TAG"
# gh runs in $OUT, which isn't a git checkout, so it must be told the repository.
if ! (cd "$OUT" && gh release create "$TAG" -R "$REPO" --verify-tag --draft \
  --title "TV Router $VERSION" --notes-file notes.md \
  "${ASSETS[@]}" SHA256SUMS); then
  # The tag is already on GitHub and release tags can't be deleted, so keep
  # the signed files: without them this version can't be released.
  trap - EXIT
  die "The upload failed after $TAG was pushed. The files are kept in $OUT.
If no draft exists yet, retry with:
  (cd $OUT && gh release create $TAG -R $REPO --verify-tag --draft --title 'TV Router $VERSION' --notes-file notes.md ${ASSETS[*]} SHA256SUMS)
If a draft exists, add the missing files with:
  (cd $OUT && gh release upload $TAG -R $REPO --clobber ${ASSETS[*]} SHA256SUMS)"
fi

echo
echo "Draft: $(gh release view "$TAG" -R "$REPO" --json url --jq .url)"
echo "Check it on GitHub (the notes and all six files), then come back."
if ask "Publish $TAG now?"; then
  gh release edit "$TAG" -R "$REPO" --draft=false
  echo "Published: $(gh release view "$TAG" -R "$REPO" --json url --jq .url)"
else
  echo "Left as a draft. Publish it later with: gh release edit $TAG -R $REPO --draft=false"
fi
