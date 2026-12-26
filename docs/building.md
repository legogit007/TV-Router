# Building TV Router

TV Router has two parts: a Go library (`golib/`) that does the routing, bound to
Android with gomobile, and the Android TV app (`android/`). These steps build
both, run the checks CI runs, then sign and install the app on a TV.

## Toolchain

| Tool | Version |
|---|---|
| Go | exactly the `toolchain` in `golib/go.mod`; `scripts/build-golib.sh` sets `GOTOOLCHAIN` to it, and Go downloads it if needed |
| JDK | JDK 21 in `JAVA_HOME`: Eclipse Temurin 21 on macOS and in CI, Debian's OpenJDK 21 on F-Droid's build server. gomobile compiles the library's Java classes with its `javac`. Gradle runs on any JDK 21, as set in `android/gradle/gradle-daemon-jvm.properties`, preferring Temurin; with no JDK 21 installed it downloads Temurin 21 into `~/.gradle/jdks` |
| Android SDK packages | `platform-tools`, `platforms;android-37.1`, `build-tools;36.0.0`, `ndk;30.0.16248370` |
| gomobile and gobind | `scripts/build-golib.sh` installs them at the version `golib/go.mod` pins (its `tool` entries). Don't run `gomobile init`: it replaces gobind with the newest release |
| Gradle | the wrapper in `android/` (version and checksum pinned) |

The environment, with Android Studio's default paths on macOS (adjust for your
system):

```bash
export JAVA_HOME="$(ls -d ~/.gradle/jdks/eclipse_adoptium-21-*/jdk-21*/Contents/Home | tail -1)"
export ANDROID_HOME="$HOME/Library/Android/sdk"
export PATH="$JAVA_HOME/bin:$PATH:$ANDROID_HOME/platform-tools:$(go env GOPATH)/bin"
```

That `JAVA_HOME` is the Temurin 21 Gradle downloads on its first run; any
JDK 21 works.

Gradle downloads that JDK from the URLs stored in
`android/gradle/gradle-daemon-jvm.properties`, so the build needs no toolchain
resolver plugin. Writing new URLs with `./gradlew updateDaemonJvm` does: add
`id("org.gradle.toolchains.foojay-resolver-convention")` to the `plugins`
block of `android/settings.gradle.kts` for that one run, and don't commit it.
F-Droid's source scanner refuses to build a project that applies it.

## 1. Checks

The same checks run in CI on every pull request.

```bash
cd golib && go vet ./... && go test -race -count=1 ./... && golangci-lint run
```

The phone page's crypto bundle (`golib/phonesend/phonecrypto.min.js`) is built
from `golib/phonesend/crypto/`: `npm ci && npm run build:crypto`. It is
reproducible, and CI fails if the committed file differs from a fresh build.

```bash
cd golib && go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
```

CI also records test coverage (a per-package table in the job summary, and
`coverage.out` as the `go-coverage` artifact). To see it locally:

```bash
cd golib && go test -race -count=1 -coverprofile=coverage.out ./... && go tool cover -func=coverage.out
```

Benchmarks cover the per-packet and per-connection paths (`filter`,
`tvroute`). CI runs each once so they keep working; it doesn't compare
speeds. To compare a change, run them 10 times before and after on an idle
machine and compare with [benchstat](https://pkg.go.dev/golang.org/x/perf/cmd/benchstat):

```bash
cd golib && go test -run='^$' -bench=. -benchmem -count=10 ./filter ./tvroute > old.txt
```

Then make the change and run the same into `new.txt`:

```bash
cd golib && go test -run='^$' -bench=. -benchmem -count=10 ./filter ./tvroute > new.txt && go run golang.org/x/perf/cmd/benchstat@v0.0.0-20261209194708-331cfee220ce old.txt new.txt
```

Fuzz the parsers that read untrusted input (configs, proxy links and answers, DNS and the
phone upload) before a release. All sixteen fuzz targets also run for 5 minutes each every
week in the [Fuzz workflow](../.github/workflows/fuzz.yml), which can be
started by hand from the Actions tab:

```bash
cd golib && go test -run=NONE -fuzz=FuzzParseAndRewrite -fuzztime=180s ./tvroute && go test -run=NONE -fuzz=FuzzDirectExit -fuzztime=180s ./tvroute && go test -run=NONE -fuzz='^FuzzParse$' -fuzztime=180s ./internal/wgconf && go test -run=NONE -fuzz=FuzzReadForm -fuzztime=180s ./phonesend
```

## 2. Build the Go library

```bash
scripts/build-golib.sh
```

It writes `android/app/libs/golib.aar` (a build output, ignored by git) with
`gomobile bind`, the same way CI does, so the same commit gives the same bytes
on any machine. `-trimpath` and `-ldflags="-s -w"` keep file paths and debug
information out. gomobile still records the folder it builds the module in
([golang/go#73097](https://github.com/golang/go/issues/73097)), so the script
always builds in `/tmp/tvrouter-build` and checks the recorded folder.

## 3. Build the app

```bash
cd android && ./gradlew assembleRelease lintDebug lintRelease testDebugUnitTest testDebugScreenshotTestDefaultTestSuite
```

The last task renders every screen preview (`app/src/screenshotTest`) and
compares it with its reference image in `app/src/screenshotTestDefaultDebug/reference`,
on the JVM with no TV or emulator
([Compose Preview Screenshot Testing with test suites](https://developer.android.com/studio/preview/compose-screenshot-testing-with-testsuites),
experimental). The references are rendered on Linux, as in CI: images rendered
on macOS differ by about 1%, which fails the check. So the check passes locally
only on Linux.

When you change how a screen looks on purpose, push your branch and record new
references with the [Screenshot references workflow](../.github/workflows/screenshot-references.yml)
(Actions tab, Run workflow, pick your branch), which renders them on Linux and
checks them:

```bash
gh workflow run screenshot-references.yml --ref "$(git branch --show-current)"
```

Its run summary shows the command that replaces the references with the new
images (`gh run download <run id> -n screenshot-references`). Look at every
changed image before committing it. On Linux you can also record them locally
with `cd android && ./gradlew updateDebugScreenshotTestDefaultTestSuite`.

Gradle checks every downloaded dependency against
`android/gradle/verification-metadata.xml` and the Gradle download against
`distributionSha256Sum` in `gradle-wrapper.properties`. A mismatch fails the
build. Don't regenerate the file to make the error go away; find out why the
checksum changed. After deliberately changing a dependency, regenerate it and
review the diff:

```bash
cd android && ./gradlew --write-verification-metadata sha256 assembleDebug assembleRelease lintDebug lintRelease testDebugUnitTest updateDebugScreenshotTestDefaultTestSuite :app:cyclonedxDirectBom
```

On macOS that also rewrites the screenshot references; put them back with
`git checkout -- android/app/src/screenshotTestDefaultDebug/reference`.

Gradle records only what it reads on your machine. To start the file over
(Gradle's "Cleaning up the verification file"), regenerate with an empty
`GRADLE_USER_HOME`, as CI starts, or BOM and parent POM files are left out.
Every component listed counts: OSV-Scanner (Scorecard's Vulnerabilities check)
reads each one as a dependency, even an old version Gradle only fetched the
metadata of, so a stale or unconstrained entry shows up as a vulnerability.
`aapt2` is downloaded per operating system, so a fresh file has only your
system's jar: add the `-linux.jar` (CI) and `-windows.jar` checksums from
Google Maven by hand.

`./gradlew assembleDebug -Pe2e` builds a debug copy with its own application
id (`….e2e`), so it installs next to a release build for testing.

### On-device tests

`app/src/androidTest` drives the screen with D-pad keys as a remote would
(initial focus, entering a pane, Back, choosing a country), checks what
TalkBack and large text depend on (headings, headers that take focus while a
screen reader is on, labelled controls, every row reachable at the largest
text size), runs the Accessibility Test Framework's checks on every pane
([Accessibility testing in Compose](https://developer.android.com/develop/ui/compose/accessibility/testing)),
and opens the real app with the Go library loaded. `ReinstallTest` turns
routing on and installs an app again (`testapp`, an empty app packed into the
test APK), to check that it stays in the VPN. It runs on emulators only,
because on a TV it would take the VPN from the installed app. CI runs them on an Android
TV emulator (API 36, x86_64). The accessibility framework's checks run only on
Android 14 (API 34) and later and are skipped below that.

On an Android TV emulator or a TV over adb, with `-Pe2e` so the test copy
never replaces an installed release:

```bash
cd android && ./gradlew -Pe2e connectedDebugAndroidTest
```

Gradle runs the tests on every device adb lists. With a TV and an emulator
both connected, pick one with `ANDROID_SERIAL` (for example
`ANDROID_SERIAL=emulator-5554`). An x86_64 emulator, as on an Intel machine or
in CI, needs the Go library's x86_64 copy, which no release carries:

```bash
scripts/build-golib.sh --emulator
```

```bash
cd android && ./gradlew -Pe2e -PemulatorAbi connectedDebugAndroidTest
```

Build the library again without `--emulator` before a release build.

### Baseline Profile

The release app ships a Baseline Profile
(`app/src/release/generated/baselineProfiles`): the code TV Router runs at
start-up and while you move through the panes, which Android compiles ahead of
time when the app is installed
([Baseline Profiles](https://developer.android.com/topic/performance/baselineprofiles/overview)).
Regenerate it on the TV after a change to start-up or the main screen, and
measure start-up with and without it. Both run on the TV connected over adb
(Android 13 or later needs no root) and install a separate test copy, so
always pass `-Pe2e`; the `baselineprofile` module refuses to run on a device
without it.

```bash
cd android
./gradlew -Pe2e :app:generateReleaseBaselineProfile
./gradlew -Pe2e :baselineprofile:connectedBenchmarkReleaseAndroidTest
adb uninstall io.github.legogit007.tvrouter.e2e
```

The benchmark reports cold start-up time (`timeToInitialDisplayMs`) with no
ahead-of-time compilation and with the profile, 10 runs each.

### Release checks

- Lint reports no errors.
- The release build contains no verbose, debug or info logging (prints `0`):

  ```bash
  d=$(mktemp -d) && unzip -qo android/app/build/outputs/apk/release/app-release-unsigned.apk 'classes*.dex' -d "$d" && for f in "$d"/classes*.dex; do "$ANDROID_HOME/build-tools/36.0.0/dexdump" -d "$f"; done | grep -cE 'Landroid/util/Log;\.(v|d|i):'; rm -rf "$d"
  ```

- The APK contains no local paths or user names (no output means clean):

  ```bash
  d=$(mktemp -d) && unzip -qo android/app/build/outputs/apk/release/app-release-unsigned.apk -d "$d" && grep -rlaiE "$(whoami)|/Users/|/home/|/opt/homebrew" "$d"; rm -rf "$d"
  ```

- `aapt2 dump badging` shows no `application-debuggable`.
- The only exported components are the launcher activity, `RouterVpnService`
  (guarded by `BIND_VPN_SERVICE`), `BootReceiver`, `ImportProvider` (shell or
  root only), `AdJumpService` (a notification listener, guarded by
  `BIND_NOTIFICATION_LISTENER_SERVICE`) and androidx's `ProfileInstallReceiver`
  (guarded by `android.permission.DUMP`).
- `versionCode` and `versionName` in `android/app/build.gradle.kts` are raised.
- `scripts/check-fastlane.sh <versionCode>` passes: the store listing F-Droid
  reads (`fastlane/metadata/android/en-US`) is within F-Droid's limits, the
  release has its notes in `changelogs/<versionCode>.txt` (at most 500
  characters), and each TV screenshot is still its screenshot test's
  reference image. When a reference changes on purpose, copy it again as the
  check says. CI runs the check without a versionCode.

## 4. Sign

Release builds are left unsigned, so no signing details live in the
repository. Create a key once, keep it outside the project, and back it up: an
update signed with a different key won't install over the old one, and
uninstalling deletes the stored configs.

```bash
mkdir -p ~/.tvrouter && chmod 700 ~/.tvrouter && keytool -genkeypair -v -keystore ~/.tvrouter/release.jks -alias tvrouter -keyalg RSA -keysize 4096 -validity 9125
```

`scripts/sign-and-install.sh` signs the APK, installs it on the connected TV
and compiles it with its baseline profile. apksigner asks for the keystore
password; it's never stored. The keystore path, alias and output can be
changed with `TVROUTER_KEYSTORE`, `TVROUTER_KEY_ALIAS` and
`TVROUTER_SIGNED_APK`. To sign by hand:

```bash
"$ANDROID_HOME/build-tools/36.0.0/apksigner" sign --alignment-preserved --ks ~/.tvrouter/release.jks --ks-key-alias tvrouter --out ~/.tvrouter/tvrouter-release.apk android/app/build/outputs/apk/release/app-release-unsigned.apk
```

`--alignment-preserved` keeps every file in the APK exactly as built. Without
it, apksigner (build-tools 35 and later) re-pads the uncompressed files, and
the signed APK no longer matches anyone else's build of the same commit apart
from the signature (see [Reproducible builds](#9-reproducible-builds)).

```bash
"$ANDROID_HOME/build-tools/36.0.0/apksigner" verify --print-certs ~/.tvrouter/tvrouter-release.apk
```

```bash
"$ANDROID_HOME/build-tools/36.0.0/zipalign" -c -P 16 -v 4 ~/.tvrouter/tvrouter-release.apk | tail -1
```

A build you sign yourself has a different signature from an official release,
so it installs alongside or instead of one, never as an update to it.

## 5. Install and import configs

```bash
adb install -r ~/.tvrouter/tvrouter-release.apk
```

Besides Send from phone ([how it works](send-from-phone.md)), configs can be
pushed over adb. Name the file after the country code; the app validates and
encrypts it, and nothing is written to the TV in plain text:

```bash
adb shell 'content write --uri content://io.github.legogit007.tvrouter.import/IN' < IN.conf
```

Spare configs for a country already imported (up to four), and removing all of
a country's spares:

```bash
adb shell 'content write --uri content://io.github.legogit007.tvrouter.import/spare/IN' < IN-2.conf
```

```bash
adb shell content delete --uri content://io.github.legogit007.tvrouter.import/spare/IN
```

Delete the `.conf` files from your computer afterwards.

## 6. Signed blocklist updates

The blocklists ship inside the APK. A signed bundle replaces them without a new
APK. It's signed with a key you keep (`listsign keygen`) and checked on the TV
against `android/app/src/main/assets/blocklists/update-key.pub`, so a fork
needs its own key and public key.

Every list has its own version (the `# Version:` line at its top). The TV takes
a bundle only if at least one list in it is newer than the one in use and none
is older, and rejects it unchanged if a signature or hash is wrong or a list is
suspiciously small.

HaGeZi's current lists plus TV Router's own:

```bash
cd golib && go run ./cmd/listsign build -key ~/.tvrouter/lists.key -fetch -out ~/.tvrouter/lists.tvrl
```

Only TV Router's own lists, after editing one in
`android/app/src/main/assets/blocklists/` and raising its `# Version:` line:

```bash
cd golib && go run ./cmd/listsign build -key ~/.tvrouter/lists.key -own-only -out ~/.tvrouter/lists.tvrl
```

Send it to the TV:

```bash
adb shell 'content write --uri content://io.github.legogit007.tvrouter.import/lists' < ~/.tvrouter/lists.tvrl
```

The TV shows whether the update was used, and Diagnostics › How it works shows
each list's version.

To publish TV Router's own lists for every TV, build the bundle with `-own-only`
as above and commit it as `lists.tvrl` on the repository's `lists` branch, alone
in the top folder. *Update lists now* and the daily check fetch it from there.
While the branch doesn't exist, they find nothing newer.

## 7. Check on the TV

`scripts/test-on-tv.sh before` checks the install, routing, start time and
memory over adb. After playing each routed app for a while,
`scripts/test-on-tv.sh after` reads the blocked counts and the log. Both only
read.

- Countries lists the imported countries, and each app shows its country.
- Diagnostics › Routing status shows a handshake for each country and
  `dropped 0`.
- Changing an app's country while it plays keeps the VPN up, and the app's exit
  IP moves to the new country.
- After a power cycle, routing comes back on by itself.
- Send from phone: the page opens on the phone without a certificate warning;
  the TV asks before importing, with focus on Don't import; leaving the screen
  closes the port.

## 8. Publish a release

Releases go on GitHub Releases: a `vX.Y.Z` tag on `main` and these files:

| File | What it is |
|---|---|
| `tv-router-X.Y.Z.apk` | the APK to install, signed with the release key |
| `tv-router.apk` | the same signed APK under a fixed name, so `releases/latest/download/tv-router.apk` is always the newest release (the Downloader code in the README points there) |
| `tv-router-X.Y.Z-unsigned.apk` | the same APK without the signature, built by GitHub Actions |
| `tv-router-X.Y.Z.cdx.json` | its SBOM (CycloneDX): the Maven libraries and Go modules in the APK |
| `tv-router-X.Y.Z.provenance.sigstore.json` | GitHub's signed SLSA build provenance for the unsigned APK and the SBOM |
| `tv-router-X.Y.Z.sbom.sigstore.json` | GitHub's signed attestation binding the SBOM to the unsigned APK |
| `SHA256SUMS` | the SHA-256 of each file above |

The notes are that version's section of `CHANGELOG.md`, plus the APK's
SHA-256, the signing certificate's SHA-256, the commit, and the commands in
[Verify a release](#verify-a-release).

The [Release build workflow](../.github/workflows/release.yml) builds the
unsigned APK on a GitHub-hosted runner and attests it with
[`actions/attest`](https://github.com/actions/attest). It never signs or
publishes. The APK is signed on your Mac only after your own build of the
same commit has matched it byte for byte, so the key never goes to GitHub.

1. Bump `versionCode` and `versionName` in `android/app/build.gradle.kts`, and
   move the changes under `[Unreleased]` in `CHANGELOG.md` to a new
   `## [X.Y.Z] - YYYY-MM-DD` section with its link at the bottom. Add
   `fastlane/metadata/android/en-US/changelogs/<versionCode>.txt`, a short
   form of those notes (at most 500 characters) that F-Droid shows.
2. Merge that to `main` and pull.
3. Run the script:

```bash
scripts/release.sh
```

It checks that `main` matches GitHub, then:

- starts the Release build workflow on `main` (or reuses a successful run for
  this commit), and builds the same commit on your Mac meanwhile, with
  Temurin 21 (`JAVA_HOME`, or the one Gradle downloaded);
- downloads the workflow's unsigned APK, SBOM and attestation bundles and
  checks them with `gh attestation verify`: signed by this repository's
  `release.yml`, for this commit on `main`, on a GitHub-hosted runner, both
  from GitHub's attestation store and from the bundle files;
- stops unless the workflow's APK and yours have the same SHA-256;
- signs it with `--alignment-preserved` (apksigner asks for the keystore
  password) and checks for one non-debug signer, the same certificate as the
  previous release, and 16 KB alignment;
- asks before it tags and uploads a draft, and again before it publishes.

`scripts/release.sh --dry-run` does all of that on the current branch (pushed
and clean) and stops before signing; nothing is signed, tagged or uploaded.
To run only the workflow, on any branch:

```bash
gh workflow run release.yml --ref "$(git branch --show-current)"
```

Turn on release immutability once, in the repository's Settings › Releases
(**Enable release immutability**). It applies to releases published after that:
their tag can't be moved or deleted and their files can't be changed. Only the
title and notes can be edited, so a mistake means a new version. GitHub also
attests each immutable release's files, which `gh release verify-asset`
checks.

The latest release is always at
`https://github.com/legogit007/tv-router/releases/latest`.

### Verify a release

Anyone can check a release with the [GitHub CLI](https://cli.github.com),
`apksigner` (Android SDK build-tools) and
[apksigcopier](https://github.com/obfusk/apksigcopier). Download the release's
files, then:

1. The files are the release's own, unchanged since it was published:

   ```bash
   gh release verify-asset vX.Y.Z tv-router-X.Y.Z.apk -R legogit007/tv-router
   ```

   ```bash
   shasum -a 256 --ignore-missing -c SHA256SUMS
   ```

2. GitHub Actions built the unsigned APK from the release's commit with the
   release workflow (SLSA Build Level 2 provenance). Take the commit from the
   release notes, or `git rev-parse vX.Y.Z^{commit}` in a clone:

   ```bash
   gh attestation verify tv-router-X.Y.Z-unsigned.apk --repo legogit007/TV-Router --signer-workflow legogit007/TV-Router/.github/workflows/release.yml --source-ref refs/heads/main --source-digest COMMIT --deny-self-hosted-runners
   ```

   The SBOM is the one attested for that APK:

   ```bash
   gh attestation verify tv-router-X.Y.Z-unsigned.apk --repo legogit007/TV-Router --signer-workflow legogit007/TV-Router/.github/workflows/release.yml --predicate-type https://cyclonedx.org/bom --format json --jq '.[].verificationResult.statement.predicate.components | length'
   ```

   The workflow name must match the repository's name as it was spelled when
   the release was built: `legogit007/TV-Router` from 0.22.0 on, and
   `legogit007/tv-router` for 0.21.1 and earlier.

   Without network access to GitHub, add `--bundle tv-router-X.Y.Z.provenance.sigstore.json`
   (or the `.sbom.` bundle with `--predicate-type https://cyclonedx.org/bom`).

3. The signed APK is the attested APK plus the release signature, and
   nothing else:

   ```bash
   apksigcopier compare tv-router-X.Y.Z.apk --unsigned tv-router-X.Y.Z-unsigned.apk
   ```

4. It's signed with the release key, whose certificate SHA-256 is in the
   [README](../README.md#install):

   ```bash
   apksigner verify --print-certs tv-router-X.Y.Z.apk
   ```

The attestation covers the unsigned APK because the signature is made after
it, on the maintainer's Mac. Step 3 closes that gap. To check the source
itself, build the commit yourself (section 9) and compare your APK with
`tv-router-X.Y.Z-unsigned.apk`; they are byte-identical.

Why Build Level 2 and not 3: SLSA Build L3 needs a build platform that keeps
builds from influencing each other and the signing key away from the build
steps. GitHub reaches it with a reusable workflow that other repositories
share. Here that workflow would live in the same repository, edited by the
same maintainer, so it would add no isolation. Instead, the build job gets no
signing token: only the separate attest job, which runs no project code, can
get a Sigstore certificate. The release build uses no cache that something
else could have written, except Gradle's downloaded dependencies, which Gradle
checks against `verification-metadata.xml`. And every release is rebuilt
independently on the maintainer's Mac and must match, which catches tampering
during the build that provenance alone can't.

## 9. Reproducible builds

Two builds of the same commit give a byte-identical
`app-release-unsigned.apk`, whatever folder or machine they run in, as long as
the toolchain is the one in [Toolchain](#toolchain). The Reproducible release
APK job in CI builds every pull request twice, in different folders, and fails
if the APKs differ. This is what lets anyone, F-Droid included
([Reproducible Builds](https://f-droid.org/docs/Reproducible_Builds/)),
check that a release APK was built from the published source.

To reproduce a release, check out its tag in a clean clone and build it:

```bash
git clone https://github.com/legogit007/tv-router.git && cd tv-router && git checkout vX.Y.Z
```

```bash
scripts/build-golib.sh && (cd android && ./gradlew assembleRelease)
```

Your build should be byte-identical to the release's
`tv-router-X.Y.Z-unsigned.apk`:

```bash
shasum -a 256 android/app/build/outputs/apk/release/app-release-unsigned.apk tv-router-X.Y.Z-unsigned.apk
```

Then check that the release APK is your build plus its signature, with
[apksigcopier](https://github.com/obfusk/apksigcopier) (it copies the
release's signature onto your build and verifies the result):

```bash
apksigcopier compare tv-router-X.Y.Z.apk --unsigned android/app/build/outputs/apk/release/app-release-unsigned.apk
```

What keeps the build reproducible, and must stay that way:

- The Go library is built only with `scripts/build-golib.sh`: the toolchain
  pinned in `golib/go.mod`, gomobile and gobind pinned in `go.mod`, the fixed
  build folder, NDK 30.0.16248370 and a JDK 21 `javac`. Some things
  differ between the macOS and Linux NDKs, and the script evens them out: it
  leaves out the linker's build ID (`--build-id=none`), which Go otherwise
  asks for only on Linux and which would cover the bytes that differ, leaves
  out Go's own build ID (`-buildid=`), which hashes in the C
  compiler's version, and removes the `.comment` section, where the NDK's
  prebuilt start-up object records which compiler built it. A Mac and Linux
  give the same library.
- Only the JDK's major version (21) is pinned, not its vendor. Temurin
  21.0.13+2 (CI) and 21.0.13.1+2 (Mac) gave the same APK, and so did Temurin
  21.0.13.1+2 and Debian's OpenJDK 21.0.13.1+2, which F-Droid's build server
  uses. `scripts/build-golib.sh` prints its `javac` version, so if two builds
  stop matching after a new JDK 21 release, compare those first.
- The release is built from a clean checkout of the tagged commit. The APK
  doesn't name the commit: AGP looks for git in `android/`, the Gradle root,
  finds none (git's folder is one level up) and writes
  `NO_SUPPORTED_VCS_FOUND` into `META-INF/version-control-info.textproto`,
  the same on every machine.
- Release APKs are signed with `--alignment-preserved` (section 4).
- `scripts/release.sh` refuses to sign unless the Release build workflow's
  APK and the Mac's are identical, so every release is checked this way
  before it is published.
- If the CI job fails, download its `unreproducible-apks` artifact and compare
  the two APKs with [diffoscope](https://diffoscope.org) to find the file that
  differs, then fix why it differs.

### F-Droid

F-Droid builds each release itself and publishes TV Router's own signed APK
only if its build is byte-identical to the release's
([Reproducible Builds](https://f-droid.org/docs/Reproducible_Builds/)). The
[F-Droid build workflow](../.github/workflows/fdroid.yml) checks this on every
pull request and push to `main`:

- It builds the change with Temurin 21, as the Release build workflow does.
- It builds the same commit with fdroidserver in F-Droid's build-server image
  (`registry.gitlab.com/fdroid/fdroidserver:buildserver-trixie`, Debian with
  its OpenJDK 21), from the recipe in
  [`.github/fdroid/io.github.legogit007.tvrouter.yml`](../.github/fdroid/io.github.legogit007.tvrouter.yml).
  First `fdroid rewritemeta` and `fdroid lint` must leave the recipe as it
  is and report nothing, and F-Droid's source scanner must pass.
- Both builds read their libraries from the CI android job's cache and
  download only what it lacks, so they rarely depend on Maven Central, which
  refuses downloads when it's busy.
- It fails if the two APKs differ, and prints each entry's CRC-32.

For a change, the image, fdroidserver and fdroiddata (for its config) are
pinned in the workflow; bump them on purpose. To run it on a branch:

```bash
gh workflow run fdroid.yml --ref "$(git branch --show-current)"
```

Each week, and on demand for a tag, it checks the latest release the way
F-Droid will build it later: in F-Droid's current image with fdroidserver's
`master`, downloading every library. fdroidserver clones the tag, builds it
and compares the result with the published APK (the recipe's `Binaries`), and
the published APK's signature must copy onto the build (`apksigcopier
compare`). Releases made before this setup (their Gradle files pin Temurin)
get only the signature check. To check a release by hand:

```bash
gh workflow run fdroid.yml -f tag=v0.21.1
```

To submit a release to F-Droid, the recipe goes into a fork of
[fdroiddata](https://gitlab.com/fdroid/fdroiddata) as
`metadata/io.github.legogit007.tvrouter.yml`, with the release's version,
version code and full commit hash in `Builds`.
