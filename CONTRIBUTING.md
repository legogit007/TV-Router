# Contributing to TV Router

Thanks for helping. TV Router is maintained by one person, so the process is
short and favours small, well-tested changes.

## Issues

- **Bug:** use the *Bug report* form. Include the version, your device and what
  Diagnostics › Log shows. Remove anything private first (keys, server addresses,
  your home IP).
- **A site or app broken by blocking:** use the *Blocked site* form.
- **Feature idea:** open an issue first and explain the problem it solves.
- **Security problem:** don't open an issue. See [SECURITY.md](SECURITY.md).

## Pull requests

1. **Open an issue first** for anything bigger than a typo, so we can agree on
   the approach before you spend time on it. Unannounced large PRs may be closed.
2. Branch from `main`, one change per branch (`fix/dns-timeout`, `feat/spare-order`).
3. Keep the existing style: comments say *why*, and cite the Android or Go
   documentation they rely on.
4. **Add tests with new behaviour.** New functionality comes with automated
   tests that would fail without it, and so do bug fixes wherever practical: Go tests in `golib/`
   (`*_test.go`, plus a fuzz target for anything that parses untrusted input)
   or JVM unit tests in `android/app/src/test/`. If something can only be
   checked on a TV, say so in the PR and describe the manual check.
5. Run the checks below and say in the PR what you tested, and on which device.
6. Don't add libraries, trackers, analytics or network calls without discussing
   them first. TV Router makes no network calls of its own except those the
   user turns on (see [PRIVACY.md](PRIVACY.md)).

## Checks

```bash
# Go library: tests with the race detector and coverage, vet, lint
cd golib && go test -race -coverprofile=coverage.out ./... && go vet ./... && golangci-lint run

# Phone page (JS/CSS): ESLint and Prettier
npm ci && npm run check
# After changing golib/phonesend/crypto/: npm run build:crypto (CI fails if the bundle differs)

# Android app: unit tests and lint (needs android/app/libs/golib.aar, see docs/building.md)
cd android && ./gradlew testDebugUnitTest lintDebug lintRelease
# Kotlin style (rules in android/.editorconfig)
ktlint "android/app/src/**/*.kt"

# Shell scripts
shellcheck -x scripts/*.sh
```

## Licence of contributions

TV Router is licensed under the [GNU GPL v3.0 only](LICENSE). By submitting a
contribution you agree that it is licensed under the same licence, and that you
have the right to submit it. The project name and logo aren't part of that
licence: see [TRADEMARKS.md](TRADEMARKS.md).

## Code of conduct

Everyone taking part is expected to follow the [code of conduct](CODE_OF_CONDUCT.md).
