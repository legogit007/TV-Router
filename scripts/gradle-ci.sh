#!/usr/bin/env bash
# Runs ./gradlew for CI, and runs it again after a pause when it failed only
# because a dependency download was refused or timed out.
#
#   scripts/gradle-ci.sh <gradle arguments>   (from the android folder)
#
# Why: Maven Central answers busy shared addresses, such as GitHub's hosted
# runners, with HTTP 429 for a short time (central.sonatype.org/faq/429-error).
# Gradle then stops using that repository for the rest of the build. A new
# Gradle run a minute later usually gets through. Sonatype asks clients not to
# retry hard, so this waits 60 s and then 180 s, and gives up after that.
# Any other failure, such as a test or a compile error, is not retried.
set -uo pipefail

log="$(mktemp)"
trap 'rm -f "$log"' EXIT

# Lines Gradle prints when a download failed on the network, not in the build.
# A refused plugin download shows only as "could not resolve plugin artifact",
# with no status code. A plugin version that really doesn't exist prints the
# same line, so that mistake costs two retries before it fails.
network_error="Received status code (408|429|5[0-9][0-9]) from server|Could not (GET|HEAD) '|(Read|Connect) timed out|Connection reset|could not resolve plugin artifact"

# A plugin that can't be resolved names no host and no error, even with
# --info: a repository that errors (unknown host, 5xx, or a failure after
# Gradle's own retries) is dropped for the build and Gradle doesn't go on to
# the next one, so any of the three plugin repositories gives the same line.
# Only --debug says which request failed and how. So the attempts after a
# download failure run with --debug, show only the lines a normal run shows,
# and print the failed requests if they fail too.
debug=false

# --stacktrace: without it, a failure in one of the Android plugin's packaging
# threads can end the build with no reason in the log, because Gradle leaves
# out a cause whose message was lost between threads. A failure that happens
# once can't be looked at again, so every run has it. --debug doesn't include
# it.
for wait in 60 180 0; do
  if $debug; then
    ./gradlew "$@" --stacktrace --debug > "$log" 2>&1
    status=$?
    sed -nE 's/^[^ ]+ \[(QUIET|LIFECYCLE|WARN|ERROR)\] \[[^]]*\] ?//p' "$log"
  else
    ./gradlew "$@" --stacktrace 2>&1 | tee "$log"
    status=${PIPESTATUS[0]}
  fi
  [ "$status" -eq 0 ] && exit 0
  if $debug; then
    echo "::group::Failed downloads (from --debug)"
    grep -E "Could not (GET|HEAD) '|Received status code|Caused by: (java\.net|javax\.net|org\.apache\.http)|isabl(ed|ing) repository" "$log" |
      sed -E 's/^[^ ]+ \[[A-Z]+\] \[[^]]*\] //' | sort | uniq -c
    echo "::endgroup::"
  fi
  if [ "$wait" -eq 0 ] || ! grep -Eq "$network_error" "$log"; then
    exit "$status"
  fi
  echo "::warning::Gradle could not download a dependency (see the log above). Trying again in ${wait} s, with --debug to record which request fails."
  debug=true
  sleep "$wait"
done
