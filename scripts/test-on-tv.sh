#!/usr/bin/env bash
# Maintainer check of an installed TV Router release, over adb. Read-only: it
# opens the app, ends the screensaver and reads the screen, nothing else.
# Run after scripts/sign-and-install.sh. The reference figures it prints were
# measured on a Google TV Streamer; other TVs will differ.
#
#   scripts/test-on-tv.sh before   # update check, routing, start time, memory
#   scripts/test-on-tv.sh after    # blocked counts (after you've played each routed app)
#
# Results of "after" go to tv-test-<date>/ in the project folder (ignored by git).
set -uo pipefail
# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
OUT="$ROOT/tv-test-$(date +%Y%m%d-%H%M)"
ok() { printf '  \033[32m✔\033[0m %s\n' "$*"; }
bad() { printf '  \033[31m✘\033[0m %s\n' "$*"; }

case "${1:-before}" in
before | after) ;;
*) echo "usage: $0 before|after" >&2; exit 1 ;;
esac
pick_tv

# True when the screen can be read. The screensaver (Dreaming: screen on,
# TV Router hidden behind it) is ended with a wake key, as the remote would;
# a TV that is off (Asleep) is left off.
awake() {
  local w
  w=$("$ADB" shell dumpsys power | sed -n 's/.*mWakefulness=\([A-Za-z]*\).*/\1/p' | head -1)
  if [ "$w" = Dreaming ]; then
    "$ADB" shell input keyevent KEYCODE_WAKEUP; sleep 2
    w=$("$ADB" shell dumpsys power | sed -n 's/.*mWakefulness=\([A-Za-z]*\).*/\1/p' | head -1)
  fi
  [ "$w" = Awake ]
}

screen_text() { # all visible text on the TV screen, one item per line
  "$ADB" shell uiautomator dump /sdcard/tvr-ui.xml >/dev/null 2>&1
  "$ADB" shell cat /sdcard/tvr-ui.xml 2>/dev/null | tr '>' '\n' | sed -n 's/.*text="\([^"]*\)".*/\1/p' | grep -v '^$'
  "$ADB" shell rm -f /sdcard/tvr-ui.xml
}

# The apps routed right now, read from Android (the VPN network's app list)
# rather than from TV Router's screen, which only shows the rows in view.
# Only the current TV profile; one package name per line.
routed_apps() {
  local user uids
  user=$("$ADB" shell am get-current-user | tr -d '\r')
  uids=$("$ADB" shell dumpsys connectivity | grep -A3 "ni{VPN CONNECTED" | grep -oE "Uids: <[^>]*>" | head -1 |
    grep -oE "[0-9]+-[0-9]+" | awk -F- -v u="$user" '$1 == $2 && int($1 / 100000) == u {print $1}')
  [ -z "$uids" ] && return
  "$ADB" shell pm list packages -U --user "$user" | tr -d '\r' |
    awk -v list=" ${uids//$'\n'/ } " '{split($2, a, ":"); if (index(list, " " a[2] " ")) {sub("package:", "", $1); print $1}}' | sort
}

memory() { # "<total> MB PSS (<graphics> MB of it graphics)"
  "$ADB" shell dumpsys meminfo "$P" | awk '
    /Graphics:/ && !g {g = $2} /TOTAL PSS:/ && !t {t = $3}
    END {if (t) printf "%d MB PSS (%d MB of it graphics)", t / 1024, g / 1024}'
}

case "${1:-before}" in
before)
  echo "1. Installed version"
  info=$("$ADB" shell dumpsys package "$P")
  v=$(echo "$info" | sed -n 's/.*versionName=\([^ ]*\).*/\1/p' | head -1)
  first=$(echo "$info" | sed -n 's/.*firstInstallTime=\(.*\)/\1/p' | head -1)
  last=$(echo "$info" | sed -n 's/.*lastUpdateTime=\(.*\)/\1/p' | head -1)
  if [ -n "$v" ]; then ok "version $v"; else bad "version not readable"; fi
  if [ "$first" != "$last" ]; then ok "updated in place (first install $first, updated $last): configs kept"
  else bad "first install = last update ($first): this was a FRESH install, configs were lost"; fi

  echo "2. Routing came back by itself"
  sleep 3
  if grep -q RouterVpnService <<<"$("$ADB" shell dumpsys activity services "$P")"; then ok "VPN service running"
  else bad "VPN service not running (open TV Router and turn routing on)"; fi
  if grep -q "ni{VPN CONNECTED" <<<"$("$ADB" shell dumpsys connectivity)"; then ok "VPN network up (tun0)"; else bad "no VPN network connected"; fi
  # With POST_NOTIFICATIONS granted, Android keeps a record of the Routing
  # notification.
  if awk -v p="pkg=$P " '/NotificationRecord/ && index($0, p) {f = 1} END {exit !f}' <<<"$("$ADB" shell dumpsys notification --noredact)"; then
    ok "Routing notification shown"
  elif grep -q "POST_NOTIFICATIONS: granted=true" <<<"$("$ADB" shell dumpsys package "$P")"; then
    bad "notifications allowed, but no Routing notification posted"
  else
    bad "Routing notification not shown: notifications not allowed (Settings › Apps › TV Router › Notifications)"
  fi
  apps=$(routed_apps)
  if [ -n "$apps" ]; then ok "routed apps: ${apps//$'\n'/ }"; else bad "no routed apps found on the VPN network"; fi

  # Comparable only right after an update, before the screen first opens;
  # once it has been open, the app keeps more memory and starts warm.
  echo "3. Memory (routing on)"
  m=$(memory)
  if [ -n "$m" ]; then ok "memory $m (reference: about 59 MB on a Google TV Streamer)"; else echo "  ? memory not readable"; fi

  echo "4. Start of the screen"
  "$ADB" shell input keyevent KEYCODE_HOME; sleep 2
  w=$("$ADB" shell am start -W -n "$P/.MainActivity" 2>/dev/null | tr -d '\r')
  t=$(echo "$w" | sed -n 's/TotalTime: *\([0-9]*\)/\1/p')
  kind=$(echo "$w" | sed -n 's/LaunchState: *//p' | tr '[:upper:]' '[:lower:]')
  if [ -n "$t" ]; then ok "${kind:-?} start ${t} ms (reference: about 650 ms cold start on a Google TV Streamer)"; else echo "  ? start time not reported"; fi
  sleep 3
  echo "5. Text on the first screen"
  if awake; then
    s=$(screen_text | grep -iE "routing|your apps|countries")
    if [ -n "$s" ]; then while IFS= read -r line; do echo "     $line"; done <<<"$s"; else bad "screen not readable"; fi
  else
    bad "TV is asleep, so the screen can't be read: turn the TV on and run $0 before again"
  fi
  echo
  echo "Now on the TV: play something for ~2 minutes in each routed app:"
  for a in $apps; do echo "  $a"; done
  echo "Then run:  $0 after"
  ;;
after)
  if ! awake; then bad "TV is asleep: turn it on and run $0 after again"; exit 1; fi
  mkdir -p "$OUT"
  apps=$(routed_apps)
  echo "Routed apps (from Android): ${apps//$'\n'/ }"
  "$ADB" shell am start -n "$P/.MainActivity" >/dev/null 2>&1; sleep 4
  echo "Blocked counts on the TV Router screen (none unless the Routing pane or an app's pane was left open):"
  screen_text | tee "$OUT/screen.txt" | grep -E "[0-9,]+ (ads? (and|or) trackers? )?blocked" | sed 's/^/  /'
  "$ADB" exec-out screencap -p > "$OUT/screen.png"
  m=$(memory)
  # With the screen open at 4K, graphics alone add ~40 MB; not comparable with "before".
  [ -n "$m" ] && echo "  memory now $m, screen open"
  # Only TV Router's own processes (main and :guard), by its UID; Android's
  # own messages that merely name the package aren't app errors. Also left
  # out: the TV's graphics driver lacks a buffer mode Android's renderer
  # asks about and logs it once per window ("Unable to match the desired
  # swap behavior"), which is harmless.
  uid=$("$ADB" shell pm list packages -U "$P" | tr -d '\r' | sed -n "s/^package:$P uid://p" | head -1)
  "$ADB" logcat -d --uid="$uid" TVRouter:W '*:E' 2>/dev/null | grep -v "^--------- beginning" |
    grep -v "OpenGLRenderer: Unable to match the desired swap behavior" | tail -5 > "$OUT/errors.txt"
  if [ -s "$OUT/errors.txt" ]; then bad "errors in the log:"; cat "$OUT/errors.txt"; else ok "no errors from TV Router in the log"; fi
  "$ADB" logcat -b crash -d 2>/dev/null | grep -i "$P" | tail -5 > "$OUT/crashes.txt"
  if [ -s "$OUT/crashes.txt" ]; then bad "crashes in the log:"; cat "$OUT/crashes.txt"; else ok "no crashes"; fi
  echo "Saved screen text and screenshot in $OUT"
  ;;
*) echo "usage: $0 before|after"; exit 1 ;;
esac
