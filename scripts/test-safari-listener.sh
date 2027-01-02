#!/usr/bin/env bash
# Checks that the Safari extension tells the daemon from another program behind the same socket
# (packaging/macos/safari/ListenerCheck.swift), with real signed processes.
set -euo pipefail

cd "$(dirname "$0")/.."
WORK=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$WORK"' EXIT
SOURCES=packaging/macos/safari

xcrun swiftc -swift-version 5 -target arm64-apple-macos13.0 -module-name ListenerTest \
  "$SOURCES"/{FrameSocket,ListenerCheck,AppLauncher}.swift "$SOURCES/tests/main.swift" \
  -o "$WORK/client"

# <name> <codesign options>: the same program under another signature.
variant() {
  local name=$1
  shift
  cp "$WORK/client" "$WORK/$name"
  codesign --force --sign - --identifier "test.$name" "$@" "$WORK/$name" 2>/dev/null
}
cdhash() {
  codesign --display --verbose=3 "$WORK/$1" 2>&1 | sed -n 's/^CDHash=//p'
}
# <expected answer> <listening program> <program whose cdhash is expected>
expect() {
  local socket="$WORK/$2-$3.sock" answer
  "$WORK/$2" serve "$socket" &
  for _ in $(seq 50); do
    [ -S "$socket" ] && break
    sleep 0.1
  done
  answer=$("$WORK/client" check "$socket" "$(cdhash "$3")")
  if [ "$answer" != "$1" ]; then
    sw_vers --productVersion >&2
    csrutil status >&2 || true
    codesign --display --verbose=3 "$WORK/$2" 2>&1 | grep -E "^CDHash|^CodeDirectory" >&2
    echo "$2 listening, $3 expected: got $answer, want $1" >&2
    exit 1
  fi
}

variant daemon --options runtime
variant impostor --options runtime
variant unhardened
expect daemon daemon daemon
expect stranger impostor daemon
# Its cdhash is the expected one, but code could be injected into it.
expect stranger unhardened unhardened
# How the extension notices that an update replaced it.
cp "$WORK/impostor" "$WORK/updated"
[ "$("$WORK/client" cdhash "$WORK/updated")" = "$(cdhash impostor)" ]
mv -f "$WORK/daemon" "$WORK/updated"
[ "$("$WORK/client" cdhash "$WORK/updated")" != "$(cdhash impostor)" ]
echo "the listener check tells the daemon from other programs"
