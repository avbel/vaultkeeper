#!/usr/bin/env bash
# Submits a file to Apple's notary service and waits for the verdict: scripts/notarize.sh <file>
#
# notarytool can hang far past its own --timeout (it did in the 2026-12-18 and 2026-12-22 releases,
# until the job limit killed it), so every call here runs under a hard limit: a stuck upload is
# sent again and a stuck status check is asked again.
#
# Environment: NOTARY_KEY_FILE (the .p8 key), NOTARY_KEY_ID, NOTARY_ISSUER.
set -euo pipefail

FILE=$1
UPLOAD_LIMIT=180
UPLOAD_TRIES=3
STATUS_LIMIT=60
STATUS_PAUSE=10
VERDICT_LIMIT=1200

AUTH=(--key "$NOTARY_KEY_FILE" --key-id "$NOTARY_KEY_ID" --issuer "$NOTARY_ISSUER")
REPLY_JSON=$(mktemp)
trap 'rm -f "$REPLY_JSON"' EXIT

# macOS has no timeout(1). Kills the whole process group, so nothing is left behind xcrun.
limited() {
  perl -e '
    my $limit = shift;
    my $pid = fork() // die "fork: $!\n";
    if (!$pid) { setpgrp(0, 0); exec @ARGV or die "exec $ARGV[0]: $!\n"; }
    $SIG{ALRM} = sub { print STDERR "no answer after ${limit}s: killed\n"; kill "-KILL", $pid; };
    alarm $limit;
    waitpid $pid, 0;
    exit($? & 127 ? 124 : $? >> 8);
  ' "$@"
}

field() { plutil -extract "$1" raw "$REPLY_JSON" 2>/dev/null || true; }

ID=""
for ((try = 1; try <= UPLOAD_TRIES; try++)); do
  if limited "$UPLOAD_LIMIT" xcrun notarytool submit "$FILE" "${AUTH[@]}" --output-format json >"$REPLY_JSON"; then
    ID=$(field id)
  fi
  [ -z "$ID" ] || break
  echo "upload try $try of $UPLOAD_TRIES failed" >&2
done
if [ -z "$ID" ]; then
  echo "::error::could not submit $FILE for notarization"
  exit 1
fi
echo "submission $ID"

DEADLINE=$((SECONDS + VERDICT_LIMIT))
STATUS=""
while [ "$SECONDS" -lt "$DEADLINE" ]; do
  if limited "$STATUS_LIMIT" xcrun notarytool info "$ID" "${AUTH[@]}" --output-format json >"$REPLY_JSON"; then
    STATUS=$(field status)
  fi
  case "$STATUS" in
    Accepted)
      echo "notarization accepted"
      exit 0
      ;;
    Invalid | Rejected)
      limited "$STATUS_LIMIT" xcrun notarytool log "$ID" "${AUTH[@]}" || true
      break
      ;;
  esac
  sleep "$STATUS_PAUSE"
done
echo "::error::notarization ended with status \"$STATUS\" (submission $ID)"
exit 1
