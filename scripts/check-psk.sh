#!/usr/bin/env bash
# check-psk.sh - is the key in a file the one your sensor holds?
#
# Usage:  ./scripts/check-psk.sh [KEYFILE [SENSOR_VALUE]]
#   KEYFILE       32 raw bytes (default: /etc/goodix.psk)
#   SENSOR_VALUE  the 64 hex characters goodix-probe.py prints as "Key slot"
#                 (default: the latest "Device PSK" line in fprintd's log)
#
# Nothing is sent to the sensor and no handshake is started, so checking a wrong
# key cannot wedge it. Prints SAME or DIFFERENT, never the key.
#
# Exit status: 0 same, 1 different, 2 could not check.

set -Eeuo pipefail
trap 'exit 2' ERR

# The sensor reports the SHA-256 of the key in the form Goodix's Windows driver
# stores it:
#   IV (16) | AES-128-CBC of key + padding (48) | HMAC-SHA256 of that (32)
# The IV and the AES/HMAC key are the same on every machine.
IV=ec35ae3abb45ed3f12c4751f1e5c2cc0
KEY=b7e7f234c4e98b9eef95bfe665bacad2b80a0a33ed2dde8a98be21f02942ad7f

keyfile=${1:-/etc/goodix.psk}
reported=${2:-}

die() { echo "$*" >&2; exit 2; }
as_root() { if [[ $EUID -eq 0 ]]; then "$@"; else sudo "$@"; fi; }

command -v openssl >/dev/null || die "openssl not found."
[[ -e $keyfile ]] || die "No key file at $keyfile"

size=$(stat -L -c %s -- "$keyfile")
if [[ $size != 32 ]]; then
  message="$keyfile is $size bytes; it must be exactly 32 raw bytes."
  if [[ $size == 64 || $size == 65 ]]; then
    message+=" It looks like hex text: convert it with  xxd -r -p hex.txt > psk.bin"
  fi
  die "$message"
fi

if [[ -z $reported ]]; then
  reported=$(as_root journalctl -u fprintd -o cat --no-pager |
    { grep -o 'Device PSK: 0x[0-9a-f]\{64\}' || true; } | tail -n1 | sed 's/.*0x//')
  [[ -n $reported ]] || die "No sensor value in fprintd's log (it needs debug logging, see the README).
Read it with scripts/goodix-probe.py instead and pass it as the second argument."
fi
reported=${reported,,}
reported=${reported#0x}
[[ $reported =~ ^[0-9a-f]{64}$ ]] || die "The sensor value must be 64 hex characters."

# The encrypted form of the key can be turned back into the key, so it only ever
# goes into a private temporary folder that is removed straight away.
expected=$(
  umask 077
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  if [[ -r $keyfile ]]; then cat -- "$keyfile"; else sudo cat -- "$keyfile"; fi |
    openssl enc -aes-128-cbc -K "${KEY:0:32}" -iv "$IV" > "$tmp/enc"
  openssl dgst -sha256 -mac HMAC -macopt "hexkey:$KEY" -binary "$tmp/enc" > "$tmp/tag"
  { printf "$(sed 's/../\\x&/g' <<<"$IV")"; cat "$tmp/enc" "$tmp/tag"; } | sha256sum | cut -d' ' -f1
)

if [[ $expected == "$reported" ]]; then
  echo "SAME: $keyfile holds the sensor's key."
else
  echo "DIFFERENT: $keyfile does not hold the sensor's key. Don't try to connect with it."
  exit 1
fi
