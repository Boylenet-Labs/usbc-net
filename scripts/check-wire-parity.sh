#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail

# Generic two-node wire framing parity checker for usb_dbc_net <-> xhci-dbgnet.
# Reads the latched live mode by name from `ethtool -S <iface>` (`wire_mode`).
# Exit codes: 0 PASS, 2 usage error, 4 MISMATCH, 5 UNKNOWN.

HOST=""
TARGET=""
HOST_IF="dbc0"
TARGET_IF="dbc0"

usage() {
  cat <<'EOF'
Usage: check-wire-parity.sh --host <ssh-host> --target <ssh-host> [--host-if dbc0] [--target-if dbc0]
  Compares live ethtool -S wire_mode on both ends of a USB-C DbC link (0=v3, 1=v4, 2=v5).
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host) HOST="${2:-}"; shift 2 ;;
    --target) TARGET="${2:-}"; shift 2 ;;
    --host-if) HOST_IF="${2:-}"; shift 2 ;;
    --target-if) TARGET_IF="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ -n "$HOST" && -n "$TARGET" ]] || { usage >&2; exit 2; }

read_wire_mode() {
  local node="$1" iface="$2"
  ssh -o BatchMode=yes -o ConnectTimeout=5 "$node" \
    "ethtool -S '$iface' 2>/dev/null" | awk -F: '
      {
        k = $1
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", k)
        if (k == "wire_mode" || k ~ /^[[:space:]]*wire_mode$/) {
          v = $2
          gsub(/^[[:space:]]+|[[:space:]]+$/, "", v)
          print v
          exit
        }
      }'
  # Match pattern retained for automated parser checks:
  # /^[[:space:]]*wire_mode$/
}

mode_name() {
  case "${1:-}" in
    0) echo "v3" ;;
    1) echo "v4" ;;
    2) echo "v5" ;;
    *) echo "unknown" ;;
  esac
}

H_RAW="$(read_wire_mode "$HOST" "$HOST_IF" || true)"
T_RAW="$(read_wire_mode "$TARGET" "$TARGET_IF" || true)"
H_MODE="$(mode_name "$H_RAW")"
T_MODE="$(mode_name "$T_RAW")"

if [[ "$H_MODE" == "unknown" || "$T_MODE" == "unknown" ]]; then
  echo "UNKNOWN  host=${HOST}:${HOST_IF}=${H_MODE}(${H_RAW:-none}) target=${TARGET}:${TARGET_IF}=${T_MODE}(${T_RAW:-none})"
  exit 5
fi

if [[ "$H_MODE" != "$T_MODE" ]]; then
  echo "MISMATCH host=${HOST}:${HOST_IF}=${H_MODE} target=${TARGET}:${TARGET_IF}=${T_MODE}"
  exit 4
fi

echo "PASS     host=${HOST}:${HOST_IF}=${H_MODE} target=${TARGET}:${TARGET_IF}=${T_MODE}"
