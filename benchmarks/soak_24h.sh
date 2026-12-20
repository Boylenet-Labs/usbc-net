#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail

# 24-hour stability and integrity soak harness for xhci-dbgnet / usb_dbc_net.
# Fails immediately if any integrity counter increments:
#   rx_v5_crc_err, rx_v5_short_trunc_drops, rx_superframe_errors,
#   tx_evt_short_residual, tx_evt_unmatched
# Also records rx_page_pool_recycles / rx_page_pool_slow_allocs delta per window.

IFACE="dbc0"
HOST_IP="198.51.100.1"
TARGET_IP="198.51.100.2"
TOTAL_SEC=86400
STEP_SEC=300
STREAMS=4
PORT=5201
OUT_DIR="./out/soak-$(date -u +%Y%m%dT%H%M%SZ)"
DRY_RUN=0

ZERO_COUNTERS=(
  rx_v5_crc_err
  rx_v5_short_trunc_drops
  rx_superframe_errors
  tx_evt_short_residual
  tx_evt_unmatched
)

usage() {
  cat <<'EOF'
Usage: soak_24h.sh [options]

Options:
  --iface NAME        Local USB-C DbC interface (default: dbc0)
  --host-ip IP        Local bind IPv4 (default: 198.51.100.1)
  --target-ip IP      Peer iperf3 server IPv4 (default: 198.51.100.2)
  --total-sec SEC     Total soak duration in seconds (default: 86400 = 24h)
  --step-sec SEC      Per-iteration iperf3 window in seconds (default: 300)
  --streams N         Parallel TCP streams (default: 4)
  --port PORT         iperf3 server port (default: 5201)
  --out-dir DIR       Directory for JSONL telemetry snapshots
  --dry-run           Print plan and exit 0 without generating traffic
  -h, --help          Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --iface) IFACE="${2:-}"; shift 2 ;;
    --host-ip) HOST_IP="${2:-}"; shift 2 ;;
    --target-ip) TARGET_IP="${2:-}"; shift 2 ;;
    --total-sec) TOTAL_SEC="${2:-}"; shift 2 ;;
    --step-sec) STEP_SEC="${2:-}"; shift 2 ;;
    --streams) STREAMS="${2:-}"; shift 2 ;;
    --port) PORT="${2:-}"; shift 2 ;;
    --out-dir) OUT_DIR="${2:-}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

get_stat() {
  local name="$1"
  ethtool -S "$IFACE" 2>/dev/null | awk -F: -v key="$name" '
    {
      k = $1; gsub(/^[[:space:]]+|[[:space:]]+$/, "", k)
      if (k == key) { v = $2; gsub(/^[[:space:]]+|[[:space:]]+$/, "", v); print v; exit }
    }'
}

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "DRY-RUN: soak ${TOTAL_SEC}s in ${STEP_SEC}s steps on ${IFACE} (${HOST_IP} <-> ${TARGET_IP}:${PORT}, -P ${STREAMS} --bidir)"
  echo "DRY-RUN: zero-tolerance counters: ${ZERO_COUNTERS[*]}"
  echo "DRY-RUN: output log: ${OUT_DIR}/soak.jsonl"
  exit 0
fi

command -v iperf3 >/dev/null 2>&1 || { echo "ERROR: iperf3 not found" >&2; exit 1; }
command -v ethtool >/dev/null 2>&1 || { echo "ERROR: ethtool not found" >&2; exit 1; }
mkdir -p "$OUT_DIR"

declare -A BASELINE
for c in "${ZERO_COUNTERS[@]}"; do
  BASELINE["$c"]="$(get_stat "$c" || echo 0)"
  [[ -n "${BASELINE[$c]}" ]] || BASELINE["$c"]=0
done

END_TS=$(( $(date +%s) + TOTAL_SEC ))
ITER=0
LOG="${OUT_DIR}/soak.jsonl"

while [[ "$(date +%s)" -lt "$END_TS" ]]; do
  ITER=$((ITER + 1))
  REM=$((END_TS - $(date +%s)))
  WIN="$STEP_SEC"
  [[ "$REM" -lt "$WIN" ]] && WIN="$REM"
  [[ "$WIN" -lt 1 ]] && break

  IPERF_JSON="${OUT_DIR}/iter_${ITER}.json"
  iperf3 -c "$TARGET_IP" -B "$HOST_IP" -p "$PORT" -t "$WIN" -P "$STREAMS" --bidir -J > "$IPERF_JSON"

  FAIL=0
  FIELDS="\"iter\":${ITER},\"ts\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\""
  for c in "${ZERO_COUNTERS[@]}"; do
    NOW="$(get_stat "$c" || echo "")"
    if [[ -n "$NOW" ]]; then
      DELTA=$((NOW - BASELINE["$c"]))
      FIELDS="${FIELDS},\"${c}_delta\":${DELTA}"
      if [[ "$DELTA" -ne 0 ]]; then
        echo "SOAK_FAIL iter=${ITER} counter=${c} delta=${DELTA}" >&2
        FAIL=1
      fi
    else
      FIELDS="${FIELDS},\"${c}_delta\":null"
    fi
  done
  PP_REC="$(get_stat rx_page_pool_recycles || echo "")"
  PP_SLOW="$(get_stat rx_page_pool_slow_allocs || echo "")"
  FIELDS="${FIELDS},\"rx_page_pool_recycles\":${PP_REC:-null},\"rx_page_pool_slow_allocs\":${PP_SLOW:-null}"
  echo "{${FIELDS}}" >> "$LOG"

  if [[ "$FAIL" -ne 0 ]]; then
    exit 1
  fi
done

echo "SOAK_PASS iters=${ITER} log=${LOG}"
