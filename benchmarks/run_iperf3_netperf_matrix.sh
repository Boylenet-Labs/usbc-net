#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail

# Repeatable asymmetric (H->T, T->H), bidirectional, and optional multi-hop
# iperf3 + netperf benchmark runner for USB-C xhci_dbc links.
# Uses RFC 5737 documentation defaults; override with --host-ip / --target-ip.

HOST_IP="198.51.100.1"
TARGET_IP="198.51.100.2"
DURATION=11
STREAMS=4
PORT=5201
OUT_DIR="./out/matrix-$(date -u +%Y%m%dT%H%M%SZ)"
SCENARIOS="ht,th,bidir,rr"
MULTIHOP_IP=""
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: run_iperf3_netperf_matrix.sh [options]

Options:
  --host-ip IP       Local bind IPv4 (default: 198.51.100.1)
  --target-ip IP     Peer IPv4 (default: 198.51.100.2)
  --multihop-ip IP   Optional multi-hop/ECMP target IPv4 (adds multihop scenario)
  --duration SEC     Duration per iperf3/netperf cell (default: 11)
  --streams N        Parallel TCP streams for iperf3 (default: 4)
  --port PORT        iperf3 server port (default: 5201)
  --scenarios CSV    Comma list: ht,th,bidir,rr,multihop (default: ht,th,bidir,rr)
  --out-dir DIR      Output directory for JSON/text logs
  --dry-run          Print commands without running traffic
  -h, --help         Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host-ip) HOST_IP="${2:-}"; shift 2 ;;
    --target-ip) TARGET_IP="${2:-}"; shift 2 ;;
    --multihop-ip) MULTIHOP_IP="${2:-}"; shift 2 ;;
    --duration) DURATION="${2:-}"; shift 2 ;;
    --streams) STREAMS="${2:-}"; shift 2 ;;
    --port) PORT="${2:-}"; shift 2 ;;
    --scenarios) SCENARIOS="${2:-}"; shift 2 ;;
    --out-dir) OUT_DIR="${2:-}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

run_step() {
  local label="$1" out_file="$2"
  shift 2
  echo "=== ${label} ==="
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf 'DRY-RUN:'
    printf ' %q' "$@"
    printf ' > %q\n' "$out_file"
    return 0
  fi
  mkdir -p "$OUT_DIR"
  "$@" > "$out_file"
  echo "  saved ${out_file}"
}

if [[ "$DRY_RUN" -eq 0 ]]; then
  command -v iperf3 >/dev/null 2>&1 || { echo "ERROR: iperf3 not found on PATH" >&2; exit 1; }
fi

IFS=',' read -r -a SCEN_LIST <<< "$SCENARIOS"
for s in "${SCEN_LIST[@]}"; do
  case "$s" in
    ht)
      run_step "H->T unidirectional" "${OUT_DIR}/iperf3_ht.json" \
        iperf3 -c "$TARGET_IP" -B "$HOST_IP" -p "$PORT" -t "$DURATION" -P "$STREAMS" -J
      ;;
    th)
      run_step "T->H unidirectional (reverse)" "${OUT_DIR}/iperf3_th.json" \
        iperf3 -c "$TARGET_IP" -B "$HOST_IP" -p "$PORT" -t "$DURATION" -P "$STREAMS" -R -J
      ;;
    bidir)
      run_step "Bidirectional full-duplex" "${OUT_DIR}/iperf3_bidir.json" \
        iperf3 -c "$TARGET_IP" -B "$HOST_IP" -p "$PORT" -t "$DURATION" -P "$STREAMS" --bidir -J
      ;;
    rr)
      if [[ "$DRY_RUN" -eq 1 ]] || command -v netperf >/dev/null 2>&1; then
        run_step "netperf TCP_RR" "${OUT_DIR}/netperf_tcp_rr.txt" \
          netperf -H "$TARGET_IP" -L "$HOST_IP" -t TCP_RR -l "$DURATION" -- -o MIN_LATENCY,MEAN_LATENCY,P50_LATENCY,P99_LATENCY,MAX_LATENCY,TRANSACTION_RATE
        run_step "netperf UDP_RR" "${OUT_DIR}/netperf_udp_rr.txt" \
          netperf -H "$TARGET_IP" -L "$HOST_IP" -t UDP_RR -l "$DURATION" -- -o MIN_LATENCY,MEAN_LATENCY,P50_LATENCY,P99_LATENCY,MAX_LATENCY,TRANSACTION_RATE
      else
        echo "=== SKIP rr: netperf not installed ==="
      fi
      ;;
    multihop)
      if [[ -z "$MULTIHOP_IP" ]]; then
        echo "ERROR: --multihop-ip is required for scenario 'multihop'" >&2
        exit 2
      fi
      run_step "Multi-hop ECMP forward" "${OUT_DIR}/iperf3_multihop_fwd.json" \
        iperf3 -c "$MULTIHOP_IP" -B "$HOST_IP" -p "$PORT" -t "$DURATION" -P "$((STREAMS * 2))" -w 16M -J
      run_step "Multi-hop ECMP reverse" "${OUT_DIR}/iperf3_multihop_rev.json" \
        iperf3 -c "$MULTIHOP_IP" -B "$HOST_IP" -p "$PORT" -t "$DURATION" -P "$((STREAMS * 2))" -w 16M -R -J
      ;;
    *)
      echo "ERROR: unknown scenario '$s' (expected ht,th,bidir,rr,multihop)" >&2
      exit 2
      ;;
  esac
done

echo "MATRIX_DONE out_dir=${OUT_DIR}"
