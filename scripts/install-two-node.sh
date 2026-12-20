#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail

# Generic two-node installer and point-to-point bringup helper for boylenet-usbc-net.
# Uses RFC 5737 documentation addresses by default (198.51.100.1/30 <-> 198.51.100.2/30).
# Defaults to --dry-run-safe explicit confirmation; pass --dry-run to inspect every command.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

HOST=""
TARGET=""
MODE="v5"
HOST_IP="198.51.100.1/30"
TARGET_IP="198.51.100.2/30"
HOST_IF="dbc0"
TARGET_IF="dbc0"
MTU="16384"
TARGET_PCI=""
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: install-two-node.sh --host <ssh-host> --target <ssh-target> [options]

Options:
  --mode v3|v4|v5         Wire framing mode on both ends (default: v5)
  --host-ip CIDR          Host IPv4/prefix (default: 198.51.100.1/30)
  --target-ip CIDR        Target IPv4/prefix (default: 198.51.100.2/30)
  --host-if NAME          Host netdev name (default: dbc0)
  --target-if NAME        Target netdev name (default: dbc0)
  --target-pci BDF        Target xHCI PCI BDF (e.g. 0000:80:14.0) for dbc_mode=net
  --mtu BYTES             Interface MTU (default: 16384)
  --dry-run               Print commands without executing SSH or local changes
  -h, --help              Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host) HOST="${2:-}"; shift 2 ;;
    --target) TARGET="${2:-}"; shift 2 ;;
    --mode) MODE="${2:-}"; shift 2 ;;
    --host-ip) HOST_IP="${2:-}"; shift 2 ;;
    --target-ip) TARGET_IP="${2:-}"; shift 2 ;;
    --host-if) HOST_IF="${2:-}"; shift 2 ;;
    --target-if) TARGET_IF="${2:-}"; shift 2 ;;
    --target-pci) TARGET_PCI="${2:-}"; shift 2 ;;
    --mtu) MTU="${2:-}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ -n "$HOST" && -n "$TARGET" ]] || { echo "ERROR: --host and --target are required" >&2; usage >&2; exit 2; }
case "$MODE" in
  v3) WIRE_NUM=0 ;;
  v4) WIRE_NUM=1 ;;
  v5) WIRE_NUM=2 ;;
  *) echo "ERROR: invalid --mode '$MODE' (expected v3|v4|v5)" >&2; exit 2 ;;
esac

run_cmd() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf 'DRY-RUN:'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

echo "=== [1/4] Local host driver build check (driver/host) ==="
if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "DRY-RUN: make -C ${REPO_ROOT}/driver/host KDIR=/lib/modules/\$(uname -r)/build modules"
else
  make -C "${REPO_ROOT}/driver/host" KDIR="/lib/modules/$(uname -r)/build" modules
fi

echo "=== [2/4] Install host usb_dbc_net DKMS + modprobe/udev rules on ${HOST} ==="
run_cmd ssh -o BatchMode=yes "$HOST" bash -s -- "$MODE" "$HOST_IF" "$HOST_IP" "$MTU" <<'REMOTE_HOST'
set -euo pipefail
MODE="$1"; IFACE="$2"; CIDR="$3"; MTU="$4"
echo "blacklist usb_debug" | sudo tee /etc/modprobe.d/blacklist-usb-debug.conf >/dev/null
echo "options usb_dbc_net proto_mode=${MODE}" | sudo tee /etc/modprobe.d/usb-dbc-net-options.conf >/dev/null
sudo modprobe -r usb_debug 2>/dev/null || true
sudo modprobe usb_dbc_net proto_mode="${MODE}"
sudo ip link set dev "${IFACE}" mtu "${MTU}" up
sudo ip addr replace "${CIDR}" dev "${IFACE}"
REMOTE_HOST

echo "=== [3/4] Configure target xhci-dbgnet (${MODE}) on ${TARGET} ==="
run_cmd ssh -o BatchMode=yes "$TARGET" bash -s -- "$WIRE_NUM" "$TARGET_IF" "$TARGET_IP" "$MTU" "$TARGET_PCI" <<'REMOTE_TARGET'
set -euo pipefail
WIRE_NUM="$1"; IFACE="$2"; CIDR="$3"; MTU="$4"; PCI_BDF="$5"
if [[ -n "$PCI_BDF" && -w "/sys/bus/pci/devices/${PCI_BDF}/dbc_mode" ]]; then
  echo net | sudo tee "/sys/bus/pci/devices/${PCI_BDF}/dbc_mode" >/dev/null
fi
if [[ -w /sys/module/xhci_hcd/parameters/wire_mode ]]; then
  echo "${WIRE_NUM}" | sudo tee /sys/module/xhci_hcd/parameters/wire_mode >/dev/null
fi
if [[ -n "$PCI_BDF" && -w "/sys/bus/pci/devices/${PCI_BDF}/dbc" ]]; then
  echo enable | sudo tee "/sys/bus/pci/devices/${PCI_BDF}/dbc" >/dev/null
fi
sudo ip link set dev "${IFACE}" mtu "${MTU}" up
sudo ip addr replace "${CIDR}" dev "${IFACE}"
REMOTE_TARGET

echo "=== [4/4] Verify live wire parity and ICMP reachability ==="
if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "DRY-RUN: ${SCRIPT_DIR}/check-wire-parity.sh --host ${HOST} --target ${TARGET} --host-if ${HOST_IF} --target-if ${TARGET_IF}"
  echo "DRY-RUN: ssh ${HOST} ping -c 4 -W 2 ${TARGET_IP%/*}"
else
  "${SCRIPT_DIR}/check-wire-parity.sh" --host "$HOST" --target "$TARGET" --host-if "$HOST_IF" --target-if "$TARGET_IF"
  ssh -o BatchMode=yes "$HOST" "ping -c 4 -W 2 '${TARGET_IP%/*}'"
fi
