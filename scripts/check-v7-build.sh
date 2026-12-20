#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail

# Standalone read-only / scratch verification harness for target patches 0001+0002+0004+0005:
#   1. Apply 0001 + 0002 + 0004 + 0005 onto a scratch copy of upstream/linux-7.0.0-48 with --fuzz=0
#   2. Verify v7 opt-in symbols exist in patched xhci-dbgnet.{c,h}
#   3. If kernel headers exist at $KDIR, compile patched xhci-dbgnet.o (-Wall -Werror) and
#      usb_dbc_net.ko (W=1 -Wall -Wextra -Werror) inside scratch temp directories.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TARGET_DIR="${REPO_ROOT}/driver/target"
UPSTREAM="${TARGET_DIR}/upstream/linux-7.0.0-48"
PATCH_DIR="${TARGET_DIR}/patches"
DKMS_DIR="${REPO_ROOT}/driver/host"
KVER="${KVER:-$(uname -r)}"
KDIR="${KDIR:-/lib/modules/${KVER}/build}"
REQUIRE_KBUILD=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --require-kbuild)
      REQUIRE_KBUILD=1
      shift
      ;;
    --kdir)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "ERROR: --kdir requires a path" >&2; exit 2; }
      KDIR="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $(basename "$0") [--require-kbuild] [--kdir <path>]"
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/usbc-v7-check.XXXXXX")"
cleanup() {
  rm -rf "$TMP_ROOT"
}
trap cleanup EXIT

echo "=== [1/3] Apply 0001 + 0002 + 0004 + 0005 (--fuzz=0) onto scratch upstream copy ==="
APPLY_TREE="${TMP_ROOT}/tree"
mkdir -p "${APPLY_TREE}/drivers/usb/host"
cp "${UPSTREAM}/drivers/usb/host/xhci-dbgcap.c" "${APPLY_TREE}/drivers/usb/host/xhci-dbgcap.c"
cp "${UPSTREAM}/drivers/usb/host/xhci-dbgcap.h" "${APPLY_TREE}/drivers/usb/host/xhci-dbgcap.h"

for p in \
  "${PATCH_DIR}/0001-xhci-dbc-fix-dequeue-pointer-and-multi-segment-rings.patch" \
  "${PATCH_DIR}/0002-xhci-dbc-wire-xhci-dbgnet-and-dbc-mode-sysfs.patch" \
  "${PATCH_DIR}/0004-xhci-dbc-boylenet6-max-burst-param.patch" \
  "${PATCH_DIR}/0005-xhci-dbc-boylenet7-adaptive-zc-txring-pcpu.patch"; do
  git -C "$APPLY_TREE" apply --check \
    --include='drivers/usb/host/xhci-dbgcap.*' \
    --include='drivers/usb/host/xhci-dbgnet.*' \
    "$p"
  git -C "$APPLY_TREE" apply \
    --include='drivers/usb/host/xhci-dbgcap.*' \
    --include='drivers/usb/host/xhci-dbgnet.*' \
    "$p"
  echo "  APPLIED $(basename "$p")"
done
echo "  PASS: applied 0001 + 0002 + 0004 + 0005 (--fuzz=0)"

echo "=== [2/3] Verify v7 symbols in patched xhci-dbgnet.{c,h} ==="
for sym in \
  "dbc_adaptive_coalesce" \
  "dbc_rx_zerocopy" \
  "dbc_tx_ring_depth" \
  "rx_zc_hits" \
  "rx_zc_fallbacks" \
  "dbc_net_pcpu_stats"; do
  grep -Fq "$sym" "${APPLY_TREE}/drivers/usb/host/xhci-dbgnet.c" \
    "${APPLY_TREE}/drivers/usb/host/xhci-dbgnet.h" || {
    echo "ERROR: missing v7 symbol $sym" >&2
    exit 1
  }
done
echo "  PASS: all v7 symbols present"

echo "=== [3/3] Standalone kbuild compile verification (KDIR=${KDIR}) ==="
if [[ ! -d "$KDIR" || ! -f "${KDIR}/Makefile" ]]; then
  echo "  COULD-NOT-LOOK: kernel headers not found at ${KDIR}"
  if [[ "$REQUIRE_KBUILD" -eq 1 ]]; then
    exit 1
  fi
  exit 0
fi

SRC_SCRATCH="${TMP_ROOT}/src"
mkdir -p "$SRC_SCRATCH"
cp "${TARGET_DIR}/Kbuild" "${TARGET_DIR}/Makefile" "$SRC_SCRATCH/"
cp "${APPLY_TREE}/drivers/usb/host/xhci-dbgnet.c" \
   "${APPLY_TREE}/drivers/usb/host/xhci-dbgnet.h" "$SRC_SCRATCH/"
make -C "$KDIR" M="$SRC_SCRATCH" xhci-dbgnet.o
test -f "${SRC_SCRATCH}/xhci-dbgnet.o"
echo "  PASS: compiled patched xhci-dbgnet.o (-Wall -Werror)"

if [[ -f "${DKMS_DIR}/usb_dbc_net.c" && -f "${DKMS_DIR}/Kbuild" ]]; then
  DKMS_SCRATCH="${TMP_ROOT}/dkms"
  mkdir -p "$DKMS_SCRATCH"
  cp "${DKMS_DIR}/usb_dbc_net.c" "${DKMS_DIR}/Kbuild" "${DKMS_DIR}/Makefile" "$DKMS_SCRATCH/"
  make -C "$KDIR" M="$DKMS_SCRATCH" W=1 KCFLAGS=-Wno-error=missing-include-dirs modules
  test -f "${DKMS_SCRATCH}/usb_dbc_net.ko"
  echo "  PASS: compiled usb_dbc_net.ko (W=1 -Wall -Wextra -Werror)"
else
  echo "  COULD-NOT-LOOK: usb_dbc_net.c not found at ${DKMS_DIR}"
fi
