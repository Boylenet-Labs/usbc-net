#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail

# Standalone read-only / scratch verification harness for target patches 0001+0002+0004:
#   1. Verify patch 0002 xhci-dbgnet.{c,h} hunks match driver/target/ byte-for-byte
#   2. Apply 0001 + 0002 + 0004 onto a scratch copy of upstream/linux-7.0.0-48
#      with --fuzz=0 and verify outputs
#   3. Verify build-linux-image-usbc.sh --dry-run references 0001, 0002, 0004
#   4. If kernel headers exist at $KDIR, compile xhci-dbgnet.o and usb_dbc_net.o
#      inside scratch temp directories (zero repo dirt).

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

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/usbc-v6-check.XXXXXX")"
cleanup() {
  rm -rf "$TMP_ROOT"
}
trap cleanup EXIT

echo "=== [1/4] sync-dbgnet-patch.py --apply-check ==="
python3 "${TARGET_DIR}/scripts/sync-dbgnet-patch.py" --apply-check

echo "=== [2/4] Apply 0001 + 0002 + 0004 (--fuzz=0) onto scratch upstream copy ==="
APPLY_TREE="${TMP_ROOT}/tree"
mkdir -p "${APPLY_TREE}/drivers/usb/host"
cp "${UPSTREAM}/drivers/usb/host/xhci-dbgcap.c" "${APPLY_TREE}/drivers/usb/host/xhci-dbgcap.c"
cp "${UPSTREAM}/drivers/usb/host/xhci-dbgcap.h" "${APPLY_TREE}/drivers/usb/host/xhci-dbgcap.h"

for p in \
  "${PATCH_DIR}/0001-xhci-dbc-fix-dequeue-pointer-and-multi-segment-rings.patch" \
  "${PATCH_DIR}/0002-xhci-dbc-wire-xhci-dbgnet-and-dbc-mode-sysfs.patch" \
  "${PATCH_DIR}/0004-xhci-dbc-boylenet6-max-burst-param.patch"; do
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
cmp -s "${TARGET_DIR}/xhci-dbgnet.c" "${APPLY_TREE}/drivers/usb/host/xhci-dbgnet.c"
cmp -s "${TARGET_DIR}/xhci-dbgnet.h" "${APPLY_TREE}/drivers/usb/host/xhci-dbgnet.h"
grep -q "dbc_max_burst" "${APPLY_TREE}/drivers/usb/host/xhci-dbgcap.c"
grep -q "DBC_MAX_BURST_MAX" "${APPLY_TREE}/drivers/usb/host/xhci-dbgcap.h"
echo "  PASS: xhci-dbgnet.{c,h} byte-equal to driver/target/ and dbc_max_burst present in xhci-dbgcap.{c,h}"

echo "=== [3/4] build-linux-image-usbc.sh --dry-run ==="
DRY_OUT="$("${TARGET_DIR}/scripts/build-linux-image-usbc.sh" --dry-run)"
for p in \
  "0001-xhci-dbc-fix-dequeue-pointer-and-multi-segment-rings.patch" \
  "0002-xhci-dbc-wire-xhci-dbgnet-and-dbc-mode-sysfs.patch" \
  "0004-xhci-dbc-boylenet6-max-burst-param.patch"; do
  grep -Fq "$p" <<<"$DRY_OUT" || { echo "ERROR: dry-run missing $p" >&2; exit 1; }
done
echo "  PASS: all 3 target patches wired in build-linux-image-usbc.sh"

echo "=== [4/4] Standalone kbuild compile verification (KDIR=${KDIR}) ==="
if [[ ! -d "$KDIR" || ! -f "${KDIR}/Makefile" ]]; then
  echo "  COULD-NOT-LOOK: kernel headers not found at ${KDIR}"
  if [[ "$REQUIRE_KBUILD" -eq 1 ]]; then
    exit 1
  fi
  exit 0
fi

SRC_SCRATCH="${TMP_ROOT}/src"
mkdir -p "$SRC_SCRATCH"
cp "${TARGET_DIR}/Kbuild" "${TARGET_DIR}/Makefile" "${TARGET_DIR}/xhci-dbgnet.c" "${TARGET_DIR}/xhci-dbgnet.h" "$SRC_SCRATCH/"
make -C "$KDIR" M="$SRC_SCRATCH" xhci-dbgnet.o
test -f "${SRC_SCRATCH}/xhci-dbgnet.o"
echo "  PASS: compiled xhci-dbgnet.o (-Wall -Werror)"

if [[ -f "${DKMS_DIR}/usb_dbc_net.c" && -f "${DKMS_DIR}/Kbuild" ]]; then
  DKMS_SCRATCH="${TMP_ROOT}/dkms"
  mkdir -p "$DKMS_SCRATCH"
  cp "${DKMS_DIR}/usb_dbc_net.c" "${DKMS_DIR}/Kbuild" "${DKMS_DIR}/Makefile" "$DKMS_SCRATCH/"
  make -C "$KDIR" M="$DKMS_SCRATCH" usb_dbc_net.o
  test -f "${DKMS_SCRATCH}/usb_dbc_net.o"
  echo "  PASS: compiled usb_dbc_net.o"
else
  echo "  COULD-NOT-LOOK: usb_dbc_net.c not found at ${DKMS_DIR}"
fi
