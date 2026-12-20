#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail

# Reproducible Debian kernel builder for Boylenet custom kernels:
#   boylenet6 (default): linux-image-7.0.0-48-boylenet-dbcnet (patches 0001, 0002, 0004)
#   boylenet7:           linux-image-7.0.0-48-boylenet-dbcnet-v7 (patches 0001..0005)
#
# Integrates:
#   0001-xhci-dbc-fix-dequeue-pointer-and-multi-segment-rings.patch
#   0002-xhci-dbc-wire-xhci-dbgnet-and-dbc-mode-sysfs.patch
#   (MPTCP usbc_blest patch 0003 lives in boylenet-multipath)
#   0004-xhci-dbc-boylenet6-max-burst-param.patch
#   0005-xhci-dbc-boylenet7-adaptive-zc-txring-pcpu.patch  (--target boylenet7; infra/usbc-kernel-phase7/patches/)
#
# Enforces:
#   CONFIG_USB_XHCI_DBGCAP_NET=y
#   (MPTCP scheduler moved to boylenet-multipath)
#   CONFIG_XDP_SOCKETS=y
#   CONFIG_LIVEPATCH=y
#   CONFIG_SCHED_CLASS_EXT=y   (sched_ext for external sched_ext; BD_KERNEL_SCHED_EXT=0 opts out)
#   minimal-fast Phase 3 (phase3): CONFIG_INFINIBAND=m CONFIG_INFINIBAND_USER_ACCESS=m
#     CONFIG_RDMA_SIW=m (BD_KERNEL_PHASE3_RDMA=0 opts out) and CONFIG_BLK_DEV_UBLK=m
#     (BD_KERNEL_PHASE3_UBLK=0 opts out)
#   Phase 5 (v5): built-in AF_ALG hash + hardware Castagnoli CRC32C
#     (CONFIG_CRYPTO_USER_API=y, CONFIG_CRYPTO_USER_API_HASH=y,
#     CONFIG_CRYPTO_CRC32C=y, CONFIG_CRC32=y, CONFIG_CRC32_ARCH=y,
#     CONFIG_CRC_OPTIMIZATIONS=y; CONFIG_CRYPTO_CRC32C_INTEL=y on pre-6.15 trees)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
PATCH_DIR="${TARGET_DIR}/patches"
PHASE7_PATCH_DIR="${PATCH_DIR}"
PATCH_1="${PATCH_DIR}/0001-xhci-dbc-fix-dequeue-pointer-and-multi-segment-rings.patch"
PATCH_2="${PATCH_DIR}/0002-xhci-dbc-wire-xhci-dbgnet-and-dbc-mode-sysfs.patch"
PATCH_4="${PATCH_DIR}/0004-xhci-dbc-boylenet6-max-burst-param.patch"
PATCH_5="${PHASE7_PATCH_DIR}/0005-xhci-dbc-boylenet7-adaptive-zc-txring-pcpu.patch"
SRC_DIR="${TARGET_DIR}"

BASE_KVER="${BD_BASE_KVER:-7.0.0-48-generic}"
KERNEL_BASE_VER="${BD_KERNEL_BASE_VER:-7.0.0}"
SUBLEVEL_OVERRIDE="${BD_KERNEL_SUBLEVEL:-0}"
TARGET_GEN="${BD_KERNEL_TARGET:-boylenet6}"
WORK_DIR="${BD_KERNEL_WORK_DIR:-/var/tmp/boylenet-kernel-build}"
SRC_TREE="${WORK_DIR}/linux-source"
OUT_DIR="${BD_KERNEL_OUT_DIR:-${WORK_DIR}/out}"
SOURCE_DATE_EPOCH_VAL="${SOURCE_DATE_EPOCH:-1797513535}"

DRY_RUN=0
LIST_PATCHES=0
DO_CHECK=0
DO_FETCH=0
DO_PATCH=0
DO_BUILD=0
STRICT=0
PROFILE="${BD_KERNEL_PROFILE:-full}"
LSMOD_FILE="${BD_KERNEL_LSMOD_FILE:-${TARGET_DIR}/profiles/intel-arrow-lake.lsmod}"
LSMOD_EXPLICIT=0

BASE_PATCHES=(
  "${PATCH_1}"
  "${PATCH_2}"
  "${PATCH_4}"
)
BOYLENET7_SYMBOLS=(
  "dbc_adaptive_coalesce"
  "dbc_rx_zerocopy"
  "dbc_tx_ring_depth"
  "rx_zc_hits"
  "rx_zc_fallbacks"
  "dbc_net_pcpu_stats"
)

REQUIRED_CONFIGS=(
  "CONFIG_USB_XHCI_HCD=y"
  "CONFIG_USB_XHCI_DBGCAP=y"
  "CONFIG_USB_XHCI_DBGCAP_NET=y"
  "CONFIG_XDP_SOCKETS=y"
  "CONFIG_LIVEPATCH=y"
  "CONFIG_PAGE_POOL=y"
  "CONFIG_BPF_SYSCALL=y"
  "CONFIG_DEBUG_INFO_BTF=y"
  # built-in AF_ALG hash + hardware CRC32C for Intel Arrow Lake and OptiPlex.
  # intel-arrow-lake.lsmod omits af_alg/algif_hash so localmodconfig would drop =m;
  # Linux 7.0 removed CONFIG_CRYPTO_CRC32C_INTEL and folded SSE4.2 3-way
  # crc32c-3way.S into CONFIG_CRC32_ARCH + CONFIG_CRC_OPTIMIZATIONS +
  # CONFIG_CRYPTO_CRC32C.
  "CONFIG_CRYPTO_USER_API=y"
  "CONFIG_CRYPTO_USER_API_HASH=y"
  "CONFIG_CRYPTO_CRC32C=y"
  "CONFIG_CRC32=y"
  "CONFIG_CRC32_ARCH=y"
  "CONFIG_CRC_OPTIMIZATIONS=y"
)

# sched-ext: scx_boylenet (external sched_ext) needs the BPF extensible scheduler
# class. Stock Ubuntu 7.0.0-48-generic already ships it =y; enforce it so a config
# refresh (olddefconfig/localmodconfig) can never silently drop it. Kconfig:
# SCHED_CLASS_EXT depends on BPF_SYSCALL && BPF_JIT && DEBUG_INFO_BTF.
SCHED_EXT_ENABLE_ARGS=()
if [[ "${BD_KERNEL_SCHED_EXT:-1}" == "1" ]]; then
  REQUIRED_CONFIGS+=("CONFIG_SCHED_CLASS_EXT=y")
  SCHED_EXT_ENABLE_ARGS=(--enable BPF_JIT --enable SCHED_CLASS_EXT)
fi

# Re-enforced Intel Arrow Lake operational drivers under --profile minimal-fast
MINIMAL_FAST_REQUIRED_DRIVERS=(
  ITCO_WDT
  USB_RTL8152
  E1000E
  TUN
  NFS_FS
  NFS_V4
  NFSD
  OVERLAY_FS
  NF_TABLES
  WIREGUARD
  BRIDGE
  VETH
  IWLWIFI
  IWLMVM
  BLK_DEV_NVME
  NVME_CORE
  DELL_WMI_SYSMAN
  XFS_FS
  EXT4_FS
  DRM_I915
  DRM_XE
  TCP_CONG_BBR
  NET_SCH_FQ
)

# Phase 3 enablers under --profile minimal-fast. localmodconfig drops any
# module the lsmod snapshot never loaded, so re-enable these as modules after it
# (stock Ubuntu 7.0.0-48-generic already ships all four =m). Kconfig: RDMA_SIW
# and INFINIBAND_USER_ACCESS depend on INFINIBAND (+ INET, INFINIBAND_VIRT_DMA);
# BLK_DEV_UBLK selects IO_URING. Each group has its own opt-out env flag.
MINIMAL_FAST_PHASE3_MODULES=()
if [[ "${BD_KERNEL_PHASE3_RDMA:-1}" == "1" ]]; then
  MINIMAL_FAST_PHASE3_MODULES+=(INFINIBAND INFINIBAND_USER_ACCESS RDMA_SIW)
fi
if [[ "${BD_KERNEL_PHASE3_UBLK:-1}" == "1" ]]; then
  MINIMAL_FAST_PHASE3_MODULES+=(BLK_DEV_UBLK)
fi

usage() {
  cat <<'USAGE_EOF'
Usage: build-linux-image-boylenet.sh [OPTIONS]

Actions (default: --all when none specified, or individual stages):
  --check-prereqs         Check required compiler, kbuild, BTF/pahole, and deb tools
  --fetch-source          Fetch/unpack Ubuntu 7.0.0 kernel source into work dir
  --apply-patches         Verify and apply 0001, 0002, 0004 (boylenet6) or 0001..0005 (boylenet7) and verify src sync
  --build-deb             Configure, verify CONFIG_*, build bindeb-pkg, emit SHA-256 manifest
  --all                   Run check-prereqs -> fetch-source -> apply-patches -> build-deb
  --list-patches          Validate and print patch paths for --target without touching sources or network

Options:
  --target <gen>          Kernel target generation: 'boylenet6' (default, -48-boylenet-dbcnet,
                          patches 0001, 0002, 0004) or 'boylenet7' (-48-boylenet-dbcnet-v7,
                          patches 0001..0005 including adaptive coalesce/ZC/TX-ring/pcpu)
  --profile <name>        Build profile: 'full' (default stock driver set) or
                          'minimal-fast' (localmodconfig + zstd + nokerneldbg;
                          substantially faster than full build, target ~3-5 min)
  --lsmod-file <path>     lsmod snapshot for minimal-fast (default: profiles/intel-arrow-lake.lsmod)
  --dry-run               Validate local patches/files and print exact build plan without mutating
  --strict                With --check-prereqs, exit non-zero if any build tool is missing
  --work-dir <dir>        Build working directory (default: /var/tmp/boylenet-kernel-build)
  --out-dir <dir>         Output directory for .deb and SHA256SUMS (default: <work-dir>/out)
  --kver <kver>           Base Ubuntu kernel headers/config version (default: 7.0.0-48-generic)
  -h, --help              Show this help message
USAGE_EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --list-patches)
      LIST_PATCHES=1
      shift
      ;;
    --target)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "ERROR: --target requires 'boylenet6' or 'boylenet7'" >&2; exit 2; }
      TARGET_GEN="$2"
      shift 2
      ;;
    --target=*)
      TARGET_GEN="${1#--target=}"
      shift
      ;;
    --check-prereqs)
      DO_CHECK=1
      shift
      ;;
    --fetch-source)
      DO_FETCH=1
      shift
      ;;
    --apply-patches)
      DO_PATCH=1
      shift
      ;;
    --build-deb)
      DO_BUILD=1
      shift
      ;;
    --all)
      DO_CHECK=1
      DO_FETCH=1
      DO_PATCH=1
      DO_BUILD=1
      shift
      ;;
    --strict)
      STRICT=1
      shift
      ;;
    --profile)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "ERROR: --profile requires 'full' or 'minimal-fast'" >&2; exit 2; }
      PROFILE="$2"
      shift 2
      ;;
    --profile=*)
      PROFILE="${1#--profile=}"
      shift
      ;;
    --lsmod-file)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "ERROR: --lsmod-file requires a path" >&2; exit 2; }
      LSMOD_FILE="$2"
      LSMOD_EXPLICIT=1
      shift 2
      ;;
    --lsmod-file=*)
      LSMOD_FILE="${1#--lsmod-file=}"
      LSMOD_EXPLICIT=1
      shift
      ;;
    --work-dir)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "ERROR: --work-dir requires a path" >&2; exit 2; }
      WORK_DIR="$2"
      SRC_TREE="${WORK_DIR}/linux-source"
      OUT_DIR="${WORK_DIR}/out"
      shift 2
      ;;
    --out-dir)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "ERROR: --out-dir requires a path" >&2; exit 2; }
      OUT_DIR="$2"
      shift 2
      ;;
    --kver)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "ERROR: --kver requires a version" >&2; exit 2; }
      BASE_KVER="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

case "$TARGET_GEN" in
  boylenet6)
    LOCAL_SUFFIX="-48-boylenet-dbcnet"
    PKG_VERSION="7.0.0-48.48+boylenet1"
    PATCHES=("${BASE_PATCHES[@]}")
    ;;
  boylenet7)
    LOCAL_SUFFIX="-48-boylenet-dbcnet-v7"
    PKG_VERSION="7.0.0-48.48+boylenet7"
    PATCHES=("${BASE_PATCHES[@]}" "${PATCH_5}")
    ;;
  *)
    echo "ERROR: Invalid --target '${TARGET_GEN}' (expected 'boylenet6' or 'boylenet7')" >&2
    exit 2
    ;;
esac

if [[ -n "${BD_KERNEL_LOCAL_SUFFIX:-}" ]]; then
  LOCAL_SUFFIX="$BD_KERNEL_LOCAL_SUFFIX"
fi
if [[ -n "${BD_KERNEL_PKG_VERSION:-}" ]]; then
  PKG_VERSION="$BD_KERNEL_PKG_VERSION"
fi
TARGET_RELEASE="${KERNEL_BASE_VER}${LOCAL_SUFFIX}"
TARGET_PKG="linux-image-${TARGET_RELEASE}"

case "$PROFILE" in
  full|minimal-fast)
    ;;
  *)
    echo "ERROR: Invalid --profile '${PROFILE}' (expected 'full' or 'minimal-fast')" >&2
    exit 2
    ;;
esac

if [[ "$PROFILE" == "minimal-fast" || "$LSMOD_EXPLICIT" -eq 1 ]]; then
  if [[ ! -f "$LSMOD_FILE" || ! -s "$LSMOD_FILE" ]]; then
    echo "ERROR: lsmod snapshot file not found or empty: ${LSMOD_FILE}" >&2
    exit 2
  fi
  if ! awk 'NR>1 && NF>=1 && $1!~/^#/ {c++} END{exit(c>0?0:1)}' "$LSMOD_FILE"; then
    echo "ERROR: lsmod snapshot file has no module entries after header: ${LSMOD_FILE}" >&2
    exit 2
  fi
  LSMOD_FILE="$(cd "$(dirname "$LSMOD_FILE")" && pwd)/$(basename "$LSMOD_FILE")"
fi

if [[ "$LIST_PATCHES" -eq 1 && ( "$DO_CHECK" -eq 1 || "$DO_FETCH" -eq 1 || "$DO_PATCH" -eq 1 || "$DO_BUILD" -eq 1 ) ]]; then
  echo "ERROR: --list-patches cannot be combined with --check-prereqs, --fetch-source, --apply-patches, --build-deb, or --all" >&2
  exit 2
fi

if [[ "$LIST_PATCHES" -eq 0 && "$DO_CHECK" -eq 0 && "$DO_FETCH" -eq 0 && "$DO_PATCH" -eq 0 && "$DO_BUILD" -eq 0 ]]; then
  DO_CHECK=1
  DO_FETCH=1
  DO_PATCH=1
  DO_BUILD=1
fi

validate_local_artifacts() {
  local p
  for p in "${PATCHES[@]}"; do
    if [[ ! -f "$p" ]]; then
      echo "ERROR: Missing patch file: $p" >&2
      exit 1
    fi
  done
  for f in \
    "${SRC_DIR}/xhci-dbgnet.c" \
    "${SRC_DIR}/xhci-dbgnet.h"; do
    if [[ ! -f "$f" ]]; then
      echo "ERROR: Missing kernel source file: $f" >&2
      exit 1
    fi
  done
}

check_prereqs() {
  local missing=0
  local tools=(gcc make dpkg-deb dpkg-buildpackage fakeroot patch bc rsync zstd sha256sum bison flex pahole)
  echo "=== Prerequisite Audit (Target: ${TARGET_PKG} @ ${BASE_KVER}) ==="
  for t in "${tools[@]}"; do
    if command -v "$t" >/dev/null 2>&1; then
      echo "  FOUND   ${t}: $(command -v "$t")"
    else
      echo "  MISSING ${t}"
      missing=$((missing + 1))
    fi
  done

  if [[ -f "/usr/src/linux-headers-${BASE_KVER}/.config" ]]; then
    echo "  FOUND   base_config: /usr/src/linux-headers-${BASE_KVER}/.config"
  elif [[ -f "/boot/config-${BASE_KVER}" ]]; then
    echo "  FOUND   base_config: /boot/config-${BASE_KVER}"
  else
    echo "  MISSING base_config for ${BASE_KVER}"
    missing=$((missing + 1))
  fi

  if [[ "$missing" -gt 0 ]]; then
    echo "REMEDIATION: sudo apt-get update && sudo apt-get install -y build-essential bison flex dwarves libelf-dev libssl-dev bc rsync zstd fakeroot linux-source-7.0.0"
    if [[ "$STRICT" -eq 1 && "$DRY_RUN" -eq 0 ]]; then
      echo "ERROR: ${missing} prerequisite(s) missing under --strict" >&2
      exit 1
    fi
  fi
}

fetch_source() {
  echo "=== Fetch Kernel Source -> ${SRC_TREE} ==="
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "DRY-RUN: mkdir -p '${WORK_DIR}' '${OUT_DIR}'"
    echo "DRY-RUN: apt-get source --download-only linux-image-unsigned-${BASE_KVER} || unpack /usr/src/linux-source-7.0.0.tar.bz2 -> '${SRC_TREE}'"
    return 0
  fi

  mkdir -p "$WORK_DIR" "$OUT_DIR"
  if [[ -d "${SRC_TREE}/drivers/usb/host" ]]; then
    echo "Source tree already populated at ${SRC_TREE}"
    return 0
  fi

  local tarball=""
  for cand in /usr/src/linux-source-*.tar.* /usr/src/linux-source-7.0.0/*.tar.*; do
    if [[ -f "$cand" ]]; then
      tarball="$cand"
      break
    fi
  done

  if [[ -z "$tarball" ]]; then
    (
      cd "$WORK_DIR"
      apt-get source "linux-image-unsigned-${BASE_KVER}" || apt-get source linux
    )
    local unpacked
    unpacked="$(find "$WORK_DIR" -maxdepth 1 -type d -name 'linux-*' | head -n 1)"
    if [[ -z "$unpacked" || ! -d "$unpacked" ]]; then
      echo "ERROR: Failed to fetch/unpack Ubuntu kernel source in ${WORK_DIR}" >&2
      exit 1
    fi
    rm -rf "$SRC_TREE"
    mv "$unpacked" "$SRC_TREE"
    return 0
  fi

  local tmp_extract
  tmp_extract="$(mktemp -d "${WORK_DIR}/unpack.XXXXXX")"
  tar -xf "$tarball" -C "$tmp_extract"
  local unpacked
  unpacked="$(find "$tmp_extract" -maxdepth 1 -mindepth 1 -type d | head -n 1)"
  if [[ -z "$unpacked" ]]; then
    rm -rf "$tmp_extract"
    echo "ERROR: Empty tarball unpacked from ${tarball}" >&2
    exit 1
  fi
  rm -rf "$SRC_TREE"
  mv "$unpacked" "$SRC_TREE"
  rmdir "$tmp_extract" 2>/dev/null || true
}

probe_usb_patch_stack() {
  local src_tree="$1"
  local scratch
  scratch="$(mktemp -d "${TMPDIR:-/tmp}/boylenet-patch-probe.XXXXXX")"
  (
    trap 'rm -rf "$scratch"' EXIT
    mkdir -p "${scratch}/drivers/usb/host"
    local f
    for f in Kconfig Makefile xhci-dbgcap.c xhci-dbgcap.h xhci-dbgnet.c xhci-dbgnet.h; do
      if [[ -f "${src_tree}/drivers/usb/host/${f}" ]]; then
        cp -p -- "${src_tree}/drivers/usb/host/${f}" "${scratch}/drivers/usb/host/${f}"
      fi
    done

    # Unwind the stacked USB DbC patches (0004 -> 0005 -> 0002 -> 0001) on the
    # scratch copy so overlapping hunks in xhci-dbgcap.{c,h} and xhci-dbgnet.{c,h}
    # are detected accurately with real GNU patch --fuzz=0.
    local p1=0 p2=0 p4=0 p5=0
    if patch --fuzz=0 --force -d "$scratch" -p1 -R --dry-run --silent < "$PATCH_4" >/dev/null 2>&1; then
      p4=1
      patch --fuzz=0 --force -d "$scratch" -p1 -R --batch --silent < "$PATCH_4" >/dev/null 2>&1 || p4=0
    fi
    if [[ -f "$PATCH_5" ]] && \
       patch --fuzz=0 --force -d "$scratch" -p1 -R --dry-run --silent < "$PATCH_5" >/dev/null 2>&1; then
      p5=1
      patch --fuzz=0 --force -d "$scratch" -p1 -R --batch --silent < "$PATCH_5" >/dev/null 2>&1 || p5=0
    fi
    if patch --fuzz=0 --force -d "$scratch" -p1 -R --dry-run --silent < "$PATCH_2" >/dev/null 2>&1; then
      p2=1
      patch --fuzz=0 --force -d "$scratch" -p1 -R --batch --silent < "$PATCH_2" >/dev/null 2>&1 || p2=0
    fi
    if patch --fuzz=0 --force -d "$scratch" -p1 -R --dry-run --silent < "$PATCH_1" >/dev/null 2>&1; then
      p1=1
    fi
    printf '%d %d %d %d\n' "$p1" "$p2" "$p4" "$p5"
  )
}

apply_patches() {
  echo "=== Verify & Apply ${TARGET_GEN} Patchset (${#PATCHES[@]} patches) ==="
  if [[ "$DRY_RUN" -eq 1 ]]; then
    for p in "${PATCHES[@]}"; do
      echo "DRY-RUN: patch -d '${SRC_TREE}' -p1 --forward --batch < '${p}'"
    done
    if [[ "$TARGET_GEN" == "boylenet7" ]]; then
      echo "DRY-RUN: verify boylenet7 symbols (${BOYLENET7_SYMBOLS[*]}) in drivers/usb/host/xhci-dbgnet.{c,h}"
    fi
    return 0
  fi

  if [[ ! -d "${SRC_TREE}/drivers/usb/host" ]]; then
    echo "ERROR: Kernel source tree not found at ${SRC_TREE}; run --fetch-source first" >&2
    exit 1
  fi

  local stack_state p1_applied p2_applied p4_applied p5_applied
  stack_state="$(probe_usb_patch_stack "$SRC_TREE")"
  if [[ ! "$stack_state" =~ ^[01]\ [01]\ [01]\ [01]$ ]]; then
    echo "ERROR: Failed to probe existing USB DbC patch stack state in ${SRC_TREE}" >&2
    exit 1
  fi
  read -r p1_applied p2_applied p4_applied p5_applied <<< "$stack_state"

  if [[ "$TARGET_GEN" == "boylenet6" && "$p5_applied" -eq 1 ]]; then
    echo "ERROR: boylenet7 patch $(basename "$PATCH_5") is already applied to ${SRC_TREE}; use --target boylenet7 or a clean source tree" >&2
    exit 1
  fi

  local p applied_flag
  for p in "${BASE_PATCHES[@]}"; do
    echo "Checking patch $(basename "$p")..."
    applied_flag=0
    case "$p" in
      "$PATCH_1") applied_flag="$p1_applied" ;;
      "$PATCH_2") applied_flag="$p2_applied" ;;
      "$PATCH_4") applied_flag="$p4_applied" ;;
    esac
    if [[ "$applied_flag" -eq 1 ]]; then
      echo "  Already applied: $(basename "$p")"
      continue
    fi
    patch --fuzz=0 -d "$SRC_TREE" -p1 --forward --batch --dry-run < "$p"
    patch --fuzz=0 -d "$SRC_TREE" -p1 --forward --batch < "$p"
  done

  if [[ "$TARGET_GEN" == "boylenet7" ]]; then
    if [[ "$p5_applied" -eq 0 ]]; then
      cmp -s "${SRC_DIR}/xhci-dbgnet.c" "${SRC_TREE}/drivers/usb/host/xhci-dbgnet.c"
      cmp -s "${SRC_DIR}/xhci-dbgnet.h" "${SRC_TREE}/drivers/usb/host/xhci-dbgnet.h"
      echo "Verified base in-tree xhci-dbgnet.{c,h} match src/ byte-for-byte before 0005."
      echo "Checking patch $(basename "$PATCH_5")..."
      patch --fuzz=0 -d "$SRC_TREE" -p1 --forward --batch --dry-run < "$PATCH_5"
      patch --fuzz=0 -d "$SRC_TREE" -p1 --forward --batch < "$PATCH_5"
    else
      echo "  Already applied: $(basename "$PATCH_5")"
    fi
    local sym
    for sym in "${BOYLENET7_SYMBOLS[@]}"; do
      if ! grep -Fq "$sym" \
        "${SRC_TREE}/drivers/usb/host/xhci-dbgnet.c" \
        "${SRC_TREE}/drivers/usb/host/xhci-dbgnet.h"; then
        echo "ERROR: missing boylenet7 symbol '${sym}' after applying $(basename "$PATCH_5")" >&2
        exit 1
      fi
    done
    echo "Verified boylenet7 symbols (${BOYLENET7_SYMBOLS[*]}) in patched xhci-dbgnet.{c,h}."
  else
    cmp -s "${SRC_DIR}/xhci-dbgnet.c" "${SRC_TREE}/drivers/usb/host/xhci-dbgnet.c"
    cmp -s "${SRC_DIR}/xhci-dbgnet.h" "${SRC_TREE}/drivers/usb/host/xhci-dbgnet.h"
    echo "Verified in-tree xhci-dbgnet.{c,h} match src/ byte-for-byte."
  fi
}

verify_config_file() {
  local cfg="$1"
  local item missing=0
  for item in "${REQUIRED_CONFIGS[@]}"; do
    if grep -Fxq "$item" "$cfg"; then
      echo "  CONFIG_OK  ${item}"
    else
      echo "  CONFIG_ERR missing ${item}" >&2
      missing=$((missing + 1))
    fi
  done
  if [[ "$PROFILE" == "minimal-fast" ]]; then
    if grep -Fxq "CONFIG_DEBUG_INFO_DWARF5=y" "$cfg"; then
      echo "  CONFIG_ERR expected CONFIG_DEBUG_INFO_DWARF5 disabled under minimal-fast" >&2
      missing=$((missing + 1))
    else
      echo "  CONFIG_OK  CONFIG_DEBUG_INFO_DWARF5 disabled (BTF preserved via CONFIG_DEBUG_INFO_BTF=y)"
    fi
    local drv
    for drv in "${MINIMAL_FAST_REQUIRED_DRIVERS[@]}"; do
      if grep -Eq "^CONFIG_${drv}=(y|m)$" "$cfg"; then
        echo "  CONFIG_OK  CONFIG_${drv}=(y|m)"
      else
        echo "  CONFIG_ERR missing CONFIG_${drv}=y|m under minimal-fast" >&2
        missing=$((missing + 1))
      fi
    done
    for drv in "${MINIMAL_FAST_PHASE3_MODULES[@]}"; do
      if grep -Fxq "CONFIG_${drv}=m" "$cfg"; then
        echo "  CONFIG_OK  CONFIG_${drv}=m (Phase 3)"
      else
        echo "  CONFIG_ERR missing CONFIG_${drv}=m under minimal-fast (Phase 3)" >&2
        missing=$((missing + 1))
      fi
    done
  fi
  if [[ "$missing" -gt 0 ]]; then
    echo "ERROR: ${missing} required kernel config option(s) failed verification" >&2
    exit 1
  fi
}

ensure_driver_y_or_m() {
  local cfg="$1"
  local sym="$2"
  local action="--module"
  if [[ "$sym" == "TUN" || "$sym" == "EXT4_FS" ]]; then
    action="--enable"
  fi
  if ! grep -Eq "^CONFIG_${sym}=(y|m)$" "$cfg"; then
    "${SRC_TREE}/scripts/config" --file "$cfg" "$action" "$sym"
  fi
}

build_deb() {
  echo "=== Configure & Build ${TARGET_PKG} (.deb, profile=${PROFILE}) ==="
  local jobs
  jobs="$(nproc 2>/dev/null || echo 4)"

  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "DRY-RUN: TARGET_GEN=${TARGET_GEN}"
    echo "DRY-RUN: PATCH_COUNT=${#PATCHES[@]}"
    echo "DRY-RUN: PROFILE=${PROFILE}"
    echo "DRY-RUN: TARGET_PKG=${TARGET_PKG}"
    echo "DRY-RUN: TARGET_RELEASE=${TARGET_RELEASE}"
    echo "DRY-RUN: SUBLEVEL=${SUBLEVEL_OVERRIDE} LOCALVERSION='${LOCAL_SUFFIX}' (CONFIG_LOCALVERSION='')"
    echo "DRY-RUN: PKG_VERSION=${PKG_VERSION}"
    echo "DRY-RUN: SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH_VAL}"
    echo "DRY-RUN: KBUILD_BUILD_USER=builder KBUILD_BUILD_HOST=build-host"
    if [[ "$PROFILE" == "minimal-fast" ]]; then
      echo "DRY-RUN: LSMOD_FILE=${LSMOD_FILE}"
      echo "DRY-RUN: yes \"\" | make -C '${SRC_TREE}' SUBLEVEL='${SUBLEVEL_OVERRIDE}' LOCALVERSION='${LOCAL_SUFFIX}' LSMOD='${LSMOD_FILE}' localmodconfig"
      echo "DRY-RUN: re-enforce Intel Arrow Lake drivers (${MINIMAL_FAST_REQUIRED_DRIVERS[*]})"
      echo "DRY-RUN: Phase 3 modules =m (${MINIMAL_FAST_PHASE3_MODULES[*]:-none})"
      echo "DRY-RUN: disable DEBUG_INFO_DWARF5 DEBUG_INFO_COMPRESSED_ZLIB DEBUG_INFO_COMPRESSED_ZSTD GDB_SCRIPTS (keep DEBUG_INFO_BTF=y via DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT)"
      echo "DRY-RUN: KDEB_COMPRESS=zstd DPKG_DEB_COMPRESSOR_TYPE=zstd ZSTD_NBTHREADS=${jobs} DEB_BUILD_PROFILES=pkg.linux-upstream.nokerneldbg DPKG_FLAGS='-Ppkg.linux-upstream.nokerneldbg'"
    else
      echo "DRY-RUN: disable LOCALVERSION_AUTO SYSTEM_TRUSTED_KEYS SYSTEM_REVOCATION_KEYS DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT"
    fi
    for item in "${REQUIRED_CONFIGS[@]}"; do
      echo "DRY-RUN: enforce ${item}"
    done
    echo "DRY-RUN: verify kernelrelease == '${TARGET_RELEASE}'"
    echo "DRY-RUN: make -C '${SRC_TREE}' -j${jobs} SUBLEVEL='${SUBLEVEL_OVERRIDE}' LOCALVERSION='${LOCAL_SUFFIX}' KDEB_PKGVERSION='${PKG_VERSION}' bindeb-pkg"
    echo "DRY-RUN: require linux-image-${TARGET_RELEASE}_*.deb artifact -> '${OUT_DIR}/${TARGET_PKG}_${PKG_VERSION}_amd64.sha256'"
    return 0
  fi

  local base_cfg=""
  if [[ -n "${BD_KERNEL_BASE_CONFIG:-}" ]]; then
    if [[ ! -f "${BD_KERNEL_BASE_CONFIG}" ]]; then
      echo "ERROR: BD_KERNEL_BASE_CONFIG not found: ${BD_KERNEL_BASE_CONFIG}" >&2
      exit 1
    fi
    base_cfg="${BD_KERNEL_BASE_CONFIG}"
  elif [[ -f "/usr/src/linux-headers-${BASE_KVER}/.config" ]]; then
    base_cfg="/usr/src/linux-headers-${BASE_KVER}/.config"
  elif [[ -f "/boot/config-${BASE_KVER}" ]]; then
    base_cfg="/boot/config-${BASE_KVER}"
  else
    echo "ERROR: Base kernel config for ${BASE_KVER} not found" >&2
    exit 1
  fi

  mkdir -p "$OUT_DIR"
  cp -- "$base_cfg" "${SRC_TREE}/.config"

  if [[ "$PROFILE" == "minimal-fast" ]]; then
    # Run localmodconfig in a pipefail-disabled subshell so `yes` closing on
    # SIGPIPE (141) does not abort `set -euo pipefail`, while make failures propagate.
    (
      set +o pipefail
      yes "" | make -C "$SRC_TREE" SUBLEVEL="$SUBLEVEL_OVERRIDE" LOCALVERSION="$LOCAL_SUFFIX" LSMOD="$LSMOD_FILE" localmodconfig
    )
    local drv
    for drv in "${MINIMAL_FAST_REQUIRED_DRIVERS[@]}"; do
      ensure_driver_y_or_m "${SRC_TREE}/.config" "$drv"
    done
    # Phase 3: INFINIBAND first, its dependents after (order matters to olddefconfig)
    for drv in "${MINIMAL_FAST_PHASE3_MODULES[@]}"; do
      "${SRC_TREE}/scripts/config" --file "${SRC_TREE}/.config" --module "$drv"
    done
    "${SRC_TREE}/scripts/config" --file "${SRC_TREE}/.config" \
      --disable DEBUG_INFO_DWARF5 \
      --enable DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT \
      --disable DEBUG_INFO_COMPRESSED_ZLIB \
      --disable DEBUG_INFO_COMPRESSED_ZSTD \
      --disable GDB_SCRIPTS
  else
    "${SRC_TREE}/scripts/config" --file "${SRC_TREE}/.config" \
      --disable DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT
  fi

  # Pre-6.15 kernel trees define CONFIG_CRYPTO_CRC32C_INTEL; Linux 7.0+ folded
  # it into CONFIG_CRC32_ARCH + lib/crc/x86/crc32c-3way.S (enforced above).
  local -a crc32c_intel_args=()
  if [[ -f "${SRC_TREE}/arch/x86/crypto/Kconfig" ]] && \
     grep -Eq '^[[:space:]]*config[[:space:]]+CRYPTO_CRC32C_INTEL\b' "${SRC_TREE}/arch/x86/crypto/Kconfig"; then
    crc32c_intel_args=(--enable CRYPTO_CRC32C_INTEL)
    REQUIRED_CONFIGS+=("CONFIG_CRYPTO_CRC32C_INTEL=y")
  fi

  # Keep CONFIG_LOCALVERSION empty and pass LOCALVERSION once on the make cmdline
  # so scripts/setlocalversion does not double-append TARGET_RELEASE.
  "${SRC_TREE}/scripts/config" --file "${SRC_TREE}/.config" \
    --set-str LOCALVERSION "" \
    --disable LOCALVERSION_AUTO \
    --enable USB_XHCI_HCD \
    --enable USB_XHCI_DBGCAP \
    --enable USB_XHCI_DBGCAP_NET \
    --enable XDP_SOCKETS \
    --enable LIVEPATCH \
    --enable PAGE_POOL \
    --enable BPF_SYSCALL \
    --enable DEBUG_INFO_BTF \
    --enable CRYPTO_USER_API \
    --enable CRYPTO_USER_API_HASH \
    --enable CRYPTO_CRC32C \
    --enable CRC32 \
    --enable CRC32_ARCH \
    --enable CRC_OPTIMIZATIONS \
    "${crc32c_intel_args[@]}" \
    "${SCHED_EXT_ENABLE_ARGS[@]}" \
    --disable SYSTEM_TRUSTED_KEYS \
    --disable SYSTEM_REVOCATION_KEYS

  make -C "$SRC_TREE" SUBLEVEL="$SUBLEVEL_OVERRIDE" LOCALVERSION="$LOCAL_SUFFIX" olddefconfig
  verify_config_file "${SRC_TREE}/.config"

  local actual_release
  actual_release="$(make -C "$SRC_TREE" -s SUBLEVEL="$SUBLEVEL_OVERRIDE" LOCALVERSION="$LOCAL_SUFFIX" kernelrelease)"
  if [[ "$actual_release" != "$TARGET_RELEASE" ]]; then
    echo "ERROR: computed kernelrelease '${actual_release}' != expected '${TARGET_RELEASE}'" >&2
    exit 1
  fi
  echo "Verified kernelrelease=${actual_release}"

  export SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH_VAL"
  export KBUILD_BUILD_TIMESTAMP="@${SOURCE_DATE_EPOCH_VAL}"
  export KBUILD_BUILD_USER="${KBUILD_BUILD_USER:-builder}"
  export KBUILD_BUILD_HOST="${KBUILD_BUILD_HOST:-build-host}"
  export KDEB_PKGVERSION="$PKG_VERSION"
  export KBUILD_DEBARCH="amd64"
  if [[ "$PROFILE" == "minimal-fast" ]]; then
    export KDEB_COMPRESS="zstd"
    export DPKG_DEB_COMPRESSOR_TYPE="zstd"
    export ZSTD_NBTHREADS="$jobs"
    export KDEB_SOURCENAME="${KDEB_SOURCENAME:-linux-upstream}"
    export DEB_BUILD_PROFILES="pkg.${KDEB_SOURCENAME}.nokerneldbg"
    export DPKG_FLAGS="${DPKG_FLAGS:+$DPKG_FLAGS }-Ppkg.${KDEB_SOURCENAME}.nokerneldbg"
  fi

  make -C "$SRC_TREE" -j"$jobs" SUBLEVEL="$SUBLEVEL_OVERRIDE" LOCALVERSION="$LOCAL_SUFFIX" bindeb-pkg

  local parent_dir
  parent_dir="$(dirname "$SRC_TREE")"
  shopt -s nullglob
  local image_debs=("${parent_dir}/linux-image-${TARGET_RELEASE}"_*.deb)
  local valid_image_debs=()
  local cand
  for cand in "${image_debs[@]}"; do
    [[ "$(basename "$cand")" == *"-dbg_"* ]] && continue
    valid_image_debs+=("$cand")
  done
  local debs=("${parent_dir}"/linux-*"${TARGET_RELEASE}"*.deb "${parent_dir}"/linux-libc-dev*.deb)
  shopt -u nullglob
  if [[ "${#valid_image_debs[@]}" -eq 0 ]]; then
    echo "ERROR: bindeb-pkg did not emit required ${parent_dir}/linux-image-${TARGET_RELEASE}_*.deb package" >&2
    exit 1
  fi

  for deb in "${debs[@]}"; do
    cp -f -- "$deb" "${OUT_DIR}/"
  done

  local manifest="${OUT_DIR}/${TARGET_PKG}_${PKG_VERSION}_amd64.sha256"
  (
    cd "$OUT_DIR"
    sha256sum ./*.deb > "$manifest"
  )
  echo "Emitted reproducible package manifest: ${manifest}"
  cat "$manifest"
}

validate_local_artifacts

if [[ "$LIST_PATCHES" -eq 1 ]]; then
  for p in "${PATCHES[@]}"; do
    printf '%s\n' "$p"
  done
  exit 0
fi

if [[ "$DO_CHECK" -eq 1 ]]; then
  check_prereqs
fi
if [[ "$DO_FETCH" -eq 1 ]]; then
  fetch_source
fi
if [[ "$DO_PATCH" -eq 1 ]]; then
  apply_patches
fi
if [[ "$DO_BUILD" -eq 1 ]]; then
  build_deb
fi
