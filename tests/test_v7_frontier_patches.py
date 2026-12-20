# SPDX-License-Identifier: GPL-2.0-only
"""Track boylenet7 frontier kernel & host usb_dbc_net tests.

Covers:
  1. Patch 0005 clean apply (--fuzz=0) on top of boylenet6 (0001+0002+0004)
     plus Rule 7 negative control (must fail on bare upstream).
  2. Target boylenet7 C unit tests (extracted from patched xhci-dbgnet.{c,h}):
     - dbc_adaptive_coalesce, dbc_rx_zerocopy, dbc_tx_ring_depth defaults & -EINVAL
     - adaptive coalescing latency (0 us on low PPS / PTP probes) vs bulk curve
     - RX page_pool zero-copy eligibility & overflow/alignment fail-closed checks
     - multi-subframe zero-copy safety (separate rx_syncp/tx_syncp, no neighbor clobber)
     - target ethtool -S 34-counter parity (indices 0..25 preserved, 26..33 appended)
  3. Host boylenet7 C unit tests (extracted from usb_dbc_net.c):
     - opt-in defaults, -EINVAL probe validation before alloc_netdev()
     - adaptive coalescing, RX ZC eligibility, tx_ring_depth power-of-2 bounds
     - usb_dbc_v5_deliver_sf_zc() DMA-safe fresh-page-first ownership & counters
     - host ethtool -S stays pinned at 24 indices; sysfs boylenet7 group present
  4. Real Kbuild compile verification (-Wall -Werror) via check-v7-build.sh
     plus _filter_kbuild_warnings Rule 7 positive/negative control.
  5. No absolute symlinks and Rule 116 secret hygiene (with Rule 7 positive control).
"""

from __future__ import annotations

import importlib
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

b6_host: Any = importlib.import_module("test_host_usb_dbc_net")
b6_kern: Any = importlib.import_module("test_kernel_patches")
fx: Any = importlib.import_module("_usbc_harness")

REPO_ROOT = Path(__file__).resolve().parent.parent
PHASE6_DIR = REPO_ROOT / "driver" / "target"
PHASE6_PATCHES = PHASE6_DIR / "patches"
UPSTREAM_DIR = PHASE6_DIR / "upstream" / "linux-7.0.0-48"

PHASE7_DIR = REPO_ROOT / "driver" / "target"
PHASE7_PATCH = (
    PHASE7_DIR
    / "patches"
    / "0005-xhci-dbc-boylenet7-adaptive-zc-txring-pcpu.patch"
)
PHASE7_CHECK = REPO_ROOT / "scripts" / "check-v7-build.sh"
PHASE7_README = REPO_ROOT / "docs" / "v7-tuning.md"

HOST_DIR = REPO_ROOT / "driver" / "host"
HOST_C = HOST_DIR / "usb_dbc_net.c"

PATCH_1 = PHASE6_PATCHES / "0001-xhci-dbc-fix-dequeue-pointer-and-multi-segment-rings.patch"
PATCH_2 = PHASE6_PATCHES / "0002-xhci-dbc-wire-xhci-dbgnet-and-dbc-mode-sysfs.patch"
PATCH_4 = PHASE6_PATCHES / "0004-xhci-dbc-boylenet6-max-burst-param.patch"


def _apply_boylenet7_tree(tmp_path: Path) -> Path:
    assert PHASE7_PATCH.is_file(), f"missing boylenet7 patch: {PHASE7_PATCH}"
    tree = tmp_path / "b7_tree"
    for rel in ("drivers/usb/host/xhci-dbgcap.c", "drivers/usb/host/xhci-dbgcap.h"):
        dst = tree / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(UPSTREAM_DIR / rel, dst)
    for p in (PATCH_1, PATCH_2, PATCH_4, PHASE7_PATCH):
        chk = subprocess.run(
            [
                "git",
                "-C",
                str(tree),
                "apply",
                "--check",
                "--include=drivers/usb/host/xhci-dbgcap.*",
                "--include=drivers/usb/host/xhci-dbgnet.*",
                str(p),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert chk.returncode == 0, f"git apply --check failed for {p.name}:\n{chk.stderr}"
        ap = subprocess.run(
            [
                "git",
                "-C",
                str(tree),
                "apply",
                "--include=drivers/usb/host/xhci-dbgcap.*",
                "--include=drivers/usb/host/xhci-dbgnet.*",
                str(p),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert ap.returncode == 0, f"git apply failed for {p.name}:\n{ap.stderr}"
    return tree


def _extract_defines(text: str, prefix: str) -> str:
    return "\n".join(
        ln for ln in text.splitlines() if ln.startswith(f"#define {prefix}")
    ) + "\n"


def _cc_run(tmp_path: Path, name: str, code: str, *flags: str) -> str:
    gcc = shutil.which("gcc")
    if not gcc:
        pytest.skip("COULD-NOT-LOOK: gcc not available")
    src = tmp_path / f"{name}.c"
    exe = tmp_path / name
    src.write_text(code, encoding="utf-8")
    comp = subprocess.run(
        [gcc, "-O2", "-Wall", "-Wextra", "-Werror", *flags, str(src), "-o", str(exe)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert comp.returncode == 0, f"gcc failed ({name}):\n{comp.stderr}\n{comp.stdout}"
    run = subprocess.run([str(exe)], capture_output=True, text=True, check=False, timeout=30)
    assert run.returncode == 0, f"{name} exited {run.returncode}:\n{run.stderr}\n{run.stdout}"
    return run.stdout


def test_patch_0005_applies_cleanly_and_fails_on_bare_upstream(tmp_path: Path) -> None:
    """0005 applies cleanly on boylenet6 and fails closed on bare upstream (Rule 7)."""
    tree = _apply_boylenet7_tree(tmp_path)
    dbg_c = (tree / "drivers/usb/host/xhci-dbgnet.c").read_text(encoding="utf-8")
    dbg_h = (tree / "drivers/usb/host/xhci-dbgnet.h").read_text(encoding="utf-8")

    # Wire ABI BUILD_BUG_ON invariants & single GSO partial-csum site stay intact
    assert "BUILD_BUG_ON(sizeof(struct dbc_net_v4_hdr) != 14);" in dbg_c
    assert "BUILD_BUG_ON(sizeof(struct dbc_net_v5_sf_hdr) != 16);" in dbg_c
    assert "BUILD_BUG_ON(sizeof(struct dbc_net_v5_sub_hdr) != 12);" in dbg_c
    assert fx.partial_csum_sites_gso_only(dbg_c) == 1

    # Separate RX and TX u64_stats_sync seqcounts inside per-CPU struct (no preemption race)
    pcpu = fx._extract_struct(dbg_h, "dbc_net_pcpu_stats")
    assert "struct u64_stats_sync rx_syncp;" in pcpu
    assert "struct u64_stats_sync tx_syncp;" in pcpu

    # Rule 7 negative control: applying 0005 onto bare upstream WITHOUT 0001+0002 must fail
    bare = tmp_path / "bare"
    (bare / "drivers/usb/host").mkdir(parents=True)
    for rel in ("drivers/usb/host/xhci-dbgcap.c", "drivers/usb/host/xhci-dbgcap.h"):
        shutil.copy2(UPSTREAM_DIR / rel, bare / rel)
    bad = subprocess.run(
        ["git", "-C", str(bare), "apply", "--check", str(PHASE7_PATCH)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad.returncode != 0, "positive control: 0005 must not apply onto bare upstream"


def test_target_boylenet7_params_bounds_adaptive_and_zc(tmp_path: Path) -> None:
    """Execute real C extracted from patched xhci-dbgnet.{c,h}."""
    tree = _apply_boylenet7_tree(tmp_path)
    dbg_c = (tree / "drivers/usb/host/xhci-dbgnet.c").read_text(encoding="utf-8")
    dbg_h = (tree / "drivers/usb/host/xhci-dbgnet.h").read_text(encoding="utf-8")

    # Default-off backwards compatibility
    assert "static unsigned int dbc_adaptive_coalesce_param;" in dbg_c
    assert "static unsigned int dbc_rx_zerocopy_param;" in dbg_c
    assert "static unsigned int dbc_tx_ring_depth_param;" in dbg_c
    assert "module_param_cb(dbc_adaptive_coalesce," in dbg_c
    assert "module_param_cb(dbc_rx_zerocopy," in dbg_c
    assert "module_param_cb(dbc_tx_ring_depth," in dbg_c

    # Per-CPU stats allocated in probe and freed on remove/error
    probe = b6_kern._extract_c_func(dbg_c, "xhci_dbc_net_probe")
    rem = b6_kern._extract_c_func(dbg_c, "xhci_dbc_net_remove")
    assert "alloc_percpu(struct dbc_net_pcpu_stats)" in probe
    assert "u64_stats_init(&s->rx_syncp);" in probe
    assert "u64_stats_init(&s->tx_syncp);" in probe
    assert "free_percpu(p->pcpu_stats);" in rem

    # Target multi-subframe ZC safety: never pass shared page into dbc_net_deliver_frame
    # when nr > 1 (it writes synthetic ETH_HLEN at pkt_ptr - 14!).
    dsf = b6_kern._extract_c_func(dbg_c, "dbc_net_v5_deliver_sf")
    assert "dbc_net_v5_rx_zc_slice(" in dsf
    assert "page_pool_recycle_direct(p->rx_pool, page);" in dsf

    # Target ethtool -S parity: 0..25 untouched, 26..33 appended (34 total)
    gs_body = dbg_c.split(
        "static const char dbc_net_gstrings[][ETH_GSTRING_LEN] = {", 1
    )[1].split("};", 1)[0]
    names = re.findall(r'"(\w+)"', gs_body)
    assert len(names) == 34, f"expected 34 target stats, got {len(names)}: {names}"
    assert names[4] == "wire_mode"
    assert names[10] == "tx_evt_short_residual"
    assert names[25] == "tx_td_unaligned"
    assert names[26:] == [
        "rx_zc_hits",
        "rx_zc_fallbacks",
        "tx_bounce_hits",
        "tx_bounce_fallbacks",
        "adaptive_coalesce_us",
        "adapt_coalesce_holds",
        "adapt_coalesce_flushes",
        "tx_ring_depth",
    ]

    # Compile and execute real C param setters + pure frontier helpers
    defs = (
        _extract_defines(dbg_h, "DBC_NET_V5_ALIGN")
        + _extract_defines(dbg_h, "DBC_NET_RX_HEADROOM")
        + _extract_defines(dbg_h, "DBC_NET_TX_POOL_SIZE")
        + _extract_defines(dbg_h, "DBC_NET_ADAPT_")
        + _extract_defines(dbg_h, "DBC_NET_RX_ZC_")
        + _extract_defines(dbg_h, "DBC_NET_TX_RING_DEPTH_")
    )
    funcs = "".join(
        b6_kern._extract_c_func(dbg_c, fn)
        for fn in (
            "dbc_net_bounded_uint_set",
            "dbc_net_bool_param_set",
            "dbc_net_tx_ring_depth_valid",
            "dbc_net_tx_ring_depth_resolve",
            "dbc_net_tx_ring_depth_set",
            "dbc_net_adaptive_coalesce_us",
            "dbc_net_rx_zc_eligible",
        )
    )
    main = r"""
#define clamp_t(t, v, lo, hi) ((t)(v) < (t)(lo) ? (t)(lo) : ((t)(v) > (t)(hi) ? (t)(hi) : (t)(v)))
#define is_power_of_2(n) ((n) != 0 && (((n) & ((n) - 1)) == 0))
static unsigned int g_adapt, g_zc, g_depth;
int main(void)
{
    struct kernel_param kp_a = { .arg = &g_adapt };
    struct kernel_param kp_z = { .arg = &g_zc };
    struct kernel_param kp_d = { .arg = &g_depth };

    /* bool param bounds */
    if (dbc_net_bool_param_set("0", &kp_a) != 0 || g_adapt != 0) return 1;
    if (dbc_net_bool_param_set("1", &kp_a) != 0 || g_adapt != 1) return 2;
    if (dbc_net_bool_param_set("2", &kp_a) != -EINVAL || g_adapt != 1) return 3;
    if (dbc_net_bool_param_set("-1", &kp_a) != -EINVAL || g_adapt != 1) return 4;
    if (dbc_net_bool_param_set("yes", &kp_a) != -EINVAL || g_adapt != 1) return 5;
    if (dbc_net_bool_param_set("1", &kp_z) != 0 || g_zc != 1) return 6;
    if (dbc_net_bool_param_set("9", &kp_z) != -EINVAL || g_zc != 1) return 7;

    /* tx_ring_depth power-of-2 bounds (0 or 64..1024) */
    unsigned int ok_depths[] = { 0, 64, 128, 256, 512, 1024 };
    for (size_t i = 0; i < ARRAY_SIZE(ok_depths); i++) {
        char buf[16];
        snprintf(buf, sizeof(buf), "%u", ok_depths[i]);
        if (dbc_net_tx_ring_depth_set(buf, &kp_d) != 0 || g_depth != ok_depths[i])
            return 10 + (int)i;
    }
    const char *bad_depths[] = { "1", "32", "63", "65", "96", "192", "300", "1023", "2048", "-1", "bad" };
    for (size_t i = 0; i < ARRAY_SIZE(bad_depths); i++) {
        if (dbc_net_tx_ring_depth_set(bad_depths[i], &kp_d) != -EINVAL || g_depth != 1024)
            return 20 + (int)i;
    }
    if (dbc_net_tx_ring_depth_resolve(0) != 256U) return 31;
    if (dbc_net_tx_ring_depth_resolve(512) != 512U) return 32;
    if (dbc_net_tx_ring_depth_resolve(96) != 256U) return 33;

    /* adaptive coalesce: off=0 always; low PPS or small PTP frame=0 us; bulk=80 us */
    if (dbc_net_adaptive_coalesce_us(50000, 1500, 8, false) != 0) return 40;
    if (dbc_net_adaptive_coalesce_us(0, 1500, 8, true) != 0) return 41;
    if (dbc_net_adaptive_coalesce_us(1500, 1500, 8, true) != 0) return 42;
    if (dbc_net_adaptive_coalesce_us(50000, 64, 8, true) != 0) return 43;
    if (dbc_net_adaptive_coalesce_us(50000, 256, 8, true) != 0) return 44;
    u32 mid_lo = dbc_net_adaptive_coalesce_us(10000, 1400, 1, true);
    if (mid_lo == 0 || mid_lo > 40U) return 45;
    u32 mid_hi = dbc_net_adaptive_coalesce_us(15000, 1400, 4, true);
    if (mid_hi <= 20U || mid_hi > 80U) return 46;
    if (dbc_net_adaptive_coalesce_us(25000, 1024, 2, true) != 80U) return 47;
    if (dbc_net_adaptive_coalesce_us(100000, 63000, 16, true) != 80U) return 48;

    /* RX zero-copy eligibility: disabled, bounds, alignment, XDP, overflow */
    if (dbc_net_rx_zc_eligible(false, true, false, false, 288, 2048, 65536)) return 50;
    if (dbc_net_rx_zc_eligible(true, false, false, false, 288, 2048, 65536)) return 51;
    if (dbc_net_rx_zc_eligible(true, true, true, false, 288, 2048, 65536)) return 52;
    if (!dbc_net_rx_zc_eligible(true, true, true, true, 288, 2048, 65536)) return 53;
    if (dbc_net_rx_zc_eligible(true, true, false, false, 288, 1023, 65536)) return 54;
    if (dbc_net_rx_zc_eligible(true, true, false, false, 287, 2048, 65536)) return 55;
    if (dbc_net_rx_zc_eligible(true, true, false, false, 289, 2048, 65536)) return 56;
    if (dbc_net_rx_zc_eligible(true, true, false, false, 65536 - 1024, 2048, 65536)) return 57;
    if (dbc_net_rx_zc_eligible(true, true, false, false, 0xFFFFFFF0U, 2048, 65536)) return 58;
    if (!dbc_net_rx_zc_eligible(true, true, false, false, 288, 1024, 65536)) return 59;
    if (!dbc_net_rx_zc_eligible(true, true, false, false, 288, 65536 - 288, 65536)) return 60;

    printf("TARGET_B7_OK\n");
    return 0;
}
"""
    code = (
        b6_kern.COMMON_SHIM
        + defs
        + "#define clamp_t(t, v, lo, hi) ((t)(v) < (t)(lo) ? (t)(lo) : ((t)(v) > (t)(hi) ? (t)(hi) : (t)(v)))\n"
        + "#define is_power_of_2(n) ((n) != 0 && (((n) & ((n) - 1)) == 0))\n"
        + funcs
        + main.split("static unsigned int g_adapt", 1)[0].replace(
            "#define clamp_t", "//"
        ).replace("#define is_power_of_2", "//")
        + "static unsigned int g_adapt"
        + main.split("static unsigned int g_adapt", 1)[1]
    )
    out = _cc_run(
        tmp_path,
        "target_b7_helpers",
        code,
        "-Wno-unused-function",
    )
    assert out.strip() == "TARGET_B7_OK"


def test_host_boylenet7_params_sysfs_and_bounds(tmp_path: Path) -> None:
    """Host usb_dbc_net.c opt-in defaults, -EINVAL probe gates, sysfs group & 24-stat parity."""
    h = HOST_C.read_text(encoding="utf-8")

    # Defaults stay 0 (100% boylenet6 backwards compatible)
    assert "static unsigned int dbc_adaptive_coalesce;" in h
    assert "static unsigned int dbc_rx_zerocopy;" in h
    assert "static unsigned int dbc_tx_ring_depth;" in h
    assert "module_param_cb(dbc_adaptive_coalesce," in h
    assert "module_param_cb(dbc_rx_zerocopy," in h
    assert "module_param_cb(dbc_tx_ring_depth," in h

    # Fail-closed -EINVAL in usb_dbc_probe() BEFORE alloc_netdev()
    probe = fx._extract_c_func(h, "usb_dbc_probe")
    alloc_pos = probe.index("alloc_netdev(")
    for call in (
        "dbc_adaptive_coalesce_valid(dbc_adaptive_coalesce)",
        "dbc_rx_zerocopy_valid(dbc_rx_zerocopy)",
        "dbc_tx_ring_depth_valid(dbc_tx_ring_depth)",
    ):
        assert call in probe, f"missing {call} in usb_dbc_probe()"
        pos = probe.index(call)
        assert pos < alloc_pos, f"{call} must run before alloc_netdev()"
        block = probe[pos : probe.index("}", pos)]
        assert "return -EINVAL;" in block

    # Separate rx_syncp / tx_syncp per-CPU stats + sysfs boylenet7 group (not stomping sysfs_groups[0])
    assert "netdev->sysfs_groups[0] =" not in h
    assert 'sysfs_create_group(&netdev->dev.kobj, &dbc_b7_attr_group)' in h
    assert 'sysfs_remove_group(&netdev->dev.kobj, &dbc_b7_attr_group)' in h
    pcpu = fx._extract_struct(h, "dbc_pcpu_stats")
    assert "struct u64_stats_sync rx_syncp;" in pcpu
    assert "struct u64_stats_sync tx_syncp;" in pcpu
    for attr in (
        "rx_zc_hits",
        "rx_zc_fallbacks",
        "tx_bounce_hits",
        "tx_bounce_fallbacks",
        "adaptive_coalesce_us",
        "adapt_coalesce_holds",
        "adapt_coalesce_flushes",
        "tx_ring_depth",
        "adaptive_coalesce",
        "rx_zerocopy",
    ):
        assert f"dev_attr_{attr}" in h or f"__ATTR_RO({attr})" in h, f"missing sysfs attr {attr}"

    # ethtool -S remains pinned at exact 24 entries for boylenet6 compatibility
    hb = h.split("static const char usb_dbc_stats[][ETH_GSTRING_LEN] = {", 1)[1].split("};", 1)[0]
    assert len(re.findall(r'"(\w+)"', hb)) == 24

    # Execute real C bounds, param setter & adaptive-window tests
    funcs = "".join(
        fx._extract_c_func(h, fn)
        for fn in (
            "dbc_adaptive_coalesce_valid",
            "dbc_rx_zerocopy_valid",
            "dbc_tx_ring_depth_valid",
            "dbc_b7_tx_ring_depth_set",
            "dbc_adaptive_coalesce_calc_us",
            "dbc_rx_zc_eligible",
        )
    )
    setter_shim = r"""
#include <limits.h>
struct kernel_param { void *arg; };
#define is_power_of_2(n) ((n) != 0 && (((n) & ((n) - 1)) == 0))
static inline int kstrtouint(const char *s, unsigned int base, unsigned int *res)
{
    char *end = NULL;
    unsigned long long val;
    if (!s || !*s || *s == '-' || *s == '+') return -EINVAL;
    errno = 0;
    val = strtoull(s, &end, (int)base);
    if (errno == ERANGE || val > UINT_MAX) return -ERANGE;
    if (end == s) return -EINVAL;
    if (*end == '\n') end++;
    if (*end != '\0') return -EINVAL;
    *res = (unsigned int)val;
    return 0;
}
"""
    code = (
        fx.HOST_SHIM
        + setter_shim
        + fx._host_defines(h)
        + funcs
        + r"""
int main(void)
{
    if (!dbc_adaptive_coalesce_valid(0) || !dbc_adaptive_coalesce_valid(1)) return 1;
    if (dbc_adaptive_coalesce_valid(2) || dbc_adaptive_coalesce_valid(99)) return 2;
    if (!dbc_rx_zerocopy_valid(0) || !dbc_rx_zerocopy_valid(1)) return 3;
    if (dbc_rx_zerocopy_valid(2)) return 4;

    /* host tx_ring_depth: 0 or power-of-2 in 16..64 (bounded by DBC_TX_SPSC_SIZE=64) */
    if (!dbc_tx_ring_depth_valid(0) || !dbc_tx_ring_depth_valid(16) ||
        !dbc_tx_ring_depth_valid(32) || !dbc_tx_ring_depth_valid(64)) return 5;
    unsigned int bad[] = { 1, 8, 15, 17, 24, 48, 63, 65, 128, 256 };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        if (dbc_tx_ring_depth_valid(bad[i])) return 10 + (int)i;
    }

    /* module_param_cb setter rejects invalid values with -EINVAL without mutating arg */
    unsigned int depth = 999U;
    struct kernel_param kp = { .arg = &depth };
    const char *ok_s[] = { "0", "16", "32", "64" };
    unsigned int ok_v[] = { 0U, 16U, 32U, 64U };
    for (size_t i = 0; i < sizeof(ok_s) / sizeof(ok_s[0]); i++) {
        if (dbc_b7_tx_ring_depth_set(ok_s[i], &kp) != 0 || depth != ok_v[i])
            return 50 + (int)i;
    }
    const char *bad_s[] = { "1", "15", "17", "63", "65", "128", "-1", "bad" };
    for (size_t i = 0; i < sizeof(bad_s) / sizeof(bad_s[0]); i++) {
        if (dbc_b7_tx_ring_depth_set(bad_s[i], &kp) != -EINVAL || depth != 64U)
            return 60 + (int)i;
    }

    /* mode=0 keeps exact base_us capped at DBC_MAX_COALESCE_US */
    if (dbc_adaptive_coalesce_calc_us(0, 25, 50000, 1500, 8) != 25U) return 30;
    if (dbc_adaptive_coalesce_calc_us(0, 500, 50000, 1500, 8) != 200U) return 31;
    /* mode=1: 0 us on low PPS / small PTP frame, 80 us on bulk */
    if (dbc_adaptive_coalesce_calc_us(1, 25, 500, 1500, 8) != 0U) return 32;
    if (dbc_adaptive_coalesce_calc_us(1, 25, 40000, 128, 8) != 0U) return 33;
    if (dbc_adaptive_coalesce_calc_us(1, 25, 40000, 1500, 4) != 80U) return 34;
    if (dbc_adaptive_coalesce_calc_us(1, 150, 40000, 1500, 4) != 100U) return 35;

    /* RX ZC eligibility */
    if (dbc_rx_zc_eligible(0, true, false, false, 28, 2048, 65536)) return 40;
    if (dbc_rx_zc_eligible(1, true, false, false, 27, 2048, 65536)) return 41;
    if (dbc_rx_zc_eligible(1, true, false, false, 28, 1023, 65536)) return 42;
    if (dbc_rx_zc_eligible(1, true, false, false, 0xFFFFFFF0U, 2048, 65536)) return 43;
    if (!dbc_rx_zc_eligible(1, true, false, false, 28, 1024, 65536)) return 44;

    printf("HOST_B7_OK\n");
    return 0;
}
"""
    )
    out = _cc_run(
        tmp_path,
        "host_b7_helpers",
        code,
        "-Wno-unused-variable",
        "-Wno-unused-function",
    )
    assert out.strip() == "HOST_B7_OK"


def test_host_v5_zc_slice_dma_safe_ownership(tmp_path: Path) -> None:
    """Compile and execute usb_dbc_v5_deliver_sf_zc() proving deferred fresh-page allocation."""
    h = HOST_C.read_text(encoding="utf-8")
    defs = fx._host_defines(h)
    structs = "\n".join(
        fx._extract_struct(h, n)
        for n in (
            "dbc_net_v4_hdr",
            "dbc_net_v5_sf_hdr",
            "dbc_net_v5_sub_hdr",
            "dbc_rx_meta",
            "dbc_urb_slot",
            "dbc_tx_spsc",
            "usb_dbc_net",
        )
    )
    shim = r"""
#define MAX_SKB_FRAGS 17U
#define PAGE_SIZE 4096U
#define max_t(t, a, b) ((t)(a) > (t)(b) ? (t)(a) : (t)(b))
#define ALIGN(x, a) (((x) + ((a) - 1U)) & ~((a) - 1U))
#define rcu_access_pointer(p) (p)
struct page { int id; long pp_ref; u8 data[65536]; };
static struct page g_pool_pages[4];
static int g_pool_next, g_pool_fail, g_alloc_attempts, g_allocs, g_recycled;
static int g_delivered_copy, g_delivered_frag;
static int g_rx_zc_calls, g_rx_zc_allocs, g_rx_zc_return;
static u64 g_zc_hits, g_zc_fallbacks;
static inline struct page *page_pool_dev_alloc_pages(struct page_pool *pp)
{
    (void)pp;
    g_alloc_attempts++;
    if (g_pool_fail || g_pool_next >= 4) return NULL;
    struct page *pg = &g_pool_pages[g_pool_next++];
    pg->pp_ref = 1;
    g_allocs++;
    return pg;
}
static inline void page_pool_ref_page(struct page *pg) { pg->pp_ref++; }
static inline void page_pool_recycle_direct(struct page_pool *pp, struct page *pg)
{ (void)pp; pg->pp_ref--; g_recycled++; }
static inline void *page_address(struct page *pg) { return pg->data; }
static inline dma_addr_t page_pool_get_dma_addr(struct page *pg) { return (dma_addr_t)(uintptr_t)pg->data; }
static inline void skb_add_rx_frag(struct sk_buff *s, int i, struct page *pg, int off, int sz, unsigned int ts)
{ (void)s; (void)i; (void)pg; (void)off; (void)sz; (void)ts; g_delivered_frag++; }
static inline void skb_mark_for_recycle(struct sk_buff *s) { (void)s; }
static inline void usb_dbc_v5_rx_set_gso(struct sk_buff *s, const struct dbc_rx_meta *m) { (void)s; (void)m; }
static inline bool usb_dbc_v5_rx_zc(struct usb_dbc_net *p, struct dbc_urb_slot *s, u32 off, u32 plen, const struct dbc_rx_meta *m)
{
    (void)off; (void)plen; (void)m;
    g_rx_zc_calls++;
    if (!g_rx_zc_return) return false;
    struct page *np = page_pool_dev_alloc_pages(p->rx_pool);
    if (!np) return false;
    g_rx_zc_allocs++;
    s->page = np;
    s->buf = np->data;
    s->dma = page_pool_get_dma_addr(np);
    g_delivered_frag++;
    return true;
}
static inline void usb_dbc_rx_deliver_skb(struct usb_dbc_net *p, struct sk_buff *s) { (void)p; free(s->head); free(s); }
static inline void usb_dbc_deliver_l3(struct usb_dbc_net *p, const u8 *pkt, u32 plen, const struct dbc_rx_meta *m)
{ (void)p; (void)pkt; (void)plen; (void)m; g_delivered_copy++; }
static inline void dbc_b7_rx_stat_inc(struct usb_dbc_net *p, bool hit)
{ (void)p; if (hit) g_zc_hits++; else g_zc_fallbacks++; }
"""
    funcs = "".join(
        fx._extract_c_func(h, fn)
        for fn in (
            "dbc_rx_zc_eligible",
            "usb_dbc_v5_rx_zc_slice",
            "usb_dbc_v5_deliver_sf_zc",
        )
    )
    main = r"""
static void build_sf1(u8 *buf, u16 seq, u32 l0, u8 flags0, u8 gso_type0)
{
    memset(buf, 0, 65536);
    struct dbc_net_v5_sf_hdr *sf = (struct dbc_net_v5_sf_hdr *)buf;
    sf->magic = cpu_to_be16(DBC_NET_V5_MAGIC);
    sf->version = DBC_NET_V5_VERSION;
    sf->hdr_len = sizeof(*sf);
    sf->nr_frames = cpu_to_be16(1);
    sf->seq = cpu_to_be16(seq);
    u32 off = sizeof(*sf);
    struct dbc_net_v5_sub_hdr *s0 = (struct dbc_net_v5_sub_hdr *)(buf + off);
    s0->len = cpu_to_be32(l0);
    s0->flags = flags0;
    s0->gso_type = gso_type0;
    buf[off + sizeof(*s0)] = 0x45;
    sf->total_len = cpu_to_be32(off + sizeof(*s0) + l0);
}
static void build_sf2(u8 *buf, u16 seq, u32 l0, u8 flags0, u8 gso_type0,
                      u32 l1, u8 flags1, u8 gso_type1)
{
    memset(buf, 0, 65536);
    struct dbc_net_v5_sf_hdr *sf = (struct dbc_net_v5_sf_hdr *)buf;
    sf->magic = cpu_to_be16(DBC_NET_V5_MAGIC);
    sf->version = DBC_NET_V5_VERSION;
    sf->hdr_len = sizeof(*sf);
    sf->nr_frames = cpu_to_be16(2);
    sf->seq = cpu_to_be16(seq);
    u32 off = sizeof(*sf);
    struct dbc_net_v5_sub_hdr *s0 = (struct dbc_net_v5_sub_hdr *)(buf + off);
    s0->len = cpu_to_be32(l0);
    s0->flags = flags0;
    s0->gso_type = gso_type0;
    buf[off + sizeof(*s0)] = 0x45;
    off += sizeof(*s0) + l0;
    off = DBC_NET_V5_PAD(off);
    struct dbc_net_v5_sub_hdr *s1 = (struct dbc_net_v5_sub_hdr *)(buf + off);
    s1->len = cpu_to_be32(l1);
    s1->flags = flags1;
    s1->gso_type = gso_type1;
    buf[off + sizeof(*s1)] = 0x45;
    sf->total_len = cpu_to_be32(off + sizeof(*s1) + l1);
}
static void reset_case(struct usb_dbc_net *pr, struct dbc_urb_slot *slot, struct page *orig)
{
    memset(g_pool_pages, 0, sizeof(g_pool_pages));
    g_pool_next = 0; g_pool_fail = 0; g_alloc_attempts = 0; g_allocs = 0; g_recycled = 0;
    g_delivered_copy = 0; g_delivered_frag = 0;
    g_rx_zc_calls = 0; g_rx_zc_allocs = 0; g_rx_zc_return = 0;
    g_zc_hits = 0; g_zc_fallbacks = 0; g_skb_fail_remaining = 0;
    pr->xdp_prog = NULL;
    orig->pp_ref = 1; slot->page = orig; slot->buf = orig->data; slot->buf_size = 65536;
}
int main(void)
{
    struct usb_dbc_net pr;
    struct dbc_urb_slot slot;
    struct page orig;
    memset(&pr, 0, sizeof(pr)); memset(&slot, 0, sizeof(slot)); memset(&orig, 0, sizeof(orig));
    pr.rx_zerocopy = 1; pr.rx_pp_truesize = 65536; pr.urb_buf_size = 65536;

    /* 1. Multi-subframe aligned ZC: both 2048 B subframes delivered as frags, orig swapped to fresh */
    reset_case(&pr, &slot, &orig);
    build_sf2(orig.data, 10, 2048, 0, 0, 2048, 0, 0);
    usb_dbc_v5_deliver_sf_zc(&pr, orig.data, &slot);
    if (g_alloc_attempts != 1 || g_allocs != 1) return 1;
    if (g_delivered_frag != 2 || g_delivered_copy != 0) return 2;
    if (g_zc_hits != 2 || g_zc_fallbacks != 0) return 3;
    if (slot.page != &g_pool_pages[0] || g_pool_pages[0].pp_ref != 1) return 4;
    if (orig.pp_ref != 2) return 5; /* 2 skbs hold orig, driver dropped original ref via recycle */
    if (g_recycled != 1) return 6;

    /* 2. Fresh-page OOM: single alloc attempt, 0 slices taken, orig untouched, 2 fallbacks */
    reset_case(&pr, &slot, &orig);
    g_pool_fail = 1;
    build_sf2(orig.data, 11, 2048, 0, 0, 2048, 0, 0);
    usb_dbc_v5_deliver_sf_zc(&pr, orig.data, &slot);
    if (g_alloc_attempts != 1 || g_allocs != 0 || g_recycled != 0) return 10;
    if (g_delivered_frag != 0 || g_delivered_copy != 2) return 11;
    if (g_zc_hits != 0 || g_zc_fallbacks != 2) return 12;
    if (slot.page != &orig || orig.pp_ref != 1) return 13;

    /* 3. Small multi-subframe (< 1024 B): 0 page_pool allocs/recycles, orig untouched, 2 fallbacks */
    reset_case(&pr, &slot, &orig);
    build_sf2(orig.data, 12, 256, 0, 0, 512, 0, 0);
    usb_dbc_v5_deliver_sf_zc(&pr, orig.data, &slot);
    if (g_alloc_attempts != 0 || g_allocs != 0 || g_recycled != 0) return 20;
    if (g_delivered_frag != 0 || g_delivered_copy != 2) return 21;
    if (g_zc_hits != 0 || g_zc_fallbacks != 2) return 22;
    if (slot.page != &orig || orig.pp_ref != 1) return 23;

    /* 4. Small single-subframe ACK (< 1024 B): 0 page_pool allocs/recycles */
    reset_case(&pr, &slot, &orig);
    build_sf1(orig.data, 13, 64, 0, 0);
    usb_dbc_v5_deliver_sf_zc(&pr, orig.data, &slot);
    if (g_alloc_attempts != 0 || g_allocs != 0 || g_recycled != 0) return 30;
    if (g_delivered_frag != 0 || g_delivered_copy != 1) return 31;
    if (g_zc_hits != 0 || g_zc_fallbacks != 1) return 32;
    if (slot.page != &orig || orig.pp_ref != 1) return 33;

    /* 5. Single-subframe GSO ZC hit: 0 redundant fresh allocs/recycles inside deliver_sf_zc */
    reset_case(&pr, &slot, &orig);
    g_rx_zc_return = 1;
    build_sf1(orig.data, 14, 16384, DBC_NET_V5_F_GSO, DBC_NET_V5_GSO_TCPV4);
    usb_dbc_v5_deliver_sf_zc(&pr, orig.data, &slot);
    if (g_rx_zc_calls != 1 || g_rx_zc_allocs != 1) return 40;
    if (g_alloc_attempts != 1 || g_allocs != 1 || g_recycled != 0) return 41;
    if (g_delivered_frag != 1 || g_delivered_copy != 0) return 42;
    if (g_zc_hits != 1 || g_zc_fallbacks != 0) return 43;
    if (slot.page != &g_pool_pages[0] || g_pool_pages[0].pp_ref != 1 || orig.pp_ref != 1) return 44;

    /* 6. Single-subframe GSO fallback (rx_zc returns false): 0 wasted fresh allocs/recycles */
    reset_case(&pr, &slot, &orig);
    g_rx_zc_return = 0;
    build_sf1(orig.data, 15, 4096, DBC_NET_V5_F_GSO, DBC_NET_V5_GSO_TCPV4);
    usb_dbc_v5_deliver_sf_zc(&pr, orig.data, &slot);
    if (g_rx_zc_calls != 1 || g_rx_zc_allocs != 0) return 50;
    if (g_alloc_attempts != 0 || g_allocs != 0 || g_recycled != 0) return 51;
    if (g_delivered_frag != 0 || g_delivered_copy != 1) return 52;
    if (g_zc_hits != 0 || g_zc_fallbacks != 1) return 53;
    if (slot.page != &orig || orig.pp_ref != 1) return 54;

    /* 7. Multi-subframe mixed (256 B ACK + 2048 B non-GSO): deferred single alloc, clean swap */
    reset_case(&pr, &slot, &orig);
    build_sf2(orig.data, 16, 256, 0, 0, 2048, 0, 0);
    usb_dbc_v5_deliver_sf_zc(&pr, orig.data, &slot);
    if (g_alloc_attempts != 1 || g_allocs != 1 || g_recycled != 1) return 60;
    if (g_delivered_frag != 1 || g_delivered_copy != 1) return 61;
    if (g_zc_hits != 1 || g_zc_fallbacks != 1) return 62;
    if (slot.page != &g_pool_pages[0] || g_pool_pages[0].pp_ref != 1 || orig.pp_ref != 1) return 63;

    /* 8. Multi-subframe mixed (GSO 4096 B + 2048 B non-GSO): deferred past GSO subframe */
    reset_case(&pr, &slot, &orig);
    build_sf2(orig.data, 17, 4096, DBC_NET_V5_F_GSO, DBC_NET_V5_GSO_TCPV4, 2048, 0, 0);
    usb_dbc_v5_deliver_sf_zc(&pr, orig.data, &slot);
    if (g_rx_zc_calls != 0 || g_alloc_attempts != 1 || g_allocs != 1 || g_recycled != 1) return 70;
    if (g_delivered_frag != 1 || g_delivered_copy != 1) return 71;
    if (g_zc_hits != 1 || g_zc_fallbacks != 1) return 72;
    if (slot.page != &g_pool_pages[0] || g_pool_pages[0].pp_ref != 1 || orig.pp_ref != 1) return 73;

    /* 9. Multi-subframe napi_alloc_skb failure on all subframes: fresh recycled, zero leak */
    reset_case(&pr, &slot, &orig);
    g_skb_fail_remaining = 2;
    build_sf2(orig.data, 18, 2048, 0, 0, 2048, 0, 0);
    usb_dbc_v5_deliver_sf_zc(&pr, orig.data, &slot);
    if (g_alloc_attempts != 1 || g_allocs != 1 || g_recycled != 1) return 80;
    if (g_pool_pages[0].pp_ref != 0) return 81;
    if (g_delivered_frag != 0 || g_delivered_copy != 2) return 82;
    if (g_zc_hits != 0 || g_zc_fallbacks != 2) return 83;
    if (slot.page != &orig || orig.pp_ref != 1) return 84;

    /* 10. Multi-subframe napi_alloc_skb fails on subframe 0, succeeds on subframe 1: reuses fresh */
    reset_case(&pr, &slot, &orig);
    g_skb_fail_remaining = 1;
    build_sf2(orig.data, 19, 2048, 0, 0, 2048, 0, 0);
    usb_dbc_v5_deliver_sf_zc(&pr, orig.data, &slot);
    if (g_alloc_attempts != 1 || g_allocs != 1 || g_recycled != 1) return 90;
    if (g_pool_pages[0].pp_ref != 1 || orig.pp_ref != 1) return 91;
    if (g_delivered_frag != 1 || g_delivered_copy != 1) return 92;
    if (g_zc_hits != 1 || g_zc_fallbacks != 1) return 93;
    if (slot.page != &g_pool_pages[0]) return 94;

    /* 11. XDP attached on non-GSO multi-subframe: 0 page_pool allocs/recycles */
    reset_case(&pr, &slot, &orig);
    pr.xdp_prog = (struct bpf_prog *)(uintptr_t)1;
    build_sf2(orig.data, 20, 2048, 0, 0, 2048, 0, 0);
    usb_dbc_v5_deliver_sf_zc(&pr, orig.data, &slot);
    if (g_alloc_attempts != 0 || g_allocs != 0 || g_recycled != 0) return 100;
    if (g_delivered_frag != 0 || g_delivered_copy != 2) return 101;
    if (g_zc_hits != 0 || g_zc_fallbacks != 2) return 102;
    if (slot.page != &orig || orig.pp_ref != 1) return 103;

    /* 12. Carry-buffer path (slot == NULL): 0 page_pool allocs/recycles */
    reset_case(&pr, &slot, &orig);
    build_sf2(orig.data, 21, 2048, 0, 0, 2048, 0, 0);
    usb_dbc_v5_deliver_sf_zc(&pr, orig.data, NULL);
    if (g_alloc_attempts != 0 || g_allocs != 0 || g_recycled != 0) return 110;
    if (g_delivered_frag != 0 || g_delivered_copy != 2) return 111;
    if (g_zc_hits != 0 || g_zc_fallbacks != 2) return 112;

    printf("HOST_ZC_OWNERSHIP_OK\n");
    return 0;
}
"""
    raw_shim = fx.HOST_SHIM.replace(
        "static inline struct sk_buff *napi_alloc_skb(struct napi_struct *n, unsigned int len)\n{ (void)n; ",
        "static int g_skb_fail_remaining;\n"
        "static inline struct sk_buff *napi_alloc_skb(struct napi_struct *n, unsigned int len)\n"
        "{ (void)n; if (g_skb_fail_remaining > 0) { g_skb_fail_remaining--; return NULL; } ",
    )
    assert "if (g_skb_fail_remaining > 0)" in raw_shim
    # Remove duplicate minimal struct definitions already provided in shim
    code = raw_shim + defs + structs + shim + funcs + main
    code = code.replace("struct page { int x; };", "")
    out = _cc_run(
        tmp_path,
        "host_zc_ownership",
        code,
        "-Wno-unused-variable",
        "-Wno-unused-function",
        "-Wno-sign-compare",
    )
    assert out.strip() == "HOST_ZC_OWNERSHIP_OK"


def test_kbuild_check_boylenet7_and_warning_filter() -> None:
    """Run check-v7-build.sh (--require-kbuild when headers exist) + warning filter control."""
    # Rule 7 positive/negative control on _filter_kbuild_warnings
    b6_host.test_filter_kbuild_warnings_rule7()

    assert PHASE7_CHECK.is_file()
    kdir = Path(f"/lib/modules/{os.uname().release}/build")
    cmd = [str(PHASE7_CHECK)]
    if (kdir / "Makefile").is_file():
        cmd.append("--require-kbuild")
    res = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=240)
    assert res.returncode == 0, f"check-v7-build.sh failed:\n{res.stdout}\n{res.stderr}"
    assert "PASS: applied 0001 + 0002 + 0004 + 0005 (--fuzz=0)" in res.stdout
    if (kdir / "Makefile").is_file():
        assert "PASS: compiled patched xhci-dbgnet.o" in res.stdout
        assert "PASS: compiled usb_dbc_net.ko" in res.stdout
        warns = b6_host._filter_kbuild_warnings(res.stdout + res.stderr)
        assert warns == [], "unexpected Kbuild warnings:\n" + "\n".join(warns)


def test_no_absolute_symlinks_readme_and_rule116_hygiene() -> None:
    """No absolute symlinks, honest README Rule 6 notes, and Rule 116 secret scan."""
    assert PHASE7_README.is_file()
    readme = PHASE7_README.read_text(encoding="utf-8")
    assert "DCCTRL" in readme and "bMaxBurst" in readme
    assert "COULD NOT LOOK" in readme
    assert "3.424" in readme

    bad_links: list[str] = []
    for path in PHASE7_DIR.rglob("*"):
        if path.is_symlink() and os.path.isabs(os.readlink(path)):
            bad_links.append(f"{path} -> {os.readlink(path)}")
    assert not bad_links, f"absolute symlinks found: {bad_links}"

    secret_re = re.compile(
        r"(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})"
    )
    # Rule 7 positive control: detector matches a synthetic credential built dynamically
    synth = "ghp_" + ("A1b2C3d4" * 4)
    assert secret_re.search(synth) is not None

    for path in list(PHASE7_DIR.rglob("*")) + [HOST_C, Path(__file__)]:
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="ignore")
            assert secret_re.search(text) is None, f"Rule 116 potential secret in {path}"
