# SPDX-License-Identifier: GPL-2.0-only
"""Repository integrity, licensing, OPSEC gate, and script syntax checks."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_required_layout_and_licenses() -> None:
    required = [
        "LICENSE",
        "LICENSES/GPL-2.0-only.txt",
        "LICENSES/MIT.txt",
        "README.md",
        "driver/target/xhci-dbgnet.c",
        "driver/target/xhci-dbgnet.h",
        "driver/target/Kbuild",
        "driver/target/Makefile",
        "driver/target/patches/0001-xhci-dbc-fix-dequeue-pointer-and-multi-segment-rings.patch",
        "driver/target/patches/0002-xhci-dbc-wire-xhci-dbgnet-and-dbc-mode-sysfs.patch",
        "driver/target/patches/0004-xhci-dbc-boylenet6-max-burst-param.patch",
        "driver/target/patches/0005-xhci-dbc-boylenet7-adaptive-zc-txring-pcpu.patch",
        "driver/host/usb_dbc_net.c",
        "driver/host/Kbuild",
        "driver/host/Makefile",
        "xdp/xdp_usbc_transit.bpf.c",
        "xdp/xdp-transit-ctl.py",
        "benchmarks/micro/crc32c_ring_bench.c",
        "benchmarks/run_iperf3_netperf_matrix.sh",
        "benchmarks/soak_24h.sh",
        "scripts/install-two-node.sh",
        "scripts/check-v6-build.sh",
        "scripts/check-v7-build.sh",
        "scripts/check-wire-parity.sh",
        "docs/HARDWARE_AND_CABLE_MATRIX.md",
        "docs/NETDEV_RFC_CHECKLIST.md",
        ".github/scripts/opsec_hygiene_check.py",
        ".github/workflows/ci.yml",
    ]
    missing = [rel for rel in required if not (REPO_ROOT / rel).is_file()]
    assert not missing, f"missing required files: {missing}"

    crc_c = (REPO_ROOT / "benchmarks/micro/crc32c_ring_bench.c").read_text(encoding="utf-8")
    assert "SPDX-License-Identifier: MIT" in crc_c.splitlines()[0]

    up_c = (
        REPO_ROOT / "driver/target/upstream/linux-7.0.0-48/drivers/usb/host/xhci-dbgcap.c"
    ).read_text(encoding="utf-8")
    assert "Lu Baolu <baolu.lu@linux.intel.com>" in up_c


def test_no_absolute_symlinks() -> None:
    bad: list[str] = []
    for path in REPO_ROOT.rglob("*"):
        if ".git" in path.parts:
            continue
        if path.is_symlink() and os.path.isabs(os.readlink(path)):
            bad.append(f"{path} -> {os.readlink(path)}")
    assert not bad, f"absolute symlinks found: {bad}"


def test_opsec_gate_and_selftest() -> None:
    script = REPO_ROOT / ".github/scripts/opsec_hygiene_check.py"
    res = subprocess.run(
        ["python3", str(script)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "OPSEC_PASS" in res.stdout


def test_shell_scripts_syntax_and_dry_run() -> None:
    for sh in sorted(REPO_ROOT.rglob("*.sh")):
        if ".git" in sh.parts:
            continue
        r = subprocess.run(["bash", "-n", str(sh)], capture_output=True, text=True, check=False)
        assert r.returncode == 0, f"bash -n failed for {sh}: {r.stderr}"

    r_inst = subprocess.run(
        [
            "bash",
            str(REPO_ROOT / "scripts/install-two-node.sh"),
            "--host",
            "node-a",
            "--target",
            "node-b",
            "--mode",
            "v5",
            "--dry-run",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_inst.returncode == 0, r_inst.stdout + r_inst.stderr
    assert "198.51.100.1/30" in r_inst.stdout
    assert "198.51.100.2/30" in r_inst.stdout

    for bench_args in (
        ["scripts/check-wire-parity.sh", "--help"],
        ["benchmarks/run_iperf3_netperf_matrix.sh", "--dry-run"],
        ["benchmarks/soak_24h.sh", "--dry-run"],
    ):
        r = subprocess.run(
            ["bash", str(REPO_ROOT / bench_args[0]), *bench_args[1:]],
            capture_output=True,
            text=True,
            check=False,
        )
        assert r.returncode == 0, f"{bench_args}: {r.stdout + r.stderr}"
