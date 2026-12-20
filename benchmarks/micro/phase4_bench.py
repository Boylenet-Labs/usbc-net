#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""USB-C Phase 4 TX-prep micro-benchmark runner + report.

Builds crc32c_ring_bench.c with -O2 -Wall -Wextra -Werror, runs it, checks
the JSON it prints against the bd-usbc-phase4-bench/v1 schema, and turns
the per-core numbers into a budget against the USB 3.2 Gen 2 wire ceiling
(9.4 Gbit/s of payload): what share of one core each per-byte or
per-superframe cost needs at wire rate, ranked. Ring handoff numbers come
from a producer + consumer thread pair, so they are reported separately as
2-thread pipeline capacity utilization, not as a share of one core.

It never touches a live node. To get Arrow Lake numbers, copy the binary
(or the .c file) to a Intel Arrow Lake, run it there, bring the JSON back and render
it with --from-json.

    bd_phase4_bench.py [--quick] [--portable] [--out-dir DIR]
    bd_phase4_bench.py --from-json bench.json [--out-dir DIR]

Exit codes: 0 ok, 1 build/run failure, 2 schema failure.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
SOURCE = HERE / "crc32c_ring_bench.c"
SCHEMA_ID = "bd-usbc-phase4-bench/v1"
REPORT_SCHEMA_ID = "bd-usbc-phase4-report/v1"
CFLAGS = ["-O2", "-Wall", "-Wextra", "-Werror", "-std=gnu11", "-pthread"]
CRC32C_CHECK = "0xe3069283"  # CRC32C("123456789")

# USB 3.2 Gen 2 signals at 10 Gbit/s with 128b/132b coding; 9.4 Gbit/s is
# the payload ceiling the Phase 4 plan targets.
WIRE_GBIT = 9.4
WIRE_BYTES_PER_S = WIRE_GBIT * 1e9 / 8
MTU_STD = 1500
MTU_JUMBO = 9000
# A component needing more than this share of one core at wire rate is a
# bottleneck candidate.
BOTTLENECK_CORE_SHARE = 0.5

# Arrow Lake (Core Ultra 200S/H/HX/U); 2xxV parts are Lunar Lake.
ARROW_LAKE_RE = re.compile(r"Core\(TM\) Ultra [3579] 2\d\d(?!V)[A-Z]*\b")

NUM = (int, float)
SCHEMA: dict[str, dict[str, Any]] = {
    "build": {"x86_intrinsics": bool, "hw_crc": bool, "pclmul": bool},
    "params": {
        "quick": bool,
        "superframe_bytes": int,
        "subframe_bytes": int,
        "subframes_per_superframe": int,
        "v5_hdr_bytes": int,
        "ops_ring_slots": int,
        "pipe_ring_slots": int,
        "ring_ops": int,
        "pipeline_superframes": int,
        "working_set_bytes": int,
        "cpus": list,
    },
    "selftest": {
        "crc32c_check_123456789": str,
        "pass": bool,
        "cross_checks": int,
        "ring_order_ok": bool,
    },
    "crc32c_gb_per_s": {
        "sw_slice8": NUM,
        "hw_sse42_1way": (*NUM, type(None)),
        "hw_sse42_3way_pclmul": (*NUM, type(None)),
        "best_impl": str,
        "best_working_set": NUM,
    },
    "ring": {
        "locked_spin_1t_ns_per_pair": NUM,
        "lockless_spsc_1t_ns_per_pair": NUM,
        "locked_spin_2t_mops": NUM,
        "lockless_spsc_2t_mops": NUM,
        "locked_spin_2t_consumer_spins_per_op": NUM,
    },
    "prep": {
        "memcpy_ns_per_superframe": NUM,
        "sg_ns_per_superframe": NUM,
        "memcpy_gb_per_s": NUM,
    },
}
PIPELINE_MODES = (
    "locked_copy_in_cs",
    "lockless_copy",
    "lockless_sg",
    "lockless_sg_crc32c",
)
PIPELINE_KEYS = {
    "superframes_per_s": NUM,
    "gbit_per_s": NUM,
    "consumer_spins_per_op": NUM,
}
# budget() divides by these; zero would raise ZeroDivisionError or report a
# meaningless share, so the schema gate demands > 0.
POSITIVE_KEYS = (
    ("params", "superframe_bytes"),
    ("params", "subframe_bytes"),
    ("params", "subframes_per_superframe"),
    ("crc32c_gb_per_s", "sw_slice8"),
    ("crc32c_gb_per_s", "best_working_set"),
    ("ring", "locked_spin_2t_mops"),
    ("ring", "lockless_spsc_2t_mops"),
    ("prep", "memcpy_ns_per_superframe"),
    ("prep", "sg_ns_per_superframe"),
)

# RFC P4 reference model. The v5 per-subframe header word after `be16 len`
# is `be16 sflags`; bit 0 says the sender verified (or computed in software
# over the final bytes) the L4 checksum of this packet. Other bits are
# reserved and rejected fail-closed.
V5_SF_L4_CSUM_VERIFIED = 0x0001
V5_SF_FLAGS_KNOWN = V5_SF_L4_CSUM_VERIFIED


def v5_rx_ip_summed(superframe_crc_ok: bool, subframe_flags: int) -> str:
    """Return the ip_summed a v5 receiver may set on one subframe skb.

    The superframe CRC32C only proves the bytes crossed the USB link
    unchanged. It says nothing about whether the L4 checksum inside was valid
    before the sender hashed it, so a valid CRC alone never earns
    CHECKSUM_UNNECESSARY: that needs the sender's per-packet
    L4_CSUM_VERIFIED provenance bit as well. Without it the subframe stays
    CHECKSUM_NONE and the stack verifies L4 itself. "DROP" means the whole
    superframe (bad CRC) or the subframe (unknown flag bit) is discarded.
    """
    if not superframe_crc_ok:
        return "DROP"
    if not 0 <= subframe_flags <= 0xFFFF or subframe_flags & ~V5_SF_FLAGS_KNOWN:
        return "DROP"
    if subframe_flags & V5_SF_L4_CSUM_VERIFIED:
        return "CHECKSUM_UNNECESSARY"
    return "CHECKSUM_NONE"


def _is_type(value: Any, types: Any) -> bool:
    # bool is an int subclass; never let True pass as a number or vice versa
    if isinstance(value, bool):
        return types is bool or (isinstance(types, tuple) and bool in types)
    if types is bool:
        return False
    return isinstance(value, types)


def _bad_number(value: Any) -> str | None:
    """Reason a schema number is unusable (non-finite or negative), else None."""
    if isinstance(value, bool) or not isinstance(value, NUM):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return "not finite"
    if value < 0:
        return "negative"
    return None


def validate_bench_json(doc: Any) -> list[str]:
    """Return schema errors; an empty list means the document is valid."""
    errs: list[str] = []
    if not isinstance(doc, dict):
        return ["document is not an object"]
    if doc.get("schema") != SCHEMA_ID:
        errs.append(f"schema != {SCHEMA_ID!r}")
    for section, keys in SCHEMA.items():
        sec = doc.get(section)
        if not isinstance(sec, dict):
            errs.append(f"missing section {section}")
            continue
        for key, types in keys.items():
            if key not in sec:
                errs.append(f"{section}.{key} missing")
            elif not _is_type(sec[key], types):
                errs.append(f"{section}.{key} has type {type(sec[key]).__name__}")
            elif (why := _bad_number(sec[key])) is not None:
                errs.append(f"{section}.{key} {why}")
    pipe = doc.get("pipeline")
    if not isinstance(pipe, dict):
        errs.append("missing section pipeline")
    else:
        for mode in PIPELINE_MODES:
            row = pipe.get(mode)
            if not isinstance(row, dict):
                errs.append(f"pipeline.{mode} missing")
                continue
            for key, types in PIPELINE_KEYS.items():
                if not _is_type(row.get(key), types):
                    errs.append(f"pipeline.{mode}.{key} missing or wrong type")
                elif (why := _bad_number(row[key])) is not None:
                    errs.append(f"pipeline.{mode}.{key} {why}")
    if not errs:
        st = doc["selftest"]
        if st["crc32c_check_123456789"].lower() != CRC32C_CHECK:
            errs.append("selftest.crc32c_check_123456789 != 0xe3069283")
        if not st["pass"] or not st["ring_order_ok"]:
            errs.append("selftest did not pass")
        crc = doc["crc32c_gb_per_s"]
        if crc["best_impl"] not in (
            "sw_slice8",
            "hw_sse42_1way",
            "hw_sse42_3way_pclmul",
        ):
            errs.append("crc32c_gb_per_s.best_impl unknown")
        elif crc[crc["best_impl"]] is None:
            errs.append("crc32c_gb_per_s.best_impl has no measurement")
        elif crc[crc["best_impl"]] <= 0:
            errs.append(f"crc32c_gb_per_s.{crc['best_impl']} must be > 0")
        for section, key in POSITIVE_KEYS:
            if doc[section][key] <= 0:
                errs.append(f"{section}.{key} must be > 0")
        for mode in PIPELINE_MODES:
            if doc["pipeline"][mode]["gbit_per_s"] <= 0:
                errs.append(f"pipeline.{mode}.gbit_per_s must be > 0")
    return errs


def host_info() -> dict[str, Any]:
    model = ""
    try:
        for line in Path("/proc/cpuinfo").read_text(errors="replace").splitlines():
            if line.startswith("model name"):
                model = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    virt = ""
    tool = shutil.which("systemd-detect-virt")
    if tool:
        r = subprocess.run([tool], capture_output=True, text=True, check=False)
        virt = r.stdout.strip()
    return {
        "hostname": platform.node(),
        "cpu_model": model or platform.processor() or "unknown",
        "arrow_lake": bool(ARROW_LAKE_RE.search(model)),
        "logical_cpus": os.cpu_count() or 0,
        "virtualization": virt or "unknown",
        "machine": platform.machine(),
    }


def find_cc(explicit: str | None) -> str:
    for cand in (explicit, os.environ.get("CC"), "gcc", "cc", "clang"):
        if cand and shutil.which(cand):
            return shutil.which(cand) or cand
    raise FileNotFoundError("no C compiler (gcc/cc/clang) on PATH")


def build(
    out_dir: Path,
    *,
    cc: str | None = None,
    portable: bool = False,
    defines: tuple[str, ...] = (),
) -> Path:
    """Compile the benchmark with -Werror; raise CalledProcessError on failure."""
    out_dir.mkdir(parents=True, exist_ok=True)
    binary = out_dir / (
        "crc32c_ring_bench-portable" if portable else "crc32c_ring_bench"
    )
    cmd = [find_cc(cc), *CFLAGS]
    if portable:
        cmd.append("-DBD_FORCE_PORTABLE")
    cmd += [f"-D{d}" for d in defines]
    cmd += [str(SOURCE), "-o", str(binary)]
    subprocess.run(cmd, check=True, capture_output=True, text=True)
    return binary


def run_bench(
    binary: Path, *, quick: bool = False, cpus: str | None = None, timeout: int = 600
) -> dict[str, Any]:
    cmd = [str(binary)]
    if quick:
        cmd.append("--quick")
    if cpus:
        cmd += ["--cpus", cpus]
    r = subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout, check=False
    )
    if r.returncode != 0:
        raise RuntimeError(f"{binary.name} rc={r.returncode}: {r.stderr.strip()[:400]}")
    return json.loads(r.stdout)


def _share(rate_needed: float, capacity: float) -> float | None:
    return rate_needed / capacity if capacity > 0 else None


def budget(doc: dict[str, Any]) -> dict[str, Any]:
    """Wire-rate budget for a document that passed validate_bench_json().

    core_share_at_wire: share of one core each per-byte / per-superframe cost
    needs at 9.4 Gbit/s. pipeline_capacity_utilization_at_wire: required
    packet rate over the producer + consumer (2-thread) ring throughput, i.e.
    how much of that 2-thread pipeline's capacity wire rate uses. It is not
    single-core CPU time, so it is kept out of the core-share ranking.
    """
    sf_bytes = doc["params"]["superframe_bytes"]
    sf_per_s = WIRE_BYTES_PER_S / sf_bytes
    pps_std = WIRE_BYTES_PER_S / MTU_STD
    pps_jumbo = WIRE_BYTES_PER_S / MTU_JUMBO
    crc = doc["crc32c_gb_per_s"]
    ring = doc["ring"]
    prep = doc["prep"]
    best_crc = crc[crc["best_impl"]]

    components = {
        "crc32c_best_hot": _share(WIRE_BYTES_PER_S, best_crc * 1e9),
        "crc32c_best_working_set": _share(
            WIRE_BYTES_PER_S, crc["best_working_set"] * 1e9
        ),
        "crc32c_sw_slice8": _share(WIRE_BYTES_PER_S, crc["sw_slice8"] * 1e9),
        "memcpy_bounce": prep["memcpy_ns_per_superframe"] * sf_per_s / 1e9,
        "sg_descriptor_prep": prep["sg_ns_per_superframe"] * sf_per_s / 1e9,
    }
    ring_util = {
        "locked_ring_mtu1500": _share(pps_std, ring["locked_spin_2t_mops"] * 1e6),
        "lockless_ring_mtu1500": _share(pps_std, ring["lockless_spsc_2t_mops"] * 1e6),
        "locked_ring_mtu9000": _share(pps_jumbo, ring["locked_spin_2t_mops"] * 1e6),
        "lockless_ring_mtu9000": _share(pps_jumbo, ring["lockless_spsc_2t_mops"] * 1e6),
    }
    # tx_lock duty cycle if the 64 KiB copy stays inside the critical section
    lock_hold_duty = prep["memcpy_ns_per_superframe"] * sf_per_s / 1e9
    ranked = sorted(
        ((k, v) for k, v in components.items() if v is not None),
        key=lambda kv: kv[1],
        reverse=True,
    )
    pipe = {
        mode: {
            "gbit_per_s": row["gbit_per_s"],
            "wire_headroom_x": row["gbit_per_s"] / WIRE_GBIT,
            "consumer_spins_per_op": row["consumer_spins_per_op"],
        }
        for mode, row in doc["pipeline"].items()
    }
    lk = doc["pipeline"]["locked_copy_in_cs"]["gbit_per_s"]
    ll = doc["pipeline"]["lockless_copy"]["gbit_per_s"]
    crc_share = components["crc32c_best_hot"] or 0.0
    verdicts = {
        "crc32c_is_bottleneck": crc_share > BOTTLENECK_CORE_SHARE,
        "crc32c_core_share_at_wire": crc_share,
        "lockless_vs_locked_ring_x": ring["lockless_spsc_2t_mops"]
        / ring["locked_spin_2t_mops"],
        "copy_vs_sg_prep_x": prep["memcpy_ns_per_superframe"]
        / prep["sg_ns_per_superframe"],
        "tx_lock_duty_cycle_copy_in_cs": lock_hold_duty,
        "pipeline_locked_vs_lockless_copy_loss": (ll - lk) / ll,
        "bottleneck_candidates": [k for k, v in ranked if v > BOTTLENECK_CORE_SHARE],
        "ring_capacity_candidates": [
            k
            for k, v in ring_util.items()
            if v is not None and v > BOTTLENECK_CORE_SHARE
        ],
    }
    return {
        "wire_gbit_per_s": WIRE_GBIT,
        "superframes_per_s_at_wire": sf_per_s,
        "pps_mtu1500_at_wire": pps_std,
        "pps_mtu9000_at_wire": pps_jumbo,
        "core_share_at_wire": components,
        "ranked": [k for k, _ in ranked],
        "pipeline_capacity_utilization_at_wire": ring_util,
        "pipeline": pipe,
        "verdicts": verdicts,
    }


def _pct(v: float | None) -> str:
    return "n/a" if v is None else f"{v * 100:.1f}%"


def render_markdown(report: dict[str, Any]) -> str:
    host, bench, bud = report["host"], report["bench"], report["budget"]
    crc, ring, prep = bench["crc32c_gb_per_s"], bench["ring"], bench["prep"]
    v = bud["verdicts"]
    lines = [
        "# phase4-bench USB-C Phase 4 TX-prep micro-benchmark",
        "",
        f"- Host: `{host['hostname']}` / `{host['cpu_model']}` "
        f"({host['logical_cpus']} CPUs, virt `{host['virtualization']}`)",
        f"- Arrow Lake: **{'yes' if host['arrow_lake'] else 'no'}**"
        + (
            ""
            if host["arrow_lake"]
            else " - not an Arrow Lake core; re-run the binary on a Intel Arrow Lake and render with --from-json"
        ),
        f"- Mode: {'quick' if bench['params']['quick'] else 'full'}; "
        f'CRC32C("123456789") = `{bench["selftest"]["crc32c_check_123456789"]}`, '
        f"{bench['selftest']['cross_checks']} cross-checks",
        f"- Wire ceiling: {bud['wire_gbit_per_s']} Gbit/s = "
        f"{bud['superframes_per_s_at_wire']:.0f} superframes/s (64 KiB), "
        f"{bud['pps_mtu1500_at_wire']:.0f} pps @1500, {bud['pps_mtu9000_at_wire']:.0f} pps @9000",
        "",
        "## Raw measurements",
        "",
        "| Metric | Value |",
        "|---|---|",
    ]
    for name in ("sw_slice8", "hw_sse42_1way", "hw_sse42_3way_pclmul"):
        val = crc[name]
        lines.append(
            f"| CRC32C {name} (64 KiB, hot) | "
            f"{'n/a' if val is None else f'{val:.2f} GB/s'} |"
        )
    lines += [
        f"| CRC32C {crc['best_impl']} (walking working set) | {crc['best_working_set']:.2f} GB/s |",
        f"| Locked spin ring, 1 thread | {ring['locked_spin_1t_ns_per_pair']:.1f} ns/pair |",
        f"| Lockless SPSC ring, 1 thread | {ring['lockless_spsc_1t_ns_per_pair']:.1f} ns/pair |",
        f"| Locked spin ring, 2 threads | {ring['locked_spin_2t_mops']:.2f} Mops/s |",
        f"| Lockless SPSC ring, 2 threads | {ring['lockless_spsc_2t_mops']:.2f} Mops/s |",
        f"| memcpy bounce (16 x 4 KiB -> 64 KiB) | {prep['memcpy_ns_per_superframe']:.0f} ns/superframe "
        f"({prep['memcpy_gb_per_s']:.2f} GB/s) |",
        f"| SG descriptor prep (17 entries) | {prep['sg_ns_per_superframe']:.1f} ns/superframe |",
        "",
        "## Share of one core needed at 9.4 Gbit/s (ranked)",
        "",
        "| Component | Core share |",
        "|---|---|",
    ]
    for key in bud["ranked"]:
        lines.append(f"| {key} | {_pct(bud['core_share_at_wire'][key])} |")
    lines += [
        "",
        "## 2-thread pipeline capacity utilization (%) at 9.4 Gbit/s",
        "",
        "Required packet rate / producer + consumer ring throughput. This is",
        "a share of the 2-thread pipeline's capacity, not single-core CPU time.",
        "",
        "| Ring handoff | 2-thread pipeline capacity utilization (%) |",
        "|---|---|",
    ]
    for key, val in bud["pipeline_capacity_utilization_at_wire"].items():
        lines.append(f"| {key} | {_pct(val)} |")
    lines += [
        "",
        "## Pipeline (producer -> ring -> completion, 2 threads)",
        "",
        "| Mode | Gbit/s | x wire | completion spins/op |",
        "|---|---|---|---|",
    ]
    for mode, row in bud["pipeline"].items():
        lines.append(
            f"| {mode} | {row['gbit_per_s']:.1f} | {row['wire_headroom_x']:.1f} | "
            f"{row['consumer_spins_per_op']:.2f} |"
        )
    lines += [
        "",
        "## Verdicts",
        "",
        f"- CRC32C bottleneck: **{'YES' if v['crc32c_is_bottleneck'] else 'NO'}** "
        f"({_pct(v['crc32c_core_share_at_wire'])} of one core at wire rate, best impl)",
        f"- Lockless vs locked ring handoff: **{v['lockless_vs_locked_ring_x']:.1f}x**",
        f"- memcpy bounce vs SG prep: **{v['copy_vs_sg_prep_x']:.0f}x**",
        f"- tx_lock duty cycle with the copy inside the lock: **{_pct(v['tx_lock_duty_cycle_copy_in_cs'])}**",
        f"- Pipeline throughput lost to copy-in-lock vs lockless copy: "
        f"**{_pct(v['pipeline_locked_vs_lockless_copy_loss'])}**",
        "- Bottleneck candidates (>50% of a core): "
        + (", ".join(f"`{c}`" for c in v["bottleneck_candidates"]) or "none"),
        "- Ring handoffs above 50% of 2-thread pipeline capacity: "
        + (", ".join(f"`{c}`" for c in v["ring_capacity_candidates"]) or "none"),
        "",
    ]
    return "\n".join(lines)


def make_report(
    bench: dict[str, Any], host: dict[str, Any] | None = None
) -> dict[str, Any]:
    return {
        "schema": REPORT_SCHEMA_ID,
        "host": host or host_info(),
        "bench": bench,
        "budget": budget(bench),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--quick", action="store_true", help="short iteration counts")
    ap.add_argument(
        "--portable", action="store_true", help="build without x86 intrinsics"
    )
    ap.add_argument("--cc", help="C compiler (default: $CC, gcc, cc, clang)")
    ap.add_argument("--cpus", help="pin producer,consumer threads, e.g. 2,4")
    ap.add_argument(
        "--from-json", type=Path, help="render a bench JSON produced elsewhere"
    )
    ap.add_argument(
        "--host-label", help="override the CPU model shown for --from-json input"
    )
    ap.add_argument(
        "--out-dir", type=Path, help="where to write the binary and reports"
    )
    args = ap.parse_args(argv)

    out_dir = args.out_dir or Path(tempfile.mkdtemp(prefix="bd-phase4-bench-"))
    out_dir.mkdir(parents=True, exist_ok=True)
    host = None
    try:
        if args.from_json:
            bench = json.loads(args.from_json.read_text())
            if args.host_label:
                host = {
                    "hostname": "imported",
                    "cpu_model": args.host_label,
                    "arrow_lake": bool(ARROW_LAKE_RE.search(args.host_label)),
                    "logical_cpus": 0,
                    "virtualization": "unknown",
                    "machine": "unknown",
                }
        else:
            binary = build(out_dir, cc=args.cc, portable=args.portable)
            bench = run_bench(binary, quick=args.quick, cpus=args.cpus)
    except subprocess.CalledProcessError as exc:
        print(f"BUILD-FAIL {exc.stderr.strip()[:400]}", file=sys.stderr)
        return 1
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"RUN-FAIL {exc}", file=sys.stderr)
        return 1
    errs = validate_bench_json(bench)
    if errs:
        print("SCHEMA-FAIL " + "; ".join(errs[:8]), file=sys.stderr)
        return 2
    report = make_report(bench, host)
    (out_dir / "phase4-bench.json").write_text(json.dumps(report, indent=2) + "\n")
    (out_dir / "phase4-bench.md").write_text(render_markdown(report))
    v = report["budget"]["verdicts"]
    print(
        f"OK crc32c_core_share={v['crc32c_core_share_at_wire']:.3f} "
        f"lockless_x={v['lockless_vs_locked_ring_x']:.1f} {out_dir / 'phase4-bench.md'}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
