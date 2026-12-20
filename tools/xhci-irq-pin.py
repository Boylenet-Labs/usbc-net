#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Idempotent PCH xHCI MSI-X IRQ -> dedicated P-core pinning helper.

Detects Intel PCH xHCI controllers (default: 0000:80:14.0, 0000:00:14.0) and
their MSI-X / MSI IRQ vectors, resolves Arrow Lake / Alder / Raptor Lake hybrid
P-core vs E-core topology, checks for overlap with excluded-workload cpusets, and
(only under --apply) pins the IRQ vectors to dedicated non-overlapping P-cores.

Default mode is --dry-run (strictly read-only).

Exit codes:
  0  ok / dry-run plan valid / verify PASS / rollback restored
  1  COULD-NOT-LOOK, verify FAIL, or sysfs write/read-back failure
  2  CLI usage or malformed argument error
  3  refused (overlap with excluded-workload cpuset, E-core target, offline CPU,
     or uniform/unknown CPU topology without --allow-uniform)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path

TOOL = "bd-xhci-irq-pin"
DEFAULT_BDFS = ("0000:80:14.0", "0000:00:14.0")
DEFAULT_STATE_FILE = "/var/lib/bd-xhci-irq-pin/state.json"
_BDF_RE = re.compile(r"^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$")
_ALLOWED_CPUS_RE = re.compile(r"^[ \t]*AllowedCPUs[ \t]*=[ \t]*(.*?)[ \t]*$", re.MULTILINE)
_CPUS_ALLOWED_RE = re.compile(r"^\s*Cpus_allowed_list:\s*(.+?)\s*$", re.MULTILINE)

EXIT_OK, EXIT_FAIL, EXIT_USAGE, EXIT_REFUSED = 0, 1, 2, 3


def parse_cpulist(text: str) -> set[int]:
    """Parse a kernel cpulist ('0-4,6,8-13') into a set of CPU IDs."""
    out: set[int] = set()
    raw = text.strip()
    if not raw:
        return out
    for part in raw.split(","):
        tok = part.strip()
        if not tok:
            raise ValueError(f"empty cpulist element in {text!r}")
        if "-" in tok:
            lo_s, hi_s = tok.split("-", 1)
            if not (lo_s.isdigit() and hi_s.isdigit()):
                raise ValueError(f"bad cpulist range {tok!r}")
            lo, hi = int(lo_s), int(hi_s)
            if lo > hi or (hi - lo) > 4096:
                raise ValueError(f"invalid cpulist range {tok!r}")
            out.update(range(lo, hi + 1))
        else:
            if not tok.isdigit():
                raise ValueError(f"bad cpulist element {tok!r}")
            out.add(int(tok))
    return out


def format_cpulist(cpus: set[int] | list[int]) -> str:
    """Format CPU IDs as a compact kernel cpulist ('0-4,6-13')."""
    nums = sorted(set(cpus))
    parts: list[str] = []
    i = 0
    while i < len(nums):
        j = i
        while j + 1 < len(nums) and nums[j + 1] == nums[j] + 1:
            j += 1
        parts.append(str(nums[i]) if i == j else f"{nums[i]}-{nums[j]}")
        i = j + 1
    return ",".join(parts)


def _read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return None


def _atomic_write_json(path: Path, payload: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    data = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


@dataclass(frozen=True)
class Roots:
    sysfs: Path
    procfs: Path
    cgroup: Path
    systemd: Path


@dataclass(frozen=True)
class Topology:
    online: set[int]
    pcores: set[int]
    ecores: set[int]
    family: str
    source: str


@dataclass(frozen=True)
class IrqEntry:
    bdf: str
    irq: int
    irq_type: str  # MSIX | MSI | LEGACY | UNKNOWN
    source: str


@dataclass(frozen=True)
class RunnerCpuset:
    source: str
    cpus: set[int]
    unconfined: bool


class RunnerReadError(RuntimeError):
    """Raised when a detected excluded-workload cpuset/affinity cannot be read."""


def _classify_family(roots: Roots) -> str:
    cpuinfo = _read_text(roots.procfs / "cpuinfo") or ""
    low = cpuinfo.lower()
    if "ultra" in low or "arrow lake" in low:
        return "arrow-lake"
    if any(tok in low for tok in ("12th gen", "13th gen", "14th gen", "alder", "raptor")):
        return "alder-raptor-lake"
    return "hybrid-unknown"


def detect_topology(roots: Roots) -> Topology | None:
    """Detect hybrid P-core / E-core topology; None when P vs E cannot be distinguished."""
    online_raw = _read_text(roots.sysfs / "devices/system/cpu/online")
    if not online_raw:
        return None
    try:
        online = parse_cpulist(online_raw)
    except ValueError:
        return None
    if not online:
        return None

    family = _classify_family(roots)
    core_raw = _read_text(roots.sysfs / "devices/cpu_core/cpus")
    atom_raw = _read_text(roots.sysfs / "devices/cpu_atom/cpus")
    if core_raw and atom_raw:
        try:
            pcores = parse_cpulist(core_raw) & online
            ecores = parse_cpulist(atom_raw) & online
        except ValueError:
            pcores, ecores = set(), set()
        if pcores and ecores and not (pcores & ecores):
            return Topology(online, pcores, ecores, family, "pmu:cpu_core/cpu_atom")

    core_types: dict[int, str] = {}
    for cpu in online:
        val = _read_text(roots.sysfs / f"devices/system/cpu/cpu{cpu}/topology/core_type")
        if val:
            core_types[cpu] = val.lower()
    if len(core_types) == len(online):
        pcores = {c for c, t in core_types.items() if "core" in t and "atom" not in t}
        ecores = {c for c, t in core_types.items() if "atom" in t}
        if pcores and ecores and (pcores | ecores) == online:
            return Topology(online, pcores, ecores, family, "topology/core_type")

    for rel, label in (
        ("cpu_capacity", "cpu_capacity"),
        ("cpufreq/cpuinfo_max_freq", "cpuinfo_max_freq"),
    ):
        vals: dict[int, int] = {}
        for cpu in online:
            raw = _read_text(roots.sysfs / f"devices/system/cpu/cpu{cpu}/{rel}")
            if raw is None or not raw.isdigit():
                vals = {}
                break
            vals[cpu] = int(raw)
        if vals and len(set(vals.values())) > 1:
            top = max(vals.values())
            pcores = {c for c, v in vals.items() if v == top}
            return Topology(online, pcores, online - pcores, family, label)

    return None


def _read_online_only(roots: Roots) -> set[int] | None:
    raw = _read_text(roots.sysfs / "devices/system/cpu/online")
    if not raw:
        return None
    try:
        online = parse_cpulist(raw)
    except ValueError:
        return None
    return online or None


def _irq_type_from_sysfs(roots: Roots, bdf: str, irq: int) -> str:
    raw = (_read_text(roots.sysfs / f"bus/pci/devices/{bdf}/msi_irqs/{irq}") or "").lower()
    if raw == "msix":
        return "MSIX"
    if raw == "msi":
        return "MSI"
    return "UNKNOWN"


def discover_xhci_irqs(roots: Roots, bdfs: list[str]) -> list[IrqEntry]:
    """Discover xhci_hcd MSI-X/MSI/legacy IRQs for the given PCI BDFs."""
    entries: dict[tuple[str, int], IrqEntry] = {}
    interrupts = _read_text(roots.procfs / "interrupts") or ""
    for line in interrupts.splitlines():
        head, sep, rest = line.partition(":")
        if not sep:
            continue
        head = head.strip()
        if not head.isdigit() or "xhci_hcd" not in rest:
            continue
        irq = int(head)
        for bdf in bdfs:
            short_bdf = bdf.split(":", 1)[1]
            if bdf in rest or re.search(rf"(?<![0-9a-f:]){re.escape(short_bdf)}\b", rest):
                if "MSIX" in rest.upper():
                    itype = "MSIX"
                elif "MSI" in rest.upper():
                    itype = "MSI"
                else:
                    sys_t = _irq_type_from_sysfs(roots, bdf, irq)
                    itype = sys_t if sys_t != "UNKNOWN" else "LEGACY"
                entries[(bdf, irq)] = IrqEntry(bdf, irq, itype, "proc/interrupts")

    for bdf in bdfs:
        msi_dir = roots.sysfs / f"bus/pci/devices/{bdf}/msi_irqs"
        if msi_dir.is_dir():
            for child in sorted(msi_dir.iterdir(), key=lambda p: p.name):
                if child.name.isdigit():
                    irq = int(child.name)
                    if not (roots.procfs / f"irq/{irq}").is_dir():
                        continue
                    if (bdf, irq) not in entries:
                        itype = _irq_type_from_sysfs(roots, bdf, irq)
                        entries[(bdf, irq)] = IrqEntry(bdf, irq, itype, f"sysfs:{bdf}/msi_irqs")
        if not any(e.bdf == bdf for e in entries.values()):
            raw = _read_text(roots.sysfs / f"bus/pci/devices/{bdf}/irq")
            if raw and raw.isdigit() and int(raw) > 0:
                irq = int(raw)
                if (roots.procfs / f"irq/{irq}").is_dir():
                    entries[(bdf, irq)] = IrqEntry(bdf, irq, "LEGACY", f"sysfs:{bdf}/irq")

    return sorted(entries.values(), key=lambda e: (e.bdf, e.irq))


def _read_cgroup_cpuset(roots: Roots, pid_dir: Path) -> set[int] | None:
    cg_text = _read_text(pid_dir / "cgroup")
    if not cg_text:
        return None
    for line in cg_text.splitlines():
        parts = line.split(":", 2)
        if len(parts) == 3 and parts[0] == "0":
            rel = parts[2].lstrip("/")
            eff = _read_text(roots.cgroup / rel / "cpuset.cpus.effective")
            if eff:
                try:
                    return parse_cpulist(eff)
                except ValueError:
                    return None
    return None


def discover_runner_cpusets(
    roots: Roots, online: set[int], explicit_spec: str | None
) -> list[RunnerCpuset]:
    """Detect excluded-workload effective cpusets from CLI, /proc, cgroups, and systemd drop-ins."""
    found: list[RunnerCpuset] = []
    if explicit_spec:
        cpus = parse_cpulist(explicit_spec)
        found.append(RunnerCpuset("cli:--exclude-cpuset", cpus, cpus == online))

    if roots.procfs.is_dir():
        for entry in sorted(roots.procfs.iterdir(), key=lambda p: p.name):
            if not entry.name.isdigit():
                continue
            comm = _read_text(entry / "comm") or ""
            try:
                cmdline_raw = (entry / "cmdline").read_bytes()
                cmdline = cmdline_raw.replace(b"\x00", b" ").decode("utf-8", errors="ignore")
            except OSError:
                cmdline = ""
            if "excluded-workload" not in comm and "excluded-workload" not in cmdline:
                continue
            status_path = entry / "status"
            try:
                status = status_path.read_text(encoding="utf-8")
            except FileNotFoundError:
                if not entry.exists():
                    continue
                raise RunnerReadError(
                    f"COULD NOT LOOK: excluded-workload PID {entry.name} status missing"
                ) from None
            except OSError as exc:
                raise RunnerReadError(
                    f"COULD NOT LOOK: excluded-workload PID {entry.name} status unreadable: {exc.strerror or exc}"
                ) from exc
            m = _CPUS_ALLOWED_RE.search(status)
            if not m:
                raise RunnerReadError(
                    f"COULD NOT LOOK: excluded-workload PID {entry.name} status missing Cpus_allowed_list"
                )
            try:
                proc_cpus = parse_cpulist(m.group(1))
            except ValueError as exc:
                raise RunnerReadError(
                    f"COULD NOT LOOK: excluded-workload PID {entry.name} bad Cpus_allowed_list: {exc}"
                ) from exc
            cg_cpus = _read_cgroup_cpuset(roots, entry)
            if cg_cpus is not None:
                proc_cpus = proc_cpus & cg_cpus
            found.append(
                RunnerCpuset(
                    f"proc:{entry.name}:excluded-workload",
                    proc_cpus,
                    proc_cpus >= online,
                )
            )

    if roots.systemd.is_dir():
        for dropin_dir in sorted(roots.systemd.glob("actions.runner.*.service.d")):
            if not dropin_dir.is_dir():
                continue
            # Last matching drop-in lexically wins in systemd
            allowed_val: str | None = None
            allowed_src = ""
            for conf in sorted(dropin_dir.glob("*.conf")):
                txt = _read_text(conf)
                if not txt:
                    continue
                matches = _ALLOWED_CPUS_RE.findall(txt)
                if matches:
                    last = matches[-1]
                    allowed_val = last or None
                    allowed_src = f"systemd:{dropin_dir.name}/{conf.name}" if allowed_val else ""
            if allowed_val:
                try:
                    unit_cpus = parse_cpulist(allowed_val)
                except ValueError as exc:
                    raise RunnerReadError(
                        f"COULD NOT LOOK: invalid AllowedCPUs in {allowed_src}: {exc}"
                    ) from exc
                found.append(RunnerCpuset(allowed_src, unit_cpus, unit_cpus >= online))

    return found


def choose_irq_targets(
    irqs: list[IrqEntry],
    topo: Topology | None,
    online: set[int],
    runners: list[RunnerCpuset],
    target_spec: str | None,
    spread: bool,
    allow_uniform: bool,
    allow_unconfined_runner: bool,
) -> tuple[dict[int, int] | None, int, str]:
    """Choose dedicated P-core CPU per IRQ, failing closed on overlap or E-core target."""
    if topo is None and not allow_uniform:
        return (
            None,
            EXIT_REFUSED,
            "COULD-NOT-LOOK: cannot distinguish P-cores from E-cores; pass --allow-uniform to override",
        )

    pcores = topo.pcores if topo is not None else online
    ecores = topo.ecores if topo is not None else set()

    blocked_cpus: set[int] = set()
    for rc in runners:
        if rc.unconfined and not allow_unconfined_runner:
            blocked_cpus |= rc.cpus
        elif not rc.unconfined:
            blocked_cpus |= rc.cpus

    if target_spec is not None:
        try:
            requested = sorted(parse_cpulist(target_spec))
        except ValueError as exc:
            return None, EXIT_USAGE, f"invalid --target-cpus: {exc}"
        if not requested:
            return None, EXIT_USAGE, "--target-cpus cannot be empty"
        for cpu in requested:
            if cpu not in online:
                return None, EXIT_REFUSED, f"target CPU {cpu} is offline (online={format_cpulist(online)})"
            if topo is not None and cpu in ecores:
                return (
                    None,
                    EXIT_REFUSED,
                    f"target CPU {cpu} is an E-core (pcores={format_cpulist(pcores)}, ecores={format_cpulist(ecores)})",
                )
            if topo is not None and cpu not in pcores:
                return (
                    None,
                    EXIT_REFUSED,
                    f"target CPU {cpu} is not a verified P-core (pcores={format_cpulist(pcores)}, ecores={format_cpulist(ecores)}, online={format_cpulist(online)})",
                )
            if cpu in blocked_cpus:
                owners = [r.source for r in runners if cpu in r.cpus]
                return (
                    None,
                    EXIT_REFUSED,
                    f"target CPU {cpu} overlaps excluded-workload cpuset ({', '.join(owners)})",
                )
        pool = requested
    else:
        candidates = sorted(pcores - blocked_cpus, reverse=True)
        if not candidates:
            runner_desc = ", ".join(f"{r.source}={format_cpulist(r.cpus)}" for r in runners) or "none"
            return (
                None,
                EXIT_REFUSED,
                f"no dedicated P-core free of excluded-workload cpusets (pcores={format_cpulist(pcores)}, runners={runner_desc})",
            )
        pool = candidates

    assignments: dict[int, int] = {}
    if spread and len(pool) > 1:
        ordered_pool = sorted(pool, reverse=True)
        for idx, entry in enumerate(irqs):
            assignments[entry.irq] = ordered_pool[idx % len(ordered_pool)]
    else:
        primary = max(pool) if target_spec is None else pool[0]
        for entry in irqs:
            assignments[entry.irq] = primary
    return assignments, EXIT_OK, "OK"


def _parse_bdfs(raw: str) -> list[str]:
    bdfs = [tok.strip().lower() for tok in raw.split(",") if tok.strip()]
    if not bdfs:
        raise ValueError("--pci-bdfs cannot be empty")
    for bdf in bdfs:
        if not _BDF_RE.match(bdf):
            raise ValueError(f"invalid PCI BDF {bdf!r} (expected DDDD:BB:DD.F)")
    return bdfs


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        prog=TOOL,
        description="Detect PCH xHCI MSI-X IRQs and pin them to dedicated non-Runner P-cores.",
    )
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="Read-only plan (default)")
    mode.add_argument("--apply", action="store_true", help="Idempotently pin IRQs and save original affinities")
    mode.add_argument("--verify", action="store_true", help="Read-only verify current IRQ pinning")
    mode.add_argument("--rollback", action="store_true", help="Restore saved IRQ affinities from --state-file")

    ap.add_argument("--pci-bdfs", default=",".join(DEFAULT_BDFS), help="Comma-separated PCH xHCI PCI BDFs")
    ap.add_argument("--target-cpus", default=None, help="Explicit dedicated P-core CPU list override")
    ap.add_argument("--spread", action="store_true", help="Distribute multiple MSI-X IRQs across free P-cores")
    ap.add_argument("--exclude-cpuset", default=None, help="Explicit excluded-workload cpuset to forbid overlap with")
    ap.add_argument("--allow-uniform", action="store_true", help="Allow pinning when P/E topology is unavailable")
    ap.add_argument(
        "--allow-unconfined-runner",
        action="store_true",
        help="Ignore excluded-workload cpusets spanning all online CPUs",
    )
    ap.add_argument("--sysfs-root", default="/sys", help="Mockable sysfs root (default /sys)")
    ap.add_argument("--procfs-root", default="/proc", help="Mockable procfs root (default /proc)")
    ap.add_argument("--cgroup-root", default="/sys/fs/cgroup", help="Mockable cgroup v2 root")
    ap.add_argument("--systemd-root", default="/etc/systemd/system", help="Mockable systemd unit root")
    ap.add_argument("--state-file", default=DEFAULT_STATE_FILE, help="Snapshot file for --apply/--rollback")
    ap.add_argument("--json", action="store_true", help="Emit JSON report")
    args = ap.parse_args(argv)
    if not (args.apply or args.verify or args.rollback):
        args.dry_run = True
    return args


def _emit(report: dict[str, object], as_json: bool) -> None:
    if as_json:
        print(json.dumps(report, indent=2, sort_keys=True))
        return
    print(f"{report['tool']} mode={report['mode']} verdict={report['verdict']}")
    if report.get("message"):
        print(f"  message: {report['message']}")
    topo = report.get("topology")
    if isinstance(topo, dict):
        print(
            f"  topology: family={topo.get('family')} source={topo.get('source')} "
            f"pcores={topo.get('pcores')} ecores={topo.get('ecores')} online={topo.get('online')}"
        )
    runners = report.get("runner_cpusets")
    if isinstance(runners, list):
        if runners:
            for item in runners:
                print(
                    f"  runner: {item['source']} cpus={item['cpus']} "
                    f"unconfined={item['unconfined']}"
                )
        else:
            print("  runner: FOUND NONE")
    actions = report.get("actions")
    if isinstance(actions, list):
        for act in actions:
            print(
                f"  irq={act['irq']} bdf={act['bdf']} type={act['irq_type']} "
                f"current={act.get('current')} target={act.get('target')} status={act['status']}"
            )


def _read_boot_id(roots: Roots) -> str | None:
    val = _read_text(roots.procfs / "sys/kernel/random/boot_id")
    return val or None


def _do_rollback(roots: Roots, state_path: Path, as_json: bool) -> int:
    raw = _read_text(state_path)
    if not raw:
        _emit(
            {
                "tool": TOOL,
                "mode": "rollback",
                "verdict": "FAIL",
                "message": f"missing or unreadable state file {state_path}; refusing blind rollback",
                "actions": [],
            },
            as_json,
        )
        return EXIT_FAIL
    try:
        saved = json.loads(raw)
        if not isinstance(saved, dict):
            raise ValueError("state file root must be an object")
        orig_map = saved["orig_affinities"]
        if not isinstance(orig_map, dict) or not orig_map:
            raise ValueError("orig_affinities must be a non-empty object")
        saved_boot_id = saved.get("boot_id")
        saved_irq_bdfs = saved.get("irq_bdfs")
        if saved_irq_bdfs is not None and not isinstance(saved_irq_bdfs, dict):
            raise ValueError("irq_bdfs must be an object when present")
    except (ValueError, KeyError, json.JSONDecodeError) as exc:
        _emit(
            {
                "tool": TOOL,
                "mode": "rollback",
                "verdict": "FAIL",
                "message": f"corrupt state file {state_path}: {exc}",
                "actions": [],
            },
            as_json,
        )
        return EXIT_FAIL

    if not isinstance(saved_boot_id, str) or not saved_boot_id.strip():
        _emit(
            {
                "tool": TOOL,
                "mode": "rollback",
                "verdict": "REFUSED",
                "message": (
                    f"missing or empty boot_id in state file {state_path}; "
                    "refusing legacy/incomplete rollback"
                ),
                "actions": [],
            },
            as_json,
        )
        return EXIT_REFUSED

    cur_boot_id = _read_boot_id(roots)
    if cur_boot_id != saved_boot_id.strip():
        _emit(
            {
                "tool": TOOL,
                "mode": "rollback",
                "verdict": "FAIL",
                "message": (
                    f"boot_id mismatch (saved={saved_boot_id.strip()} current={cur_boot_id or 'unreadable'}); "
                    "refusing stale post-reboot rollback"
                ),
                "actions": [],
            },
            as_json,
        )
        return EXIT_FAIL

    if not isinstance(saved_irq_bdfs, dict) or not saved_irq_bdfs or not set(orig_map.keys()).issubset(set(saved_irq_bdfs.keys())):
        _emit(
            {
                "tool": TOOL,
                "mode": "rollback",
                "verdict": "REFUSED",
                "message": (
                    f"missing or incomplete irq_bdfs in state file {state_path}; "
                    "refusing legacy/incomplete rollback"
                ),
                "actions": [],
            },
            as_json,
        )
        return EXIT_REFUSED

    bdfs: list[str] = []
    for irq_s, bdf_v in saved_irq_bdfs.items():
        if not isinstance(bdf_v, str) or not _BDF_RE.match(bdf_v):
            _emit(
                {
                    "tool": TOOL,
                    "mode": "rollback",
                    "verdict": "FAIL",
                    "message": f"corrupt irq_bdfs entry for irq {irq_s!r}: {bdf_v!r}",
                    "actions": [],
                },
                as_json,
            )
            return EXIT_FAIL
        if bdf_v not in bdfs:
            bdfs.append(bdf_v)
    live_map = {(e.irq, e.bdf) for e in discover_xhci_irqs(roots, bdfs)}
    for irq_s, bdf_v in sorted(saved_irq_bdfs.items()):
        if not str(irq_s).isdigit() or (int(irq_s), bdf_v) not in live_map:
            _emit(
                {
                    "tool": TOOL,
                    "mode": "rollback",
                    "verdict": "FAIL",
                    "message": (
                        f"PCI IRQ mismatch: saved irq={irq_s} bdf={bdf_v} is no longer active "
                        "for that controller; refusing rollback"
                    ),
                    "actions": [],
                },
                as_json,
            )
            return EXIT_FAIL

    actions: list[dict[str, object]] = []
    ok = True
    for irq_s, orig_val in sorted(orig_map.items(), key=lambda kv: int(kv[0]) if kv[0].isdigit() else 0):
        bdf_label = str(saved_irq_bdfs.get(irq_s, "")) if isinstance(saved_irq_bdfs, dict) else ""
        if not str(irq_s).isdigit() or not isinstance(orig_val, str) or not orig_val.strip():
            ok = False
            actions.append({"irq": irq_s, "bdf": bdf_label, "irq_type": "", "target": orig_val, "status": "INVALID"})
            continue
        irq = int(irq_s)
        aff_path = roots.procfs / f"irq/{irq}/smp_affinity_list"
        cur = _read_text(aff_path)
        try:
            aff_path.write_text(f"{orig_val.strip()}\n", encoding="utf-8")
            got = _read_text(aff_path)
            status = "RESTORED" if got == orig_val.strip() else "VERIFY_FAIL"
            if status != "RESTORED":
                ok = False
        except OSError as exc:
            status = f"WRITE_FAIL:{exc.strerror or exc}"
            ok = False
        actions.append(
            {
                "irq": irq,
                "bdf": bdf_label,
                "irq_type": "",
                "current": cur,
                "target": orig_val.strip(),
                "status": status,
            }
        )

    msg = f"restored {len(actions)} IRQ(s) from {state_path}" if ok else "rollback incomplete"
    if ok:
        try:
            state_path.unlink(missing_ok=True)
        except OSError as exc:
            ok = False
            msg = f"restored IRQs but failed to unlink state file {state_path}: {exc.strerror or exc}"

    _emit(
        {
            "tool": TOOL,
            "mode": "rollback",
            "verdict": "PASS" if ok else "FAIL",
            "message": msg,
            "actions": actions,
        },
        as_json,
    )
    return EXIT_OK if ok else EXIT_FAIL


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    roots = Roots(
        sysfs=Path(args.sysfs_root),
        procfs=Path(args.procfs_root),
        cgroup=Path(args.cgroup_root),
        systemd=Path(args.systemd_root),
    )
    state_path = Path(args.state_file)
    mode = "rollback" if args.rollback else "apply" if args.apply else "verify" if args.verify else "dry-run"

    if args.rollback:
        return _do_rollback(roots, state_path, args.json)

    try:
        bdfs = _parse_bdfs(args.pci_bdfs)
    except ValueError as exc:
        _emit({"tool": TOOL, "mode": mode, "verdict": "USAGE", "message": str(exc), "actions": []}, args.json)
        return EXIT_USAGE

    online = _read_online_only(roots)
    if not online:
        _emit(
            {
                "tool": TOOL,
                "mode": mode,
                "verdict": "COULD-NOT-LOOK",
                "message": f"missing or unreadable {roots.sysfs / 'devices/system/cpu/online'}",
                "actions": [],
            },
            args.json,
        )
        return EXIT_FAIL

    topo = detect_topology(roots)
    topo_info = (
        {
            "family": topo.family,
            "source": topo.source,
            "pcores": format_cpulist(topo.pcores),
            "ecores": format_cpulist(topo.ecores),
            "online": format_cpulist(topo.online),
        }
        if topo is not None
        else None
    )

    irqs = discover_xhci_irqs(roots, bdfs)
    if not irqs:
        _emit(
            {
                "tool": TOOL,
                "mode": mode,
                "verdict": "COULD-NOT-LOOK",
                "message": f"FOUND NONE: no xhci_hcd IRQs discovered for {','.join(bdfs)}",
                "topology": topo_info,
                "actions": [],
            },
            args.json,
        )
        return EXIT_FAIL

    try:
        runners = discover_runner_cpusets(roots, online, args.runner_cpuset)
    except RunnerReadError as exc:
        _emit(
            {
                "tool": TOOL,
                "mode": mode,
                "verdict": "COULD-NOT-LOOK",
                "message": str(exc),
                "topology": topo_info,
                "actions": [],
            },
            args.json,
        )
        return EXIT_REFUSED
    except ValueError as exc:
        _emit(
            {"tool": TOOL, "mode": mode, "verdict": "USAGE", "message": f"invalid --exclude-cpuset: {exc}", "actions": []},
            args.json,
        )
        return EXIT_USAGE

    runner_info = [
        {"source": r.source, "cpus": format_cpulist(r.cpus), "unconfined": r.unconfined}
        for r in runners
    ]

    targets, rc, msg = choose_irq_targets(
        irqs=irqs,
        topo=topo,
        online=online,
        runners=runners,
        target_spec=args.target_cpus,
        spread=args.spread,
        allow_uniform=args.allow_uniform,
        allow_unconfined_runner=args.allow_unconfined_runner,
    )
    if targets is None:
        _emit(
            {
                "tool": TOOL,
                "mode": mode,
                "verdict": "REFUSED" if rc == EXIT_REFUSED else "USAGE",
                "message": msg,
                "topology": topo_info,
                "runner_cpusets": runner_info,
                "actions": [],
            },
            args.json,
        )
        return rc

    cur_boot_id = _read_boot_id(roots)
    live_irq_bdfs = {str(e.irq): e.bdf for e in irqs}
    orig_affinities: dict[str, str] = {}
    orig_irq_bdfs: dict[str, str] = {}
    if state_path.is_file():
        try:
            existing = json.loads(state_path.read_text(encoding="utf-8"))
            if isinstance(existing, dict) and isinstance(existing.get("orig_affinities"), dict):
                saved_bid = existing.get("boot_id")
                saved_orig = existing["orig_affinities"]
                saved_bdfs = existing.get("irq_bdfs")
                if isinstance(saved_bid, str) and saved_bid and cur_boot_id and saved_bid == cur_boot_id:
                    # Same-boot snapshot must have exact matching orig_affinities/irq_bdfs keys,
                    # valid BDF strings, and live BDF match for EVERY retained saved IRQ.
                    bdfs_ok = (
                        isinstance(saved_bdfs, dict)
                        and bool(saved_orig)
                        and set(saved_orig.keys()) == set(saved_bdfs.keys())
                        and all(
                            isinstance(k, str)
                            and k.isdigit()
                            and isinstance(saved_bdfs[k], str)
                            and bool(_BDF_RE.match(saved_bdfs[k]))
                            and k in live_irq_bdfs
                            and saved_bdfs[k] == live_irq_bdfs[k]
                            for k in saved_orig
                        )
                    )
                    if not bdfs_ok:
                        if mode == "apply":
                            _emit(
                                {
                                    "tool": TOOL,
                                    "mode": mode,
                                    "verdict": "REFUSED",
                                    "message": (
                                        f"existing same-boot state snapshot {state_path} has incomplete "
                                        "or mismatched irq_bdfs; refusing apply (zero IRQs modified)"
                                    ),
                                    "topology": topo_info,
                                    "runner_cpusets": runner_info,
                                    "actions": [],
                                },
                                args.json,
                            )
                            return EXIT_REFUSED
                    elif isinstance(saved_bdfs, dict):
                        orig_affinities = {str(k): str(v) for k, v in saved_orig.items()}
                        orig_irq_bdfs = {str(k): str(v) for k, v in saved_bdfs.items()}
        except (OSError, ValueError, json.JSONDecodeError):
            orig_affinities = {}
            orig_irq_bdfs = {}

    planned: list[tuple[IrqEntry, int, str | None, str | None, bool]] = []
    state_dirty = False
    for entry in irqs:
        want = targets[entry.irq]
        aff_path = roots.procfs / f"irq/{entry.irq}/smp_affinity_list"
        eff_path = roots.procfs / f"irq/{entry.irq}/effective_affinity_list"
        cur = _read_text(aff_path)
        eff = _read_text(eff_path)
        if cur is None:
            planned.append((entry, want, None, eff, False))
            continue
        try:
            cur_set = parse_cpulist(cur)
        except ValueError:
            cur_set = set()
        try:
            eff_set = parse_cpulist(eff) if eff else None
        except ValueError:
            eff_set = None
        already_pinned = cur_set == {want} and (eff_set is None or eff_set == {want})
        if mode == "apply" and not already_pinned and str(entry.irq) not in orig_affinities:
            orig_affinities[str(entry.irq)] = cur
            orig_irq_bdfs[str(entry.irq)] = entry.bdf
            state_dirty = True
        planned.append((entry, want, cur, eff, already_pinned))

    # Persist the original snapshot BEFORE mutating any smp_affinity_list.
    if mode == "apply" and state_dirty:
        if not cur_boot_id:
            _emit(
                {
                    "tool": TOOL,
                    "mode": mode,
                    "verdict": "COULD-NOT-LOOK",
                    "message": (
                        f"missing or unreadable {roots.procfs / 'sys/kernel/random/boot_id'}; "
                        "refusing to write unguarded snapshot (zero IRQs modified)"
                    ),
                    "topology": topo_info,
                    "runner_cpusets": runner_info,
                    "actions": [],
                },
                args.json,
            )
            return EXIT_REFUSED
        snapshot: dict[str, object] = {
            "tool": TOOL,
            "boot_id": cur_boot_id,
            "orig_affinities": orig_affinities,
            "irq_bdfs": orig_irq_bdfs,
        }
        try:
            _atomic_write_json(state_path, snapshot)
        except OSError as exc:
            _emit(
                {
                    "tool": TOOL,
                    "mode": mode,
                    "verdict": "FAIL",
                    "message": (
                        f"failed to persist pre-apply state snapshot {state_path}: "
                        f"{exc.strerror or exc}; zero IRQs modified"
                    ),
                    "topology": topo_info,
                    "runner_cpusets": runner_info,
                    "actions": [],
                },
                args.json,
            )
            return EXIT_FAIL

    actions: list[dict[str, object]] = []
    ok = True
    for entry, want, cur, eff, already_pinned in planned:
        want_s = str(want)
        aff_path = roots.procfs / f"irq/{entry.irq}/smp_affinity_list"
        eff_path = roots.procfs / f"irq/{entry.irq}/effective_affinity_list"
        if cur is None:
            ok = False
            actions.append(
                {
                    "irq": entry.irq,
                    "bdf": entry.bdf,
                    "irq_type": entry.irq_type,
                    "current": None,
                    "effective": eff,
                    "target": want_s,
                    "status": "COULD-NOT-LOOK",
                }
            )
            continue

        if mode == "dry-run":
            status = "UNCHANGED" if already_pinned else "WOULD_PIN"
        elif mode == "verify":
            status = "PASS" if already_pinned else "FAIL"
            if not already_pinned:
                ok = False
        else:  # apply
            if already_pinned:
                status = "UNCHANGED"
            else:
                try:
                    aff_path.write_text(f"{want_s}\n", encoding="utf-8")
                    got = _read_text(aff_path)
                    got_eff = _read_text(eff_path)
                    got_set = parse_cpulist(got) if got else set()
                    got_eff_set = parse_cpulist(got_eff) if got_eff else None
                    if got_set == {want} and (got_eff_set is None or got_eff_set == {want}):
                        status = "PINNED"
                    else:
                        status = "VERIFY_FAIL"
                        ok = False
                except (OSError, ValueError) as exc:
                    status = f"WRITE_FAIL:{exc}"
                    ok = False

        actions.append(
            {
                "irq": entry.irq,
                "bdf": entry.bdf,
                "irq_type": entry.irq_type,
                "source": entry.source,
                "current": cur,
                "effective": eff,
                "target": want_s,
                "status": status,
            }
        )

    verdict = (
        "DRY-RUN"
        if mode == "dry-run"
        else ("PASS" if ok else "FAIL")
    )
    _emit(
        {
            "tool": TOOL,
            "mode": mode,
            "verdict": verdict,
            "message": f"FOUND {len(irqs)} xhci_hcd IRQ(s)",
            "topology": topo_info,
            "runner_cpusets": runner_info,
            "actions": actions,
        },
        args.json,
    )
    return EXIT_OK if ok else EXIT_FAIL


if __name__ == "__main__":
    sys.exit(main())
