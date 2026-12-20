#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""bd-boylenet6-profiler.py — Read-only USB-C boylenet5/6 kernel profiler & AF_XDP probe.

Parses `/proc/interrupts`, `/proc/softirqs`, `ethtool -S` (`usb_dbc_net` and
`xhci_dbc_net`), `/proc/net/dev`, `mpstat`, `perf stat`, and `perf report --stdio`
to compute exact cycles/packet, URBs/sec, bytes/URB, P-core 5 headroom %, and
bottleneck classification across four regimes:

  - CRC_BOUND
  - URB_RING_STARVED
  - PCORE_SOFTIRQ_BOUND
  - HUB_TURNAROUND_BOUND

Also includes an `AF_XDP` (`XDP_ZEROCOPY` / `XDP_COPY`) capability probe for
USB-C netdevs. All live capture operations are read-only (zero kernel mutations).
Stdlib-only Python 3.11+.
"""

from __future__ import annotations

import argparse
import ctypes
import errno
import json
import mmap
import os
import re
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

# Linux AF_XDP ABI constants (<linux/if_xdp.h>, <sys/socket.h>)
AF_XDP = 44
XDP_SHARED_UMEM = 1 << 0
XDP_COPY = 1 << 1
XDP_ZEROCOPY = 1 << 2
SOL_XDP = 283
XDP_RX_RING = 2
XDP_TX_RING = 3
XDP_UMEM_REG = 4
XDP_UMEM_FILL_RING = 5
XDP_UMEM_COMPLETION_RING = 6

_SECTION_RE = re.compile(r"^===([A-Z0-9_]+)===\s*$")
_ETHTOOL_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_]+):\s*(-?\d+)\s*$")
_PERF_SAMPLES_RE = re.compile(
    r"^#\s*Samples:\s*(\d+)\s*([KMB]?)\s+of event\s+'([^']+)'"
)
_SAMPLE_SUFFIX = {"": 1, "K": 1_000, "M": 1_000_000, "B": 1_000_000_000}
_PERF_LOST_RE = re.compile(r"^#\s*Total Lost Samples:\s*(\d+)")
_PERF_EVENT_COUNT_RE = re.compile(r"^#\s*Event count \(approx\.\):\s*(\d+)")
_PERF_ROW_RE = re.compile(
    r"^\s*(\d+(?:\.\d+)?)%\s+(?:(\d+(?:\.\d+)?)%\s+)?(\S+)\s+(\S+)\s+(\[[^\]]+\])\s+(.+?)\s*$"
)
_MPSTAT_ROW_RE = re.compile(
    r"^(?:Average:|\d{1,2}:\d{2}:\d{2}(?:\s+[AP]M)?)\s+(all|\d+)\s+"
    r"(\d+(?:\.\d+)?)\s+(\d+(?:\.\d+)?)\s+(\d+(?:\.\d+)?)\s+(\d+(?:\.\d+)?)\s+"
    r"(\d+(?:\.\d+)?)\s+(\d+(?:\.\d+)?)\s+(\d+(?:\.\d+)?)\s+(\d+(?:\.\d+)?)\s+"
    r"(\d+(?:\.\d+)?)\s+(\d+(?:\.\d+)?)\s*$"
)
_PERF_STAT_LINE_RE = re.compile(r"^\s*([\d,]+)\s+([^\s#]+)(?:\s+#\s*(.*?))?\s*$")
_PERF_STAT_ELAPSED_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s+seconds time elapsed")

_HOST_ONLY_MARKERS = frozenset(
    {"rx_page_pool_slow_allocs", "rx_page_pool_ring_full", "tx_spsc_handoffs", "tx_sg_superframes"}
)
_TARGET_ONLY_MARKERS = frozenset(
    {"tx_ring_full_stops", "tx_evt_stale", "tx_evt_unmatched", "tx_td_bounce_pkts"}
)


def split_sections(text: str) -> dict[str, str]:
    """Split a `===SECTION===`-delimited snapshot text into a mapping."""
    sections: dict[str, list[str]] = {}
    current: str | None = None
    for line in text.splitlines():
        m = _SECTION_RE.match(line)
        if m:
            current = m.group(1)
            sections.setdefault(current, [])
            continue
        if current is not None:
            sections[current].append(line)
    return {k: "\n".join(v) + ("\n" if v else "") for k, v in sections.items()}


def parse_timestamp(text: str) -> float | None:
    """Parse floating-point epoch seconds from a `TS` section."""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            return float(stripped)
        except ValueError:
            return None
    return None


def parse_proc_interrupts(text: str, irq_pattern: str = "xhci_hcd") -> dict[str, dict[str, Any]]:
    """Parse `/proc/interrupts` and return IRQ entries matching `irq_pattern`."""
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        return {}
    header_tokens = lines[0].split()
    cpu_ids = [int(tok[3:]) for tok in header_tokens if tok.startswith("CPU") and tok[3:].isdigit()]
    if not cpu_ids:
        return {}
    pat = re.compile(irq_pattern, re.IGNORECASE)
    num_cpus = len(cpu_ids)
    out: dict[str, dict[str, Any]] = {}
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < num_cpus + 2:
            continue
        irq_label = parts[0].rstrip(":")
        counts_raw = parts[1 : 1 + num_cpus]
        if not all(tok.isdigit() for tok in counts_raw):
            continue
        desc = " ".join(parts[1 + num_cpus :])
        if not pat.search(desc) and not pat.search(irq_label):
            continue
        per_cpu = {cpu_ids[i]: int(counts_raw[i]) for i in range(num_cpus)}
        out[irq_label] = {
            "irq": irq_label,
            "per_cpu": per_cpu,
            "total": sum(per_cpu.values()),
            "desc": desc,
        }
    return out


def delta_interrupts(
    before: dict[str, dict[str, Any]],
    after: dict[str, dict[str, Any]],
    duration_s: float,
    target_cpu: int = 5,
) -> dict[str, Any]:
    """Compute per-IRQ and target-CPU deltas/rates between two snapshots."""
    common = sorted(set(before) & set(after))
    if not common or duration_s <= 0:
        return {
            "status": "UNKNOWN",
            "primary_irq": None,
            "total_delta": None,
            "irq_per_s": None,
            "cpu_delta": None,
            "cpu_irq_per_s": None,
            "cpu_share_pct": None,
            "reset_detected": False,
            "irqs": {},
        }
    per_irq: dict[str, dict[str, Any]] = {}
    reset_detected = False
    total_delta = 0
    cpu_delta_total = 0
    primary_irq: str | None = None
    primary_delta = -1
    for irq in common:
        b = before[irq]
        a = after[irq]
        d_total = a["total"] - b["total"]
        b_cpu = b["per_cpu"].get(target_cpu, 0)
        a_cpu = a["per_cpu"].get(target_cpu, 0)
        d_cpu = a_cpu - b_cpu
        if d_total < 0 or d_cpu < 0:
            reset_detected = True
            per_irq[irq] = {
                "total_delta": None,
                "irq_per_s": None,
                "cpu_delta": None,
                "cpu_irq_per_s": None,
                "desc": a["desc"],
                "reset": True,
            }
            continue
        total_delta += d_total
        cpu_delta_total += d_cpu
        per_irq[irq] = {
            "total_delta": d_total,
            "irq_per_s": d_total / duration_s,
            "cpu_delta": d_cpu,
            "cpu_irq_per_s": d_cpu / duration_s,
            "desc": a["desc"],
            "reset": False,
        }
        if d_total > primary_delta:
            primary_delta = d_total
            primary_irq = irq
    if reset_detected:
        return {
            "status": "RESET",
            "primary_irq": primary_irq,
            "total_delta": None,
            "irq_per_s": None,
            "cpu_delta": None,
            "cpu_irq_per_s": None,
            "cpu_share_pct": None,
            "reset_detected": True,
            "irqs": per_irq,
        }
    cpu_share = (100.0 * cpu_delta_total / total_delta) if total_delta > 0 else 0.0
    return {
        "status": "OK",
        "primary_irq": primary_irq,
        "total_delta": total_delta,
        "irq_per_s": total_delta / duration_s,
        "cpu_delta": cpu_delta_total,
        "cpu_irq_per_s": cpu_delta_total / duration_s,
        "cpu_share_pct": cpu_share,
        "reset_detected": False,
        "irqs": per_irq,
    }


def parse_proc_softirqs(text: str) -> dict[str, dict[int, int]]:
    """Parse `/proc/softirqs` into `{NAME: {cpu: count}}`."""
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        return {}
    header_tokens = lines[0].split()
    cpu_ids = [int(tok[3:]) for tok in header_tokens if tok.startswith("CPU") and tok[3:].isdigit()]
    if not cpu_ids:
        return {}
    num_cpus = len(cpu_ids)
    out: dict[str, dict[int, int]] = {}
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < num_cpus + 1:
            continue
        name = parts[0].rstrip(":")
        counts_raw = parts[1 : 1 + num_cpus]
        if not all(tok.isdigit() for tok in counts_raw):
            continue
        out[name] = {cpu_ids[i]: int(counts_raw[i]) for i in range(num_cpus)}
    return out


def delta_softirqs(
    before: dict[str, dict[int, int]],
    after: dict[str, dict[int, int]],
    duration_s: float,
    target_cpu: int = 5,
) -> dict[str, dict[str, Any]]:
    """Compute per-softirq total and target-CPU deltas and rates."""
    if duration_s <= 0:
        return {}
    out: dict[str, dict[str, Any]] = {}
    for name in sorted(set(before) & set(after)):
        b_map, a_map = before[name], after[name]
        common_cpus = sorted(set(b_map) & set(a_map))
        total_d = sum(a_map[c] - b_map[c] for c in common_cpus)
        cpu_d = a_map.get(target_cpu, 0) - b_map.get(target_cpu, 0)
        if total_d < 0 or cpu_d < 0:
            out[name] = {
                "total_delta": None,
                "total_per_s": None,
                "cpu_delta": None,
                "cpu_per_s": None,
                "reset": True,
            }
        else:
            out[name] = {
                "total_delta": total_d,
                "total_per_s": total_d / duration_s,
                "cpu_delta": cpu_d,
                "cpu_per_s": cpu_d / duration_s,
                "reset": False,
            }
    return out


def parse_ethtool_stats(text: str) -> dict[str, int]:
    """Parse `ethtool -S <iface>` output into `{counter: int}`."""
    stats: dict[str, int] = {}
    for line in text.splitlines():
        m = _ETHTOOL_LINE_RE.match(line)
        if m:
            stats[m.group(1)] = int(m.group(2))
    return stats


def detect_driver_family(stats: dict[str, int]) -> str:
    """Identify `usb_dbc_net` (host) vs `xhci_dbc_net` (target) from counter names."""
    keys = set(stats)
    if keys & _HOST_ONLY_MARKERS:
        return "usb_dbc_net"
    if keys & _TARGET_ONLY_MARKERS:
        return "xhci_dbc_net"
    return "unknown"


def delta_ethtool_stats(
    before: dict[str, int],
    after: dict[str, int],
    duration_s: float,
    tx_bytes_delta: int | None = None,
    rx_bytes_delta: int | None = None,
) -> dict[str, Any]:
    """Compute deltas and superframe packing metrics for `usb_dbc_net` / `xhci_dbc_net`."""
    family = detect_driver_family(after or before)
    resets: list[str] = []
    deltas: dict[str, int] = {}
    for key in sorted(set(before) & set(after)):
        if key in ("wire_mode", "v5_crc_mode"):
            continue
        diff = after[key] - before[key]
        if diff < 0:
            resets.append(key)
        else:
            deltas[key] = diff

    tx_sf = deltas.get("tx_superframes")
    tx_sub = deltas.get("tx_subframes")
    rx_sf = deltas.get("rx_superframes")
    rx_sub = deltas.get("rx_subframes")

    avg_tx_pkts = (tx_sub / tx_sf) if (tx_sf and tx_sub is not None) else None
    avg_rx_pkts = (rx_sub / rx_sf) if (rx_sf and rx_sub is not None) else None
    avg_tx_bytes = (
        (tx_bytes_delta / tx_sf) if (tx_sf and tx_bytes_delta is not None and tx_bytes_delta >= 0) else None
    )
    avg_rx_bytes = (
        (rx_bytes_delta / rx_sf) if (rx_sf and rx_bytes_delta is not None and rx_bytes_delta >= 0) else None
    )

    # URB / ring starvation aggregate across target and host counter sets.
    # Target-only counters are optional on host `usb_dbc_net`, but missing or
    # vanished-mid-window values on `xhci_dbc_net` must fail closed as None.
    starved_keys = ("tx_ring_full_stops", "tx_evt_unmatched", "tx_evt_stale")
    starved_reset = any(k in resets for k in starved_keys)
    starved_vanished = any((k in before) != (k in after) for k in starved_keys)
    starved_missing_target = family == "xhci_dbc_net" and any(k not in deltas for k in starved_keys)
    tx_urb_starved: int | None = (
        None
        if (starved_reset or starved_vanished or starved_missing_target)
        else sum(deltas.get(k, 0) for k in starved_keys)
    )
    rx_recycles = None if "rx_page_pool_recycles" in resets else deltas.get("rx_page_pool_recycles", 0)
    rx_slow = None if "rx_page_pool_slow_allocs" in resets else deltas.get("rx_page_pool_slow_allocs", 0)
    # Every completed v5 RX superframe either recycles a page_pool page or triggers a slow alloc
    if rx_recycles is None or (family == "usb_dbc_net" and rx_slow is None):
        rx_resubmit: int | None = None
    else:
        rx_resubmit = rx_recycles + (rx_slow or 0) if family == "usb_dbc_net" else rx_recycles

    return {
        "driver_family": family,
        "wire_mode": after.get("wire_mode", before.get("wire_mode")),
        "v5_crc_mode": after.get("v5_crc_mode", before.get("v5_crc_mode")),
        "deltas": deltas,
        "resets": resets,
        "counter_reset": bool(resets),
        "tx_superframes_delta": tx_sf,
        "tx_subframes_delta": tx_sub,
        "rx_superframes_delta": rx_sf,
        "rx_subframes_delta": rx_sub,
        "tx_sf_per_s": (tx_sf / duration_s) if (tx_sf is not None and duration_s > 0) else None,
        "rx_sf_per_s": (rx_sf / duration_s) if (rx_sf is not None and duration_s > 0) else None,
        "avg_tx_pkts_per_sf": avg_tx_pkts,
        "avg_rx_pkts_per_sf": avg_rx_pkts,
        "avg_tx_bytes_per_sf": avg_tx_bytes,
        "avg_rx_bytes_per_sf": avg_rx_bytes,
        "tx_urb_starved": tx_urb_starved,
        "tx_evt_short_residual_delta": None if "tx_evt_short_residual" in resets else deltas.get("tx_evt_short_residual", 0),
        "rx_page_pool_recycles_delta": rx_recycles,
        "rx_page_pool_slow_allocs_delta": rx_slow,
        "rx_page_pool_ring_full_delta": None if "rx_page_pool_ring_full" in resets else deltas.get("rx_page_pool_ring_full", 0),
        "rx_resubmit_delta": rx_resubmit,
        "v5_crc_err_delta": None if "rx_v5_crc_err" in resets else deltas.get("rx_v5_crc_err"),
        "v5_seq_gaps_delta": None if "rx_v5_seq_gaps" in resets else deltas.get("rx_v5_seq_gaps", 0),
        "rx_superframe_errors_delta": None if "rx_superframe_errors" in resets else deltas.get("rx_superframe_errors", 0),
        "rx_v5_short_trunc_drops_delta": None if "rx_v5_short_trunc_drops" in resets else deltas.get("rx_v5_short_trunc_drops", 0),
        "tx_td_bounce_pkts_delta": None if "tx_td_bounce_pkts" in resets else deltas.get("tx_td_bounce_pkts", 0),
        "tx_td_align_copies_delta": None if "tx_td_align_copies" in resets else deltas.get("tx_td_align_copies", 0),
        "tx_td_unaligned_delta": None if "tx_td_unaligned" in resets else deltas.get("tx_td_unaligned", 0),
        "tx_spsc_handoffs_delta": None if "tx_spsc_handoffs" in resets else deltas.get("tx_spsc_handoffs", 0),
        "tx_sg_superframes_delta": None if "tx_sg_superframes" in resets else deltas.get("tx_sg_superframes", 0),
    }


def parse_proc_net_dev(text: str, iface: str) -> dict[str, int] | None:
    """Parse `/proc/net/dev` counters for a single interface."""
    target = f"{iface}:"
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped.startswith(target):
            continue
        fields = stripped[len(target) :].split()
        if len(fields) < 12:
            return None
        return {
            "rx_bytes": int(fields[0]),
            "rx_packets": int(fields[1]),
            "rx_errs": int(fields[2]),
            "rx_drop": int(fields[3]),
            "tx_bytes": int(fields[8]),
            "tx_packets": int(fields[9]),
            "tx_errs": int(fields[10]),
            "tx_drop": int(fields[11]),
        }
    return None


def parse_mpstat(text: str) -> dict[str, Any]:
    """Parse `mpstat -P <cpu> 1 N` output into per-second samples and averages."""
    samples: dict[int | str, list[dict[str, float]]] = {}
    average: dict[int | str, dict[str, float]] = {}
    for line in text.splitlines():
        m = _MPSTAT_ROW_RE.match(line.strip())
        if not m:
            continue
        cpu_raw = m.group(1)
        cpu_key: int | str = "all" if cpu_raw == "all" else int(cpu_raw)
        vals = {
            "usr": float(m.group(2)),
            "nice": float(m.group(3)),
            "sys": float(m.group(4)),
            "iowait": float(m.group(5)),
            "irq": float(m.group(6)),
            "soft": float(m.group(7)),
            "steal": float(m.group(8)),
            "guest": float(m.group(9)),
            "gnice": float(m.group(10)),
            "idle": float(m.group(11)),
        }
        if line.strip().startswith("Average:"):
            average[cpu_key] = vals
        else:
            samples.setdefault(cpu_key, []).append(vals)
    # Fallback average if Average: footer was truncated
    for cpu_key, rows in samples.items():
        if cpu_key not in average and rows:
            average[cpu_key] = {
                k: sum(r[k] for r in rows) / len(rows) for k in rows[0]
            }
    return {"samples": samples, "average": average}


def parse_perf_stat(text: str) -> dict[str, Any]:
    """Parse `perf stat` output supporting hybrid Arrow Lake PMU event names."""
    metrics: dict[str, Any] = {
        "cycles": None,
        "instructions": None,
        "ipc": None,
        "cache_references": None,
        "cache_misses": None,
        "cache_miss_pct": None,
        "branches": None,
        "branch_misses": None,
        "context_switches": None,
        "cpu_migrations": None,
        "irq_entries": None,
        "softirq_entries": None,
        "elapsed_s": None,
        "raw_events": {},
    }
    for line in text.splitlines():
        em = _PERF_STAT_ELAPSED_RE.match(line)
        if em:
            metrics["elapsed_s"] = float(em.group(1))
            continue
        m = _PERF_STAT_LINE_RE.match(line)
        if not m:
            continue
        val = int(m.group(1).replace(",", ""))
        ev = m.group(2)
        metrics["raw_events"][ev] = val
        # Normalize hybrid PMU prefixes like `cpu_core/cycles/`
        norm = ev.split("/", 1)[1].rstrip("/") if "/" in ev and not ev.startswith("irq:") and not ev.startswith("softirq:") else ev
        if norm == "cycles":
            metrics["cycles"] = (metrics["cycles"] or 0) + val
        elif norm == "instructions":
            metrics["instructions"] = (metrics["instructions"] or 0) + val
        elif norm == "cache-references":
            metrics["cache_references"] = (metrics["cache_references"] or 0) + val
        elif norm == "cache-misses":
            metrics["cache_misses"] = (metrics["cache_misses"] or 0) + val
        elif norm in ("branch-instructions", "branches"):
            metrics["branches"] = (metrics["branches"] or 0) + val
        elif norm == "branch-misses":
            metrics["branch_misses"] = (metrics["branch_misses"] or 0) + val
        elif norm == "context-switches":
            metrics["context_switches"] = val
        elif norm == "cpu-migrations":
            metrics["cpu_migrations"] = val
        elif ev == "irq:irq_handler_entry":
            metrics["irq_entries"] = val
        elif ev == "softirq:softirq_entry":
            metrics["softirq_entries"] = val

    if metrics["cycles"] and metrics["instructions"] is not None:
        metrics["ipc"] = metrics["instructions"] / metrics["cycles"]
    if metrics["cache_references"] and metrics["cache_misses"] is not None:
        metrics["cache_miss_pct"] = 100.0 * metrics["cache_misses"] / metrics["cache_references"]
    return metrics


def categorize_symbol(symbol: str, command: str = "", dso: str = "", scope: str = "[k]") -> str:
    """Map a perf symbol to a boylenet6 profiling subsystem category."""
    low = symbol.lower()
    if "crc32" in low or "pclmul" in low:
        return "crc32c"
    if "usb_dbc_" in low:
        return "usb_dbc_net"
    if "dbc_net_" in low or "xhci_dbc_" in low:
        return "xhci_dbc_net"
    if "intel_idle" in low or "acpi_idle" in low or "cpuidle" in low or low == "do_idle":
        return "idle"
    if scope == "[.]":
        if "iperf" in command.lower() or "iperf" in dso.lower() or "libc" in dso.lower():
            return "userspace_iperf3"
        return "other_user"
    if "page_pool" in low or "kernel_init_pages" in low or "__alloc_pages" in low or "prep_new_page" in low or "clear_page" in low or "sk_page_frag" in low or "free_unref_page" in low:
        return "page_pool_alloc"
    if any(tok in low for tok in ("_copy_from_iter", "_copy_to_iter", "skb_copy", "memcpy", "memmove", "__alloc_skb", "napi_build_skb", "kfree_skb", "skb_release", "csum_partial", "__skb_checksum")):
        return "skb_copy"
    if any(tok in low for tok in ("xhci_", "usb_hcd", "giveback_urb", "hcd_")):
        return "xhci_hcd"
    if any(tok in low for tok in ("dma_", "iommu_", "dmar_", "iotlb", "clflush", "swiotlb")):
        return "dma_iommu"
    if any(tok in low for tok in ("_raw_spin_lock", "_raw_spin_unlock", "queued_spin_lock", "native_queued_spin", "mutex_", "rwsem")):
        return "locking"
    if any(tok in low for tok in ("net_rx_action", "__napi_poll", "napi_complete", "__do_softirq", "handle_softirqs", "tasklet_", "hrtimer_")):
        return "napi_softirq"
    if any(tok in low for tok in ("tcp_", "ip_", "dev_queue_xmit", "dev_hard_start_xmit", "validate_xmit", "sch_direct_xmit", "fq_", "qdisc_", "gro_", "inet_", "sock_", "skb_gso")):
        return "tcp_gso_stack"
    return "other_kernel"


def _normalize_perf_event_name(event: str | None) -> str | None:
    if not event:
        return None
    if "/" in event and not event.startswith(("irq:", "softirq:")):
        return event.split("/", 1)[1].strip("/")
    return event.strip("/")


def _finalize_perf_block(block: dict[str, Any]) -> dict[str, Any]:
    cats = dict(sorted(block["category_totals"].items(), key=lambda kv: kv[1], reverse=True))
    return {
        "event": block["event"],
        "samples": block["samples"],
        "event_count": block["event_count"],
        "symbol_count_total": len(block["symbols"]),
        "symbols": block["symbols"],
        "category_totals": cats,
    }


def parse_perf_report(text: str, limit: int = 25) -> dict[str, Any]:
    """Parse `perf report --stdio --no-children` with per-event multi-PMU weighting."""
    lost_samples: int | None = None
    blocks: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None

    def _new_block(ev: str | None = None, samp: int | None = None) -> dict[str, Any]:
        blk: dict[str, Any] = {
            "event": ev,
            "samples": samp,
            "event_count": None,
            "symbols": [],
            "category_totals": {},
        }
        blocks.append(blk)
        return blk

    for line in text.splitlines():
        if line.startswith("#"):
            sm = _PERF_SAMPLES_RE.match(line)
            if sm:
                current = _new_block(
                    ev=sm.group(3),
                    samp=int(sm.group(1)) * _SAMPLE_SUFFIX.get(sm.group(2), 1),
                )
                continue
            lm = _PERF_LOST_RE.match(line)
            if lm:
                lost_samples = int(lm.group(1))
                continue
            em = _PERF_EVENT_COUNT_RE.match(line)
            if em:
                if current is None:
                    current = _new_block()
                current["event_count"] = int(em.group(1))
                continue
            continue
        if line.startswith("==="):
            break
        m = _PERF_ROW_RE.match(line)
        if not m:
            continue
        if current is None:
            current = _new_block()
        if m.group(2) is not None:
            children_pct: float | None = float(m.group(1))
            overhead = float(m.group(2))
        else:
            children_pct = None
            overhead = float(m.group(1))
        command = m.group(3)
        dso = m.group(4)
        scope = m.group(5)
        symbol = m.group(6).strip()
        cat = categorize_symbol(symbol, command=command, dso=dso, scope=scope)
        entry = {
            "overhead_pct": overhead,
            "children_pct": children_pct,
            "command": command,
            "dso": dso,
            "scope": scope,
            "symbol": symbol,
            "category": cat,
        }
        current["symbols"].append(entry)
        current["category_totals"][cat] = round(current["category_totals"].get(cat, 0.0) + overhead, 4)

    finalized_blocks = [_finalize_perf_block(b) for b in blocks]
    active_blocks = [
        b for b in finalized_blocks if b["symbols"] or (b["samples"] or 0) > 0 or (b["event_count"] or 0) > 0
    ]

    if not active_blocks:
        return {
            "samples": finalized_blocks[0]["samples"] if finalized_blocks else None,
            "lost_samples": lost_samples,
            "event": finalized_blocks[0]["event"] if finalized_blocks else None,
            "event_count": finalized_blocks[0]["event_count"] if finalized_blocks else None,
            "aggregation": "single_block",
            "events": finalized_blocks,
            "symbol_count_total": 0,
            "symbols": [],
            "category_totals": {},
        }

    if len(active_blocks) == 1:
        only = active_blocks[0]
        return {
            "samples": only["samples"],
            "lost_samples": lost_samples,
            "event": only["event"],
            "event_count": only["event_count"],
            "aggregation": "single_block",
            "events": finalized_blocks,
            "symbol_count_total": only["symbol_count_total"],
            "symbols": only["symbols"][:limit],
            "category_totals": only["category_totals"],
        }

    norm_events = {_normalize_perf_event_name(b["event"]) for b in active_blocks}
    same_event = len(norm_events) == 1 and None not in norm_events
    all_event_counts = all(isinstance(b["event_count"], int) and b["event_count"] > 0 for b in active_blocks)
    all_samples = all(isinstance(b["samples"], int) and b["samples"] > 0 for b in active_blocks)

    if same_event and (all_event_counts or all_samples):
        weight_key = "event_count" if all_event_counts else "samples"
        aggregation = "event_count_weighted" if all_event_counts else "sample_weighted"
        total_weight = sum(int(b[weight_key]) for b in active_blocks)
        weighted_cats: dict[str, float] = {}
        weighted_syms: list[dict[str, Any]] = []
        for b in active_blocks:
            w = int(b[weight_key]) / total_weight
            for cat, pct in b["category_totals"].items():
                weighted_cats[cat] = weighted_cats.get(cat, 0.0) + pct * w
            for sym in b["symbols"]:
                weighted_syms.append(
                    {
                        **sym,
                        "event": b["event"],
                        "raw_overhead_pct": sym["overhead_pct"],
                        "overhead_pct": round(sym["overhead_pct"] * w, 4),
                    }
                )
        weighted_syms.sort(key=lambda s: s["overhead_pct"], reverse=True)
        rounded_cats = {k: round(v, 4) for k, v in sorted(weighted_cats.items(), key=lambda kv: kv[1], reverse=True)}
        total_samples = sum(int(b["samples"]) for b in active_blocks) if all_samples else None
        total_event_count = sum(int(b["event_count"]) for b in active_blocks) if all_event_counts else None
        return {
            "samples": total_samples,
            "lost_samples": lost_samples,
            "event": next(iter(norm_events)),
            "event_count": total_event_count,
            "aggregation": aggregation,
            "events": finalized_blocks,
            "symbol_count_total": len(weighted_syms),
            "symbols": weighted_syms[:limit],
            "category_totals": rounded_cats,
        }

    # Incompatible events or missing weights: never sum percentages across blocks.
    primary = next(
        (b for b in active_blocks if b["symbols"] and "cycles" in (b["event"] or "").lower()),
        next((b for b in active_blocks if b["symbols"]), active_blocks[0]),
    )
    return {
        "samples": primary["samples"],
        "lost_samples": lost_samples,
        "event": primary["event"],
        "event_count": primary["event_count"],
        "aggregation": "primary_block_only",
        "events": finalized_blocks,
        "symbol_count_total": primary["symbol_count_total"],
        "symbols": primary["symbols"][:limit],
        "category_totals": primary["category_totals"],
    }


def compute_derived_metrics(
    *,
    duration_s: float,
    tx_bytes_delta: int | None,
    rx_bytes_delta: int | None,
    tx_packets_delta: int | None,
    rx_packets_delta: int | None,
    ethtool_delta: dict[str, Any],
    mpstat_cpu5: dict[str, float] | None,
    perf_stat: dict[str, Any] | None = None,
    perf_report: dict[str, Any] | None = None,
    cpu_mhz: float = 4500.0,
) -> dict[str, Any]:
    """Compute throughput, URB rates, bytes/URB, cycles/packet, and P-core 5 headroom."""
    tx_gbps = (tx_bytes_delta * 8.0 / duration_s / 1e9) if (tx_bytes_delta is not None and duration_s > 0) else None
    rx_gbps = (rx_bytes_delta * 8.0 / duration_s / 1e9) if (rx_bytes_delta is not None and duration_s > 0) else None
    total_gbps = (
        (tx_gbps or 0.0) + (rx_gbps or 0.0)
        if (tx_gbps is not None or rx_gbps is not None)
        else None
    )

    tx_sf = ethtool_delta.get("tx_superframes_delta") or 0
    rx_sf = ethtool_delta.get("rx_superframes_delta") or 0
    total_sf = tx_sf + rx_sf
    urbs_per_s = (total_sf / duration_s) if (duration_s > 0 and total_sf > 0) else None

    bytes_per_urb = ethtool_delta.get("avg_tx_bytes_per_sf")
    if bytes_per_urb is None:
        bytes_per_urb = ethtool_delta.get("avg_rx_bytes_per_sf")
    pkts_per_sf = ethtool_delta.get("avg_tx_pkts_per_sf")
    if pkts_per_sf is None:
        pkts_per_sf = ethtool_delta.get("avg_rx_pkts_per_sf")

    total_pkts = ((tx_packets_delta or 0) + (rx_packets_delta or 0)) or None
    total_bytes = ((tx_bytes_delta or 0) + (rx_bytes_delta or 0)) or None

    cycles_per_packet: float | None = None
    cycles_per_byte: float | None = None
    cycles_source = "unavailable"
    if perf_stat and perf_stat.get("cycles") and total_pkts:
        stat_dur = perf_stat.get("elapsed_s") or duration_s
        if stat_dur and stat_dur > 0:
            cycles_per_s = perf_stat["cycles"] / stat_dur
            pps = total_pkts / duration_s if duration_s > 0 else 0.0
            if pps > 0:
                cycles_per_packet = cycles_per_s / pps
                cycles_source = "measured_pmu"
            bps = (total_bytes / duration_s) if (total_bytes and duration_s > 0) else 0.0
            if bps > 0:
                cycles_per_byte = cycles_per_s / bps
    elif mpstat_cpu5 and total_pkts and duration_s > 0:
        busy_frac = max(0.0, 100.0 - mpstat_cpu5["idle"]) / 100.0
        est_cycles_per_s = cpu_mhz * 1e6 * busy_frac
        pps = total_pkts / duration_s
        if pps > 0:
            cycles_per_packet = est_cycles_per_s / pps
            cycles_source = "estimated_from_mpstat"
        if total_bytes:
            bps = total_bytes / duration_s
            if bps > 0:
                cycles_per_byte = est_cycles_per_s / bps

    headroom_pct = mpstat_cpu5["idle"] if mpstat_cpu5 else None
    irq_soft_pct = (mpstat_cpu5["irq"] + mpstat_cpu5["soft"]) if mpstat_cpu5 else None
    crc_pct = (
        perf_report.get("category_totals", {}).get("crc32c", 0.0)
        if perf_report
        else None
    )

    return {
        "tx_gbps": tx_gbps,
        "rx_gbps": rx_gbps,
        "total_gbps": total_gbps,
        "urbs_per_s": urbs_per_s,
        "bytes_per_urb": bytes_per_urb,
        "pkts_per_sf": pkts_per_sf,
        "cpu_cycles_per_packet": cycles_per_packet,
        "cpu_cycles_per_byte": cycles_per_byte,
        "cycles_source": cycles_source,
        "pcore5_headroom_pct": headroom_pct,
        "pcore5_irq_soft_pct": irq_soft_pct,
        "crc32c_overhead_pct": crc_pct,
    }


def classify_bottleneck(
    *,
    ethtool_delta: dict[str, Any],
    mpstat_cpu5: dict[str, float] | None,
    perf_category_totals: dict[str, float],
    total_gbps: float | None,
    via_hub: bool = True,
    b_max_burst: int | None = 0,
    gen2_ceiling_gbps: float = 6.0,
    counter_reset: bool = False,
) -> dict[str, Any]:
    """Classify link bottleneck into one of 4 regimes (fail-closed `UNKNOWN` if incomplete/reset)."""
    has_reset = bool(
        counter_reset or ethtool_delta.get("counter_reset") or ethtool_delta.get("resets")
    )
    if has_reset:
        return {
            "regime": "UNKNOWN",
            "status": "COULD_NOT_LOOK",
            "confidence": "none",
            "counter_reset": True,
            "reasons": ["counter reset detected during sampling window"],
            "secondary_regimes": [],
        }

    if not ethtool_delta or ("deltas" in ethtool_delta and not ethtool_delta["deltas"]):
        return {
            "regime": "UNKNOWN",
            "status": "COULD_NOT_LOOK",
            "confidence": "none",
            "counter_reset": False,
            "reasons": ["missing ethtool telemetry"],
            "secondary_regimes": [],
        }

    if mpstat_cpu5 is None:
        return {
            "regime": "UNKNOWN",
            "status": "COULD_NOT_LOOK",
            "confidence": "none",
            "counter_reset": False,
            "reasons": ["missing CPU telemetry (mpstat)"],
            "secondary_regimes": [],
        }

    if total_gbps is None or total_gbps <= 0.0:
        return {
            "regime": "UNKNOWN",
            "status": "COULD_NOT_LOOK",
            "confidence": "none",
            "counter_reset": False,
            "reasons": [f"invalid or zero throughput ({total_gbps} Gbps)"],
            "secondary_regimes": [],
        }

    candidates: list[tuple[int, str, str]] = []

    crc_errs = ethtool_delta.get("v5_crc_err_delta")
    if crc_errs is None:
        return {
            "regime": "UNKNOWN",
            "status": "COULD_NOT_LOOK",
            "confidence": "none",
            "counter_reset": False,
            "reasons": ["missing CRC counter telemetry (rx_v5_crc_err)"],
            "secondary_regimes": [],
        }
    crc_pct = perf_category_totals.get("crc32c", 0.0) or 0.0
    if crc_errs > 0:
        candidates.append((100, "CRC_BOUND", f"rx_v5_crc_err delta={crc_errs} (>0)"))
    elif crc_pct >= 18.0 and mpstat_cpu5["idle"] <= 35.0:
        candidates.append((85, "CRC_BOUND", f"crc32c consumes {crc_pct:.2f}% of samples with low headroom"))

    tx_starved_raw = ethtool_delta.get("tx_urb_starved")
    if tx_starved_raw is None and (
        "tx_urb_starved" in ethtool_delta
        or ethtool_delta.get("driver_family") == "xhci_dbc_net"
    ):
        return {
            "regime": "UNKNOWN",
            "status": "COULD_NOT_LOOK",
            "confidence": "none",
            "counter_reset": False,
            "reasons": ["missing target starvation counter telemetry (tx_urb_starved)"],
            "secondary_regimes": [],
        }
    tx_starved = tx_starved_raw or 0
    short_res = ethtool_delta.get("tx_evt_short_residual_delta") or 0
    ring_full = ethtool_delta.get("rx_page_pool_ring_full_delta") or 0
    rx_slow = ethtool_delta.get("rx_page_pool_slow_allocs_delta") or 0
    rx_sf = ethtool_delta.get("rx_superframes_delta") or 0
    if tx_starved > 0 or short_res > 0 or ring_full > 0:
        detail = (
            f"tx_urb_starved={tx_starved}, tx_evt_short_residual={short_res}, "
            f"rx_page_pool_ring_full={ring_full}"
        )
        candidates.append((90, "URB_RING_STARVED", detail))
    elif rx_sf > 0 and (rx_slow / rx_sf) >= 0.25:
        candidates.append(
            (
                75,
                "URB_RING_STARVED",
                f"rx_page_pool_slow_allocs={rx_slow}/{rx_sf} ({100.0 * rx_slow / rx_sf:.1f}% >= 25%)",
            )
        )

    irq_soft = mpstat_cpu5["irq"] + mpstat_cpu5["soft"]
    idle = mpstat_cpu5["idle"]
    if idle <= 15.0 or irq_soft >= 55.0:
        candidates.append(
            (
                88,
                "PCORE_SOFTIRQ_BOUND",
                f"P-core 5 idle={idle:.1f}%, irq+soft={irq_soft:.1f}%",
            )
        )

    if total_gbps < gen2_ceiling_gbps and idle > 20.0 and (via_hub or b_max_burst == 0):
        hint = []
        if via_hub:
            hint.append("USB hub hop active")
        if b_max_burst == 0:
            hint.append("bMaxBurst=0 (1x1024B stop-and-wait)")
        candidates.append(
            (
                70,
                "HUB_TURNAROUND_BOUND",
                f"{total_gbps:.2f} Gbps < {gen2_ceiling_gbps:.1f} Gbps ceiling with P-core 5 idle={idle:.1f}% ({', '.join(hint)})",
            )
        )

    if not candidates:
        return {
            "regime": "UNKNOWN",
            "status": "COULD_NOT_LOOK",
            "confidence": "low",
            "counter_reset": False,
            "reasons": ["no single bottleneck threshold triggered"],
            "secondary_regimes": [],
        }

    candidates.sort(key=lambda item: item[0], reverse=True)
    primary_score, primary_regime, _ = candidates[0]
    reasons = [item[2] for item in candidates if item[1] == primary_regime]
    secondary = list(dict.fromkeys(item[1] for item in candidates if item[1] != primary_regime))
    confidence = "high" if primary_score >= 88 else "medium"
    return {
        "regime": primary_regime,
        "status": "OK",
        "confidence": confidence,
        "counter_reset": False,
        "reasons": reasons,
        "secondary_regimes": secondary,
    }


_XDP_UNSUPPORTED_ERRNOS = frozenset({"EAFNOSUPPORT", "EOPNOTSUPP", "ENOTSUP", "ENOENT"})


def _classify_xdp_bind_mode(
    bind_ok: Any,
    bind_errno: Any,
    *,
    probed: bool,
) -> bool | str:
    """Return `True`, `False` (proven unsupported), or `"UNKNOWN"` (Rule 6)."""
    if bind_ok is True:
        return True
    if not probed:
        return "UNKNOWN"
    if isinstance(bind_errno, str) and bind_errno in _XDP_UNSUPPORTED_ERRNOS:
        return False
    return "UNKNOWN"


def _parse_kconfig_tristate(value: Any) -> bool | str:
    """Parse a kconfig flag string into `True`, `False`, or `"UNKNOWN"` (Rule 6)."""
    if isinstance(value, bool):
        return value
    norm = str(value).strip().lower() if value is not None else ""
    if norm == "y":
        return True
    if norm == "n":
        return False
    return "UNKNOWN"


def parse_xdp_probe_result(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize an `AF_XDP` capability probe result for a USB-C netdev.

    Reports `"UNKNOWN"` (Rule 6) rather than `False` when kernel config is
    unreadable/unavailable, when `ip -j link show` fails or emits invalid JSON,
    when `--probe-bind` was not executed, or when bind failed with an
    inconclusive errno (such as `EPERM`, `EACCES`, or `EBUSY`). Only explicit
    unsupported errnos (`EAFNOSUPPORT`, `EOPNOTSUPP`, `ENOTSUP`, `ENOENT`)
    classify a bind mode as `False`.
    """
    cfg_xsk = _parse_kconfig_tristate(raw.get("config_xdp_sockets"))
    cfg_diag = _parse_kconfig_tristate(raw.get("config_xdp_sockets_diag"))
    has_ndo_bpf = bool(raw.get("has_ndo_bpf"))
    has_ndo_xsk = bool(raw.get("has_ndo_xsk_wakeup"))
    zc_err = raw.get("zerocopy_bind_errno")
    cp_err = raw.get("copy_bind_errno")
    zc_raw = raw.get("zerocopy_bind_ok")
    cp_raw = raw.get("copy_bind_ok")
    xdp_attached_raw = raw.get("xdp_attached")
    xdp_attached: bool | str = xdp_attached_raw if isinstance(xdp_attached_raw, bool) else "UNKNOWN"

    zc_probed = zc_err != "NOT_PROBED" and (zc_raw is not None or zc_err is not None or has_ndo_xsk)
    cp_probed = cp_err != "NOT_PROBED" and (cp_raw is not None or cp_err is not None)

    zc_supported: bool | str
    if has_ndo_xsk and zc_err is None and cfg_xsk is True:
        zc_supported = True
    else:
        zc_supported = _classify_xdp_bind_mode(zc_raw, zc_err, probed=zc_probed)

    copy_supported = _classify_xdp_bind_mode(cp_raw, cp_err, probed=cp_probed)

    active_probe_performed = bool(raw.get("active_probe_performed", zc_probed or cp_probed))
    has_unknown = (
        cfg_xsk == "UNKNOWN"
        or cfg_diag == "UNKNOWN"
        or zc_supported == "UNKNOWN"
        or copy_supported == "UNKNOWN"
        or xdp_attached == "UNKNOWN"
    )
    status = "COULD_NOT_LOOK" if has_unknown else "OK"

    gap: str | None = None
    if cfg_xsk is False:
        gap = "kernel lacks CONFIG_XDP_SOCKETS=y"
    elif cfg_xsk == "UNKNOWN":
        gap = "kernel CONFIG_XDP_SOCKETS unavailable/unreadable (COULD_NOT_LOOK)"
    elif not has_ndo_bpf:
        gap = f"driver {raw.get('driver')} lacks ndo_bpf"
    elif not zc_probed:
        gap = f"AF_XDP bind not probed on {raw.get('driver')} (pass --probe-bind to actively test queue 0)"
    elif zc_supported == "UNKNOWN":
        gap = (
            f"AF_XDP XDP_ZEROCOPY probe inconclusive on {raw.get('driver')} "
            f"(errno={zc_err}; COULD_NOT_LOOK)"
        )
    elif zc_supported is False:
        gap = (
            f"driver {raw.get('driver')} exposes ndo_bpf but lacks "
            f"XDP_SETUP_XSK_POOL / ndo_xsk_wakeup (XDP_ZEROCOPY errno={zc_err})"
        )
    elif xdp_attached == "UNKNOWN":
        gap = "ip link XDP attachment state unavailable (COULD_NOT_LOOK)"
    return {
        "iface": raw.get("iface"),
        "driver": raw.get("driver"),
        "status": status,
        "xdp_sockets_compiled": cfg_xsk,
        "xdp_sockets_diag_compiled": cfg_diag,
        "native_xdp_available": has_ndo_bpf,
        "xdp_zerocopy_supported": zc_supported,
        "xdp_copy_supported": copy_supported,
        "active_probe_performed": active_probe_performed,
        "xdp_attached": xdp_attached,
        "xdp_ndo_xmit_param": raw.get("xdp_ndo_xmit_param"),
        "zerocopy_bind_errno": zc_err,
        "copy_bind_errno": cp_err,
        "gap": gap,
    }


def _read_kconfig_flag(flag: str) -> str:
    rel = os.uname().release
    cfg = Path(f"/boot/config-{rel}")
    if cfg.is_file():
        prefix = f"{flag}="
        try:
            content = cfg.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return "unknown"
        for line in content.splitlines():
            if line.startswith(prefix):
                return line.split("=", 1)[1].strip()
            if line.strip() == f"# {flag} is not set":
                return "n"
    return "unknown"


def _errno_name(err: int) -> str:
    return errno.errorcode.get(err, f"ERRNO_{err}")


def _probe_af_xdp_bind(ifindex: int, bind_flags: int) -> tuple[bool, str | None]:
    """Attempt a minimal AF_XDP UMEM-reg + bind probe and immediately close socket."""
    try:
        sock = socket.socket(AF_XDP, socket.SOCK_RAW, 0)
    except OSError as exc:
        return False, _errno_name(exc.errno or 0)
    buf: mmap.mmap | None = None
    try:
        # Allocate 16 x 4 KiB page-aligned anonymous UMEM via mmap (required by XDP_UMEM_REG)
        chunk = 4096
        umem_len = chunk * 16
        buf = mmap.mmap(-1, umem_len, mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS, mmap.PROT_READ | mmap.PROT_WRITE)
        addr = ctypes.addressof(ctypes.c_char.from_buffer(buf))
        # struct xdp_umem_reg { u64 addr; u64 len; u32 chunk_size; u32 headroom; u32 flags; u32 tx_metadata_len; }
        reg = struct.pack("=QQIIII", addr, umem_len, chunk, 0, 0, 0)
        sock.setsockopt(SOL_XDP, XDP_UMEM_REG, reg)
        ring_sz = struct.pack("=I", 16)
        sock.setsockopt(SOL_XDP, XDP_UMEM_FILL_RING, ring_sz)
        sock.setsockopt(SOL_XDP, XDP_UMEM_COMPLETION_RING, ring_sz)
        sock.setsockopt(SOL_XDP, XDP_RX_RING, ring_sz)
        sock.setsockopt(SOL_XDP, XDP_TX_RING, ring_sz)
        # struct sockaddr_xdp { u16 sxdp_family; u16 sxdp_flags; u32 sxdp_ifindex; u32 sxdp_queue_id; u32 sxdp_shared_umem_fd; }
        saddr = struct.pack("=HHIII", AF_XDP, bind_flags, ifindex, 0, 0)
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        res = libc.bind(sock.fileno(), ctypes.c_char_p(saddr), len(saddr))
        if res != 0:
            return False, _errno_name(ctypes.get_errno())
        return True, None
    except OSError as exc:
        return False, _errno_name(exc.errno or 0)
    finally:
        sock.close()
        if buf is not None:
            buf.close()


def _parse_xdp_attached_field(xdp_info: Any) -> bool | str:
    """Parse `ip -j link show` `xdp` object across legacy bool and iproute2 6.19 list shapes."""
    if not isinstance(xdp_info, dict):
        return "UNKNOWN"
    attached = xdp_info.get("attached")
    if isinstance(attached, bool):
        return attached
    mode = xdp_info.get("mode")
    mode_valid_int = isinstance(mode, int) and not isinstance(mode, bool) and mode >= 0
    if isinstance(attached, list):
        if attached:
            if all(isinstance(item, (dict, str)) and bool(item) for item in attached):
                return True
            return "UNKNOWN"
        if mode_valid_int:
            return mode != 0
        return "UNKNOWN"
    if attached is None and mode_valid_int and mode != 0:
        return True
    return "UNKNOWN"


def check_xdp_support(iface: str, *, probe_bind: bool = False) -> dict[str, Any]:
    """Inspect kernel config, driver metadata, and optional AF_XDP bind for `iface`."""
    driver = "unknown"
    drv_link = Path(f"/sys/class/net/{iface}/device/driver")
    if drv_link.is_symlink():
        driver = os.path.basename(os.readlink(drv_link))
    xdp_param = None
    param_path = Path("/sys/module/usb_dbc_net/parameters/xdp_ndo_xmit")
    if driver == "usb_dbc_net" and param_path.is_file():
        xdp_param = param_path.read_text(encoding="utf-8", errors="replace").strip()

    xdp_attached: bool | str = "UNKNOWN"
    try:
        ip_res = subprocess.run(
            ["ip", "-j", "link", "show", "dev", iface],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        ip_res = None
    if ip_res is not None and ip_res.returncode == 0 and ip_res.stdout.strip():
        try:
            info = json.loads(ip_res.stdout)
            if isinstance(info, list) and info and isinstance(info[0], dict):
                if "xdp" not in info[0]:
                    # Normal `ip -j link show` omits "xdp" when no XDP program is attached.
                    xdp_attached = False
                else:
                    xdp_attached = _parse_xdp_attached_field(info[0]["xdp"])
        except json.JSONDecodeError:
            xdp_attached = "UNKNOWN"

    # Infer ndo_bpf presence for boylenet drivers (usb_dbc_net xdp_ndo_xmit=Y or xhci_hcd)
    has_ndo_bpf = (driver == "xhci_hcd") or (driver == "usb_dbc_net" and xdp_param == "Y")
    # Default mode is strictly read-only: report UNKNOWN until --probe-bind runs.
    has_ndo_xsk = False
    zc_ok: bool | None = None
    zc_err: str | None = "NOT_PROBED"
    cp_ok: bool | None = None
    cp_err: str | None = "NOT_PROBED"
    active_probe = False
    if probe_bind:
        ifidx_path = Path(f"/sys/class/net/{iface}/ifindex")
        if ifidx_path.is_file():
            active_probe = True
            ifindex = int(ifidx_path.read_text(encoding="utf-8").strip())
            zc_ok, zc_err = _probe_af_xdp_bind(ifindex, XDP_ZEROCOPY)
            if zc_ok:
                has_ndo_xsk = True
            cp_ok, cp_err = _probe_af_xdp_bind(ifindex, XDP_COPY)

    return parse_xdp_probe_result(
        {
            "iface": iface,
            "driver": driver,
            "config_xdp_sockets": _read_kconfig_flag("CONFIG_XDP_SOCKETS"),
            "config_xdp_sockets_diag": _read_kconfig_flag("CONFIG_XDP_SOCKETS_DIAG"),
            "xdp_attached": xdp_attached,
            "xdp_ndo_xmit_param": xdp_param,
            "has_ndo_bpf": has_ndo_bpf,
            "has_ndo_xsk_wakeup": has_ndo_xsk,
            "zerocopy_bind_ok": zc_ok,
            "zerocopy_bind_errno": zc_err,
            "copy_bind_ok": cp_ok,
            "copy_bind_errno": cp_err,
            "active_probe_performed": active_probe,
        }
    )


def analyze_snapshots(
    *,
    iface: str,
    before_text: str,
    after_text: str,
    mpstat_text: str | None = None,
    perf_report_text: str | None = None,
    perf_stat_text: str | None = None,
    target_cpu: int = 5,
    via_hub: bool = True,
    b_max_burst: int | None = 0,
    gen2_ceiling_gbps: float = 6.0,
    perf_limit: int = 25,
) -> dict[str, Any]:
    """Run full offline analysis over before/after snapshots plus optional perf/mpstat."""
    b_sec = split_sections(before_text)
    a_sec = split_sections(after_text)

    b_ts = parse_timestamp(b_sec.get("TS", ""))
    a_ts = parse_timestamp(a_sec.get("TS", ""))
    duration_s = (a_ts - b_ts) if (b_ts is not None and a_ts is not None and a_ts > b_ts) else 0.0

    b_irq = parse_proc_interrupts(b_sec.get("INTERRUPTS", ""))
    a_irq = parse_proc_interrupts(a_sec.get("INTERRUPTS", ""))
    irq_delta = delta_interrupts(b_irq, a_irq, duration_s, target_cpu=target_cpu)

    b_sirq = parse_proc_softirqs(b_sec.get("SOFTIRQS", ""))
    a_sirq = parse_proc_softirqs(a_sec.get("SOFTIRQS", ""))
    sirq_delta = delta_softirqs(b_sirq, a_sirq, duration_s, target_cpu=target_cpu)

    b_nd = parse_proc_net_dev(b_sec.get("NET_DEV", ""), iface)
    a_nd = parse_proc_net_dev(a_sec.get("NET_DEV", ""), iface)
    net_dev_resets: list[str] = []
    if b_nd and a_nd:
        for key in ("tx_bytes", "rx_bytes", "tx_packets", "rx_packets"):
            if a_nd[key] < b_nd[key]:
                net_dev_resets.append(key)
    tx_bytes_d = (a_nd["tx_bytes"] - b_nd["tx_bytes"]) if (b_nd and a_nd and a_nd["tx_bytes"] >= b_nd["tx_bytes"]) else None
    rx_bytes_d = (a_nd["rx_bytes"] - b_nd["rx_bytes"]) if (b_nd and a_nd and a_nd["rx_bytes"] >= b_nd["rx_bytes"]) else None
    tx_pkts_d = (a_nd["tx_packets"] - b_nd["tx_packets"]) if (b_nd and a_nd and a_nd["tx_packets"] >= b_nd["tx_packets"]) else None
    rx_pkts_d = (a_nd["rx_packets"] - b_nd["rx_packets"]) if (b_nd and a_nd and a_nd["rx_packets"] >= b_nd["rx_packets"]) else None

    b_eth = parse_ethtool_stats(b_sec.get("ETHTOOL_S", ""))
    a_eth = parse_ethtool_stats(a_sec.get("ETHTOOL_S", ""))
    eth_delta = delta_ethtool_stats(
        b_eth,
        a_eth,
        duration_s,
        tx_bytes_delta=tx_bytes_d,
        rx_bytes_delta=rx_bytes_d,
    )
    counter_reset = bool(
        eth_delta.get("counter_reset")
        or irq_delta.get("reset_detected")
        or any(entry.get("reset") for entry in sirq_delta.values())
        or net_dev_resets
    )

    mpstat = parse_mpstat(mpstat_text) if mpstat_text else None
    mpstat_cpu5 = mpstat["average"].get(target_cpu) if mpstat else None
    perf_stat = parse_perf_stat(perf_stat_text) if perf_stat_text else None
    perf_report = parse_perf_report(perf_report_text, limit=perf_limit) if perf_report_text else None

    derived = compute_derived_metrics(
        duration_s=duration_s,
        tx_bytes_delta=tx_bytes_d,
        rx_bytes_delta=rx_bytes_d,
        tx_packets_delta=tx_pkts_d,
        rx_packets_delta=rx_pkts_d,
        ethtool_delta=eth_delta,
        mpstat_cpu5=mpstat_cpu5,
        perf_stat=perf_stat,
        perf_report=perf_report,
    )
    bottleneck = classify_bottleneck(
        ethtool_delta=eth_delta,
        mpstat_cpu5=mpstat_cpu5,
        perf_category_totals=perf_report["category_totals"] if perf_report else {},
        total_gbps=derived["total_gbps"],
        via_hub=via_hub,
        b_max_burst=b_max_burst,
        gen2_ceiling_gbps=gen2_ceiling_gbps,
        counter_reset=counter_reset,
    )

    return {
        "iface": iface,
        "duration_s": duration_s,
        "target_cpu": target_cpu,
        "counter_reset": counter_reset,
        "interrupts": irq_delta,
        "softirqs": sirq_delta,
        "net_dev_delta": {
            "tx_bytes": tx_bytes_d,
            "rx_bytes": rx_bytes_d,
            "tx_packets": tx_pkts_d,
            "rx_packets": rx_pkts_d,
        },
        "net_dev_resets": net_dev_resets,
        "ethtool": eth_delta,
        "mpstat_cpu5": mpstat_cpu5,
        "perf_stat": perf_stat,
        "perf_report": perf_report,
        "derived": derived,
        "bottleneck": bottleneck,
    }


def _capture_local_snapshot(iface: str) -> str:
    ts = f"{time.time():.6f}"
    interrupts = Path("/proc/interrupts").read_text(encoding="utf-8", errors="replace")
    softirqs = Path("/proc/softirqs").read_text(encoding="utf-8", errors="replace")
    net_dev = Path("/proc/net/dev").read_text(encoding="utf-8", errors="replace")
    eth = subprocess.run(
        ["ethtool", "-S", iface],
        capture_output=True,
        text=True,
        check=False,
    ).stdout
    return (
        f"===TS===\n{ts}\n"
        f"===INTERRUPTS===\n{interrupts}\n"
        f"===SOFTIRQS===\n{softirqs}\n"
        f"===ETHTOOL_S===\n{eth}\n"
        f"===NET_DEV===\n{net_dev}\n"
    )


def _format_summary(report: dict[str, Any]) -> str:
    d = report["derived"]
    bn = report["bottleneck"]
    irq = report["interrupts"]
    lines = [
        f"iface={report['iface']} duration={report['duration_s']:.3f}s driver={report['ethtool']['driver_family']}",
        (
            f"throughput tx={d['tx_gbps']:.3f} Gbps rx={d['rx_gbps']:.3f} Gbps total={d['total_gbps']:.3f} Gbps"
            if d["tx_gbps"] is not None and d["rx_gbps"] is not None and d["total_gbps"] is not None
            else "throughput=UNKNOWN"
        ),
        (
            f"irq{irq['primary_irq']} rate={irq['irq_per_s']:.1f}/s cpu{report['target_cpu']}={irq['cpu_irq_per_s']:.1f}/s ({irq['cpu_share_pct']:.1f}%)"
            if irq.get("irq_per_s") is not None
            else "irq_rate=UNKNOWN"
        ),
        (
            f"urbs/s={d['urbs_per_s']:.1f} bytes/urb={d['bytes_per_urb']:.1f} pkts/sf={d['pkts_per_sf']:.2f}"
            if d["urbs_per_s"] is not None and d["bytes_per_urb"] is not None and d["pkts_per_sf"] is not None
            else "superframes=UNKNOWN"
        ),
        (
            f"cpu_cycles/pkt={d['cpu_cycles_per_packet']:.1f} ({d['cycles_source']}) "
            f"pcore{report['target_cpu']}_idle={d['pcore5_headroom_pct']:.1f}%"
            if d["cpu_cycles_per_packet"] is not None and d["pcore5_headroom_pct"] is not None
            else "cycles/pkt=UNKNOWN"
        ),
        f"bottleneck={bn['regime']} ({bn['confidence']}): {'; '.join(bn['reasons'])}",
    ]
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="boylenet5/6 read-only kernel profiler & AF_XDP probe")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_an = sub.add_parser("analyze", help="Analyze saved snapshot, mpstat, and perf files")
    p_an.add_argument("--iface", required=True)
    p_an.add_argument("--before", required=True, type=Path)
    p_an.add_argument("--after", required=True, type=Path)
    p_an.add_argument("--mpstat", type=Path)
    p_an.add_argument("--perf-report", type=Path)
    p_an.add_argument("--perf-stat", type=Path)
    p_an.add_argument("--target-cpu", type=int, default=5)
    p_an.add_argument("--via-hub", action="store_true", default=False)
    p_an.add_argument("--b-max-burst", type=int, default=0)
    p_an.add_argument("--perf-limit", type=int, default=25)
    p_an.add_argument("--json", action="store_true")

    p_live = sub.add_parser("live", help="Run a read-only live capture on the local host")
    p_live.add_argument("--iface", required=True)
    p_live.add_argument("--duration", type=int, default=8)
    p_live.add_argument("--target-cpu", type=int, default=5)
    p_live.add_argument("--via-hub", action="store_true", default=False)
    p_live.add_argument("--b-max-burst", type=int, default=0)
    p_live.add_argument("--json", action="store_true")

    p_xdp = sub.add_parser(
        "check-xdp",
        help="Inspect AF_XDP capability for a USB-C netdev (read-only unless --probe-bind is set)",
    )
    p_xdp.add_argument("--iface", required=True)
    p_xdp.add_argument(
        "--probe-bind",
        action="store_true",
        help=(
            "Actively opens an AF_XDP socket, registers a temporary UMEM + 4 rings, and "
            "transiently binds queue 0 (NOT zero-mutation; default without this flag is "
            "strictly read-only and reports UNKNOWN for bind support)"
        ),
    )
    p_xdp.add_argument("--json", action="store_true")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "analyze":
        report = analyze_snapshots(
            iface=args.iface,
            before_text=args.before.read_text(encoding="utf-8", errors="replace"),
            after_text=args.after.read_text(encoding="utf-8", errors="replace"),
            mpstat_text=args.mpstat.read_text(encoding="utf-8", errors="replace") if args.mpstat else None,
            perf_report_text=args.perf_report.read_text(encoding="utf-8", errors="replace") if args.perf_report else None,
            perf_stat_text=args.perf_stat.read_text(encoding="utf-8", errors="replace") if args.perf_stat else None,
            target_cpu=args.target_cpu,
            via_hub=args.via_hub,
            b_max_burst=args.b_max_burst,
            perf_limit=args.perf_limit,
        )
        print(json.dumps(report, indent=2) if args.json else _format_summary(report))
        return 0

    if args.cmd == "live":
        before = _capture_local_snapshot(args.iface)
        mp_proc = subprocess.run(
            ["mpstat", "-P", str(args.target_cpu), "1", str(args.duration)],
            capture_output=True,
            text=True,
            check=False,
        )
        after = _capture_local_snapshot(args.iface)
        report = analyze_snapshots(
            iface=args.iface,
            before_text=before,
            after_text=after,
            mpstat_text=mp_proc.stdout if mp_proc.returncode == 0 else None,
            target_cpu=args.target_cpu,
            via_hub=args.via_hub,
            b_max_burst=args.b_max_burst,
        )
        print(json.dumps(report, indent=2) if args.json else _format_summary(report))
        return 0

    if args.cmd == "check-xdp":
        res = check_xdp_support(args.iface, probe_bind=args.probe_bind)
        print(json.dumps(res, indent=2))
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
