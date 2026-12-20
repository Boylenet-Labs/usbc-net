# SPDX-License-Identifier: GPL-2.0-only
"""Read-only Phase 4 USB-C profiler. Run locally during an existing load."""

import argparse
import hashlib
import json
import re
import subprocess
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

COUNTERS = [
    "rx_superframes",
    "tx_superframes",
    "rx_page_pool_recycles",
    "tx_evt_stale",
    "tx_evt_unmatched",
    "rx_v5_crc_err",
    "xdp_redirect",
]
ADVICE = {
    "xhci_dbc_net_tx": "Benchmark batching target TX ring doorbells.",
    "xhci_dbc_net_rx": "Measure target RX refill batches and page recycling.",
    "usb_dbc_net_tx": "Compare host TX URB aggregation sizes.",
    "usb_dbc_net_rx": "Measure host RX URB resubmit latency and NAPI budget.",
    "crc32c_checksum": "Check hardware CRC32C acceleration with integrity checks enabled.",
    "skb_alloc_copy": "Measure page pool reuse and copies per superframe.",
    "tcp_gso_stack": "Compare GSO segment sizes and GRO aggregation.",
    "dma_map_iommu": "Measure DMA mapping reuse with IOMMU protection enabled.",
    "lock_contention": "Trace contended locks and compare per-queue locking.",
}
PATTERNS = {
    "crc32c_checksum": r"crc32c?|csum_partial",
    "skb_alloc_copy": r"alloc_skb|build_skb|skb_(alloc|copy|clone|expand)|memcpy|copy_(user|page)|page_pool",
    "tcp_gso_stack": r"(^|_)(tcp|gso|gro|tso|skb_segment|inet_gso)",
    "dma_map_iommu": r"iommu|dma_.*(map|sync)|swiotlb|iova",
    "lock_contention": r"spin_lock|spin_trylock|mutex_lock|lock_contended|lock_slowpath|queued_write_lock",
}
FAIL = "COULD NOT LOOK"


class Unavailable(Exception):
    """Only fixed diagnostics may cross the report boundary."""


def classify(frame):
    name = frame.lstrip("_")
    for prefix, bucket in (
        ("usb_dbc_", "usb_dbc_net"),
        ("dbc_submit_tx", "usb_dbc_net"),
        ("xhci_dbc_", "xhci_dbc_net"),
        ("dbc_net_", "xhci_dbc_net"),
    ):
        if name.startswith(prefix):
            if re.search(r"_(tx|xmit)(_|$)", name):
                return bucket + "_tx"
            if re.search(r"_(rx|napi_poll)(_|$)", name):
                return bucket + "_rx"
    return next((k for k, p in PATTERNS.items() if re.search(p, name)), None)


def folded(lines):
    stacks = Counter()
    for line in lines:
        if not line.strip():
            continue
        match = re.fullmatch(r"(.+?)\s+([1-9]\d*)", line.strip())
        if not match:
            raise Unavailable("invalid folded record")
        frames = tuple(
            f.strip().split("+0x")[0].removesuffix("_[k]") for f in match[1].split(";")
        )
        if not all(
            re.fullmatch(r"[A-Za-z_][\w.]*", f, re.ASCII)
            and f.lower() not in {"unknown", "unresolved", "null"}
            for f in frames
        ):
            raise Unavailable("unresolved or invalid frame")
        stacks[frames] += int(match[2])
    if not stacks:
        raise Unavailable("no samples")
    return stacks


def run(*args):
    return subprocess.run(
        args, check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True
    ).stdout


def stats(data):
    return {
        k: int(v)
        for k, v in re.findall(r"^\s*(\w+):\s*(\d+)\s*$", data, re.MULTILINE)
        if k in COUNTERS
    }


def interrupts(data):
    counts = {}
    for line in data.splitlines():
        if "xhci_hcd" in line:
            irq, _, rest = line.partition(":")
            fields = rest.split()
            values = []
            for token in fields:
                if not token.isdecimal():
                    break
                values.append(int(token))
            if not irq.strip().isdecimal() or not values:
                raise Unavailable("invalid IRQ data")
            counts[irq.strip()] = sum(values)
    if not counts:
        raise Unavailable("no xhci_hcd IRQs")
    return counts


def snapshot():
    devices = {dev: stats(run("ethtool", "-S", dev)) for dev in ("sl0", "sl1")}
    return devices, interrupts(Path("/proc/interrupts").read_text())


def delta(before, after, keys):
    return {
        k: None
        if k not in before or k not in after
        else "reset_or_wrap"
        if after[k] < before[k]
        else after[k] - before[k]
        for k in keys
    }


def perf_stacks(data, symbols):
    stacks = Counter()
    for sample in re.split(r"\n[ \t]*\n", data):
        if not sample.strip() or sample.lstrip().startswith("#"):
            continue
        frames = []
        for line in sample.splitlines():
            m = re.match(r"^\s*([\da-fA-F]+)\s+(\S+)\s+\(", line)
            if m:
                if not int(m[1], 16):
                    raise Unavailable("unresolved kernel address")
                name = m[2].split("+")[0]
                if name not in symbols:
                    raise Unavailable("unresolved kernel frame")
                frames.append(name)
        if not frames:
            raise Unavailable("missing perf symbols")
        stacks[tuple(reversed(frames))] += 1
    if not stacks:
        raise Unavailable("empty perf capture")
    return stacks


def capture(seconds):
    with Path("/proc/kallsyms").open() as stream:
        symbols = {
            row[2]
            for line in stream
            if len(row := line.split()) >= 3 and row[1] in "tTwW" and int(row[0], 16)
        }
    if not symbols:
        raise Unavailable("kernel symbols hidden")
    with tempfile.TemporaryDirectory() as tmp:
        path = str(Path(tmp) / "perf.data")
        start, irq0 = snapshot()
        run(
            "perf",
            "record",
            "-F",
            "999",
            "-a",
            "-g",
            "--kernel-callchains",
            "-e",
            "cycles:k",
            "-o",
            path,
            "--",
            "sleep",
            str(seconds),
        )
        end, irq1 = snapshot()
        stacks = perf_stacks(
            run("perf", "script", "-F", "time,ip,sym,dso", "-i", path), symbols
        )
    return stacks, {
        "seconds": seconds,
        "ethtool": {dev: delta(start[dev], end[dev], COUNTERS) for dev in start},
        "xhci_hcd": delta(irq0, irq1, sorted(irq0.keys() | irq1.keys())),
    }


def ranking(stacks):
    totals = Counter()
    for stack, count in stacks.items():
        for frame in reversed(stack):
            key = classify(frame)
            if key:
                totals[key] += count
                break
    total = sum(stacks.values())
    return [
        {
            "subsystem": k,
            "samples": n,
            "percent": round(100 * n / total, 3),
            "experiment": ADVICE[k],
        }
        for k, n in sorted(totals.items(), key=lambda item: (-item[1], item[0]))
    ]


def flamegraph(stacks):
    # Only fixed subsystem names and short fingerprints leave the process.
    weights = Counter()
    children = defaultdict(set)
    for stack, n in stacks.items():
        for i in range(len(stack) + 1):
            prefix = stack[:i]
            weights[prefix] += n
            if i:
                children[prefix[:-1]].add(prefix)
    height = 32 + 22 * max(map(len, weights))
    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 {height}">',
        "<style>g:hover rect{stroke:black;stroke-width:2} text{font:14px monospace;pointer-events:none}</style>",
        '<text id="detail" x="4" y="18">Hover for samples. Click a frame to zoom, click again to reset.</text>',
    ]
    pending = [((), 0)]
    while pending:
        node, x = pending.pop()
        width = weights[node] * 1200 / weights[()]
        y = height - 22 * (len(node) + 1)
        label = "all"
        if node:
            label = (
                (classify(node[-1]) or "other")
                + " "
                + hashlib.sha256(node[-1].encode()).hexdigest()[:8]
            )
        desc = f"{label} | {weights[node]} samples ({width / 12:.2f}%)"
        svg.append(
            f'<g data-x="{x}" data-w="{width}"><title>{desc}</title><rect x="{x}" y="{y}" width="{width}" height="21" fill="hsl({len(node) * 9 % 48},90%,65%)"/><text x="{x + 2}" y="{y + 16}">{label[: max(0, int(width / 9) - 1)]}</text></g>'
        )
        for child in sorted(children[node]):
            pending.append((child, x))
            x += weights[child] * 1200 / weights[()]
    svg.append("""<script><![CDATA[
const frames=document.querySelectorAll('g');
let zoomed=false;
for(const frame of frames){
 const title=frame.querySelector('title').textContent;
 frame.onmouseenter=()=>document.getElementById('detail').textContent=title;
 frame.onclick=()=>{
  zoomed=!zoomed;
  const start=zoomed?Number(frame.dataset.x):0;
  const scale=zoomed?1200/Number(frame.dataset.w):1;
  for(const item of frames){
   const left=Math.max(0,(item.dataset.x-start)*scale);
   const right=Math.min(1200,(Number(item.dataset.x)+Number(item.dataset.w)-start)*scale);
   const width=Math.max(0,right-left);
   const rect=item.querySelector('rect'), text=item.querySelector('text');
   rect.setAttribute('x',left);
   rect.setAttribute('width',width);
   text.setAttribute('x',left+2);
   text.textContent=item.querySelector('title').textContent.split(' | ')[0].slice(0,Math.max(0,Math.floor(width/9)-1));
  }
 };
}
]]></script></svg>""")
    return "".join(svg)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--from-folded", type=Path)
    parser.add_argument("--seconds", type=int, default=10)
    parser.add_argument("--out", type=Path, required=True, help="new output directory")
    args = parser.parse_args(argv)
    try:
        args.out.mkdir(mode=0o700, parents=True)
    except OSError:
        print(FAIL, "cannot create fresh output directory")
        return 2
    try:
        if args.from_folded:
            with args.from_folded.open() as stream:
                stacks = folded(stream)
            metrics = None
        else:
            if args.seconds <= 0:
                raise Unavailable("invalid duration")
            stacks, metrics = capture(args.seconds)
        rows = ranking(stacks)
        if not rows:
            raise Unavailable("no recognized hotspots")
        total = sum(stacks.values())
        report = {
            "status": f"FOUND {len(rows)}",
            "phase": 4,
            "target_gbps": 10,
            "samples": total,
            "unclassified": total - sum(row["samples"] for row in rows),
            "ranking": rows,
            "deltas": metrics,
        }
        (args.out / "flamegraph.svg").write_text(flamegraph(stacks))
    except (Unavailable, OSError, subprocess.SubprocessError, ValueError) as exc:
        report = {
            "status": FAIL,
            "reason": str(exc)
            if isinstance(exc, Unavailable)
            else "input, permissions or sampling failure",
        }
    lines = [
        "# Phase 4 USB-C — 10 Gbps target",
        report["status"],
        report.get("reason", ""),
    ]
    if "ranking" in report:
        lines += [
            f"{total} samples. {report['unclassified']} unclassified. Percentages use all samples.",
            "",
        ]
        lines += [
            f"{i}. {r['subsystem']} ({r['samples']}, {r['percent']}%) — {r['experiment']}"
            for i, r in enumerate(rows, 1)
        ]
        lines += [
            "",
            "## Counter deltas (null means unavailable)",
            "```json",
            json.dumps(metrics, indent=2),
            "```",
        ]
    try:
        (args.out / "report.json").write_text(json.dumps(report, indent=2) + "\n")
        (args.out / "report.md").write_text("\n".join(lines) + "\n")
    except OSError:
        print(FAIL, "output failure")
        return 2
    print(report["status"])
    return 2 if report["status"] == FAIL else 0


if __name__ == "__main__":
    raise SystemExit(main())
