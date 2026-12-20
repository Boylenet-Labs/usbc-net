# Phase 4 USB-C ring profiling

Run the script from this directory with Python 3.10+ and a fresh output path.

```sh
printf 'dbc_net_napi_poll;crc32c 7\nusb_dbc_start_xmit 3\n' > example.folded
python3 usbc_ring_profiler.py --from-folded example.folded --out offline
```

Use symbol-only folded stacks in caller-to-leaf order with a positive sample count.
Omit process names, paths and arguments. Offline mode reads no host counters.

For a Intel Arrow Lake endpoint already under load with sl0 and sl1, use
`python3 usbc_ring_profiler.py --seconds 10 --out capture`. Repeat on each
endpoint for separate host and target views. This requires existing permissions
for system-wide kernel perf recording, visible kallsyms, ethtool and xHCI IRQs.
No load or tuning is applied. Recording at 999 Hz per CPU adds overhead.
Raw perf data lives in a private temporary directory during processing.

Open flamegraph.svg directly in a browser for hover and click zoom. Labels use
subsystem and SHA-256 fingerprints (first eight hexadecimal characters).
Report files report.json and report.md rank the deepest recognized frame per
sample across all CPUs. Unrelated workload can contribute to generic buckets.
Compare against an idle baseline and an independent throughput measurement.
10 Gbps is the goal. Sample shares do not measure link speed or predicted gains.

Snapshots bracket perf recording including startup and shutdown. IRQ deltas
sum CPUs per IRQ. Missing counters are null and decreases are reset_or_wrap.
Exit 2 with COULD NOT LOOK indicates insufficient evidence or an I/O failure.
