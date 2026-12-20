# usbc-phase4-bench — phase4-bench Phase 4 TX-prep micro-benchmarks

These are userspace cost models for the USB-C Phase 4 (9.4 Gbit/s) kernel RFC:
[`docs/infra/2026-12-18-phase4-bench-PHASE4-10G-KERNEL-RFC.md`](../../docs/benchmarks.md).
Nothing here touches a node, a ring service or a kernel.

| File | What |
|---|---|
| `crc32c_ring_bench.c` | Measures CRC32C over 64 KiB superframes three ways: slice-by-8, SSE4.2 1-way, and SSE4.2 3-way with a PCLMUL combine. Also measures a spinlocked vs a lockless SPSC ring (1 and 2 threads), `memcpy` bounce vs SG descriptor prep, and a 4-mode producer→ring→completion pipeline. It prints JSON (`bd-usbc-phase4-bench/v1`). |
| `phase4_bench.py` | Builds the C file (`-O2 -Wall -Wextra -Werror`), runs it and checks the schema. It then writes `phase4-bench.{json,md}`: the share of one core each CRC/copy/prep cost needs at 9.4 Gbit/s, ranked; ring handoffs as 2-thread pipeline capacity utilization (%), not single-core CPU; verdicts. |

```bash
python3 benchmarks/micro/phase4_bench.py --out-dir /dev/shm/bd-phase4-bench           # full, ~20 s
python3 benchmarks/micro/phase4_bench.py --quick --portable --out-dir /dev/shm/bd-p4q # no x86 intrinsics
python3 benchmarks/micro/phase4_bench.py --from-json bench.json --host-label "Intel(R) Core(TM) Ultra 7 265H"
```

The C binary takes these flags:

- `--selftest`: runs only the check vector and cross-checks.
- `--crc-file PATH`: prints the CRC32C of a file under every implementation.
- `--quick`: runs a short benchmark.
- `--cpus P,C`: pins the producer and consumer threads.

Exit codes:

| Code | Meaning |
|---|---|
| 0 | OK |
| 2 | Usage error |
| 3 | Self-test or ring-order failure |
| 4 | Allocation failure |

Build flags:

- `-DBD_FORCE_PORTABLE` builds the portable fallback.
- `-DBD_SELFTEST_MUTANT` swaps in the wrong polynomial as a negative control. Its self-test must fail.

Tests: `tests/test_phase4_bench.py`.
