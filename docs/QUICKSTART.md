# Quick Start — Boylenet USB-C Net

Reproducible local verification (patch chain checks, C micro-bench selftest, pytest suite, and OPSEC gates) plus generic dry-run 2-node bring-up commands.

## Prerequisites

- Linux host with Python `>= 3.10`, `gcc`, `make`, `clang`, `libbpf-dev`, `pkg-config`, `pytest`, and `ruff`.
- Optional kbuild / live 2-node bring-up: kernel headers matching target `uname -r` and verified USB-C DbC hardware (see [`docs/HARDWARE_COMPATIBILITY.md`](HARDWARE_COMPATIBILITY.md) and [`docs/HARDWARE_AND_CABLE_MATRIX.md`](HARDWARE_AND_CABLE_MATRIX.md)).

## 1. Clone & Install Verification Tools

```bash
git clone https://github.com/mcboyle/boylenet-usbc-net.git
cd boylenet-usbc-net
python3 -m pip install pytest ruff
```

## 2. OPSEC, Lint, Patch Chain & Verification Gates

```bash
# Built-in OPSEC self-test + full repository scan
python3 .github/scripts/opsec_hygiene_check.py

# Standardized benchmark/doc unit & OPSEC verifier (+ positive controls)
python3 scripts/verify_benchmarks.py --self-test
python3 scripts/verify_benchmarks.py

# Shell syntax & Ruff lint
find . -name '*.sh' -not -path './.git/*' -print0 | xargs -0 -n1 bash -n
ruff check .github/scripts tools benchmarks xdp tests scripts

# Kernel patch series sync/apply checks (0001+0002+0004 and +0005)
python3 driver/target/scripts/sync-dbgnet-patch.py --apply-check
./scripts/check-v6-build.sh
./scripts/check-v7-build.sh
```

Add `--require-kbuild` to `check-v6-build.sh` / `check-v7-build.sh` when kernel headers are installed.

## 3. Userspace C Micro-Benchmark & Pytest Suite

```bash
make -C benchmarks/micro test
pytest -q tests/
```

## 4. Dry-Run 2-Node Bring-Up & Benchmark Matrix (RFC 5737 Addresses)

```bash
./scripts/install-two-node.sh --host node-a --target node-b --mode v5 --dry-run
./benchmarks/run_iperf3_netperf_matrix.sh --host-ip 198.51.100.1 --target-ip 198.51.100.2 --dry-run
./benchmarks/soak_24h.sh --iface dbc0 --host-ip 198.51.100.1 --target-ip 198.51.100.2 --dry-run
```
