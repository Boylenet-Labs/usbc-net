# Boylenet USB-C Net

[![CI](https://github.com/mcboyle/boylenet-usbc-net/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/mcboyle/boylenet-usbc-net/actions/workflows/ci.yml)
[![License: GPL-2.0-only](https://img.shields.io/badge/License-GPL--2.0--only-blue.svg)](LICENSE)

High-throughput Linux kernel L3 networking over **USB-C / xHCI Debug Capability (`xhci_dbc`)** — replacing `/dev/ttyDBC0` and userspace `usbfs` bridges with in-kernel `net_device` drivers, v5 CRC32C-protected superframes + TSO, native XDP `DEVMAP_HASH` transit forwarding, and reproducible benchmarks.

## Measured Lab Performance

> **Note:** All figures below are **lab measurements** on Intel 800-Series (Arrow Lake) PCH xHCI (`8086:7f6e` rev 10, `DCCTRL.bMaxBurst = 0` hardwired read-only) through a Dell DA310 dock hub (`1d5c:5500`, `wHubDelay = 516 ns`). Your controller's `bMaxBurst` and hub delay determine your ceiling. See [docs/HARDWARE_AND_CABLE_MATRIX.md](docs/HARDWARE_AND_CABLE_MATRIX.md).

| Metric | Stock `ttyDBC0` / `usbfs` v3 | Phase 1A (`usb_dbc_net` + v4) | v5 Superframes + TSO | Notes |
|---|---:|---:|---:|---|
| 1-hop `H->T` (`iperf3 -P 4`) | `925 Mbps` | `2.03-2.06 Gbps` | **`2.223 Gbps`** | `+140%` vs baseline, `0` CRC / `0` trunc errors |
| 1-hop `T->H` (`iperf3 -P 4 -R`) | `2.80-3.33 Gbps` | `2.82-2.84 Gbps` | **`3.424 Gbps`** | `+54%` faster Target->Host on identical silicon |
| 1-hop `BIDIR` (`-P 4 --bidir`) | — | — | **`4.379 Gbps`** | `2.165` H->T + `2.214` T->H, `0` CRC errors |
| 4-hop ECMP forward (`-P 8 -w 16M`) | `2.329 Gbps` | **`3.29 Gbps`** recv (`3.47` send) | — | L4 multipath hash across two links, `0` retr |
| 1-hop min RTT (`64 B` ping) | `1.159 ms` | **`65 us` (`0.065 ms`)** | — | `17.8x` lower min RTT (`0.083-0.087 ms` `992 B` ZLP) |
| Host CPU @ `~2.0 Gbps` | `~45%` (1 core) | **`1.65%` total** | P-core 5 `84.8%-97.4%` idle | Coherent DMA URBs + NAPI GRO |
| 10-node super-ring (`OSPF+BFD`) | no BFD | **`28/28` OSPF Full & `28/28` BFD Up** | — | 10 USB-C `/30` links + 4 GbE chords (`50 ms x 3`) |

## Repository Layout

| Path | Description |
|---|---|
| `driver/target/` | In-tree target `xhci-dbgnet.{c,h}`, standalone `Kbuild`/`Makefile`, kernel patches `0001` (Bugzilla #222348), `0002`, `0004`, `0005`, upstream `linux-7.0.0-48` baseline (`xhci-dbgcap.{c,h}`, verbatim Intel/Lu Baolu attribution), kconfig fragment, patch sync & `.deb` build scripts. |
| `driver/host/` | Standalone host DKMS module `usb_dbc_net.c` (with v5 superframes, `tx_spsc`, `tx_sg`, and v7 opt-in knobs), `Kbuild`/`Makefile`, `dkms.conf`, udev rule, and `blacklist-usb-debug.conf`. |
| `xdp/` | Native XDP `BPF_MAP_TYPE_DEVMAP_HASH` L3 IPv4 cut-through forwarder (`xdp_usbc_transit.bpf.c`) and control CLI (`xdp-transit-ctl.py`). |
| `contrib/klp-xhci-dbc/` | Optional kernel livepatch workaround for unpatched Ubuntu `7.0.0-44/48` kernels hitting the 254-TRB wedge. |
| `contrib/xdp-wormhole/` | Experimental alternate XDP forwarding harness and `netns` smoke test. |
| `benchmarks/` | Userspace micro-bench (`micro/crc32c_ring_bench.c`, **MIT** licensed), `run_iperf3_netperf_matrix.sh`, and `soak_24h.sh`. |
| `tools/` | Read-only snapshot/`perf` profiler, eBPF ring profiler, and xHCI MSI-X IRQ P-core pinning utility. |
| `scripts/` | `install-two-node.sh` (`198.51.100.1/30 <-> 198.51.100.2/30`), `check-v6-build.sh`, `check-v7-build.sh`, `check-wire-parity.sh`. |
| `docs/` | [Hardware & Cable Matrix](docs/HARDWARE_AND_CABLE_MATRIX.md), [linux-netdev RFC Checklist](docs/NETDEV_RFC_CHECKLIST.md), [Architecture](docs/architecture.md), [v7 Tuning](docs/v7-tuning.md), [Benchmarks](docs/benchmarks.md), [Bugzilla #222348](docs/bugzilla-222348-254trb.md). |
| `tests/` | 9 extracted hermetic / C-harness test suites + `test_repo_integrity.py`. |

## Quickstart (Verify Locally & Bring Up 2 Nodes)

```bash
# 1. Verify patch chain (0001+0002+0004 and +0005) and kbuild compile (with headers installed)
./scripts/check-v6-build.sh --require-kbuild
./scripts/check-v7-build.sh --require-kbuild

# 2. Build & selftest userspace micro-bench (native SSE4.2/PCLMUL + portable)
make -C benchmarks/micro test

# 3. Run full hermetic + C-harness pytest suite
pytest -q tests/

# 4. Preview a generic 2-node bringup (RFC 5737 198.51.100.1/30 <-> 198.51.100.2/30)
./scripts/install-two-node.sh --host node-a --target node-b --mode v5 --dry-run

# 5. Run asymmetric/bidirectional iperf3 + netperf matrix or 24h soak
./benchmarks/run_iperf3_netperf_matrix.sh --host-ip 198.51.100.1 --target-ip 198.51.100.2 --dry-run
./benchmarks/soak_24h.sh --iface dbc0 --host-ip 198.51.100.1 --target-ip 198.51.100.2 --dry-run
```

## Related Repositories

- [`mcboyle/boylenet-multipath`](https://github.com/mcboyle/boylenet-multipath) — `usbc_blest` MPTCP scheduler (`0003`), cgroup-v2 CO-RE eBPF TCP->MPTCP upgrader, and FRR OSPF+BFD topology templates.
- [`mcboyle/boylenet-turing`](https://github.com/mcboyle/boylenet-turing) — Turing (`sm_75`) CUDA/inference kernels & evaluations.
- [`mcboyle/boylenet-security-showcase`](https://github.com/mcboyle/boylenet-security-showcase) — Security hardening, attestation, and defensive verification tooling.

## Documentation & Governance

- [Quick Start](docs/QUICKSTART.md)
- [Hardware Compatibility](docs/HARDWARE_COMPATIBILITY.md)
- [Changelog](CHANGELOG.md) · [Citation](CITATION.cff)
- [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

## License

- Kernel drivers, patches, XDP programs, scripts, and tooling: **`GPL-2.0-only`** (see [`LICENSE`](LICENSE) and [`LICENSES/GPL-2.0-only.txt`](LICENSES/GPL-2.0-only.txt)).
- `benchmarks/micro/crc32c_ring_bench.c`: **`MIT`** (see [`LICENSES/MIT.txt`](LICENSES/MIT.txt)).
- `driver/target/upstream/linux-7.0.0-48/drivers/usb/host/xhci-dbgcap.{c,h}`: verbatim upstream Linux `7.0.0-48` baseline retaining original Intel Corporation / Lu Baolu copyright and attribution.
