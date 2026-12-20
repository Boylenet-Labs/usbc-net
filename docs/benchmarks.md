# Benchmarks & Phase 4 TX-Prep Design Notes

All measurements below are **lab measurements** collected on Intel 800-Series (Arrow Lake) PCH xHCI (`8086:7f6e` rev 10, `DCCTRL.bMaxBurst = 0` RO) connected through a Dell DA310 dock hub (`1d5c:5500`, `wHubDelay = 516 ns`). Re-run on your own hardware using `benchmarks/run_iperf3_netperf_matrix.sh` and `benchmarks/micro/phase4_bench.py`.

## Measured Lab Progression

| Workload / Metric | Baseline (v3 `usbfs` + `ttyDBC0`) | Phase 1A (`usb_dbc_net` + v4) | v5 Superframes (`wire_mode=2`, `proto_mode=v5`) | Notes |
|---|---:|---:|---:|---|
| 1-hop `H->T` (`-P 4`) | `0.925 Gbps` | `2.03-2.06 Gbps` | **`2.223 Gbps`** | `+140%` vs baseline; `0` CRC / `0` trunc errors |
| 1-hop `T->H` (`-P 4 -R`) | `2.80-3.33 Gbps` | `2.82-2.84 Gbps` | **`3.424 Gbps`** | `+54%` faster than `H->T` on identical silicon |
| 1-hop `BIDIR` (`-P 4 --bidir`) | — | — | **`4.379 Gbps`** | `2.165` H->T + `2.214` T->H, `0` CRC errors |
| 1-hop min RTT (`64 B` ping) | `1.159 ms` | **`0.065 ms` (`65 us`)** | — | `17.8x` lower min RTT (`0.083-0.087 ms` `992 B` ZLP control) |
| Host CPU at `~2.0 Gbps` | `~45%` (1 core) | **`1.65%` total** | P-core 5 `84.8%-97.4%` idle | Coherent DMA URBs + NAPI GRO |
| 4-hop ECMP forward (`-P 8 -w 16M`) | `2.329 Gbps` | **`3.29 Gbps` recv (`3.47` send)** | — | `fib_multipath_hash_policy=1` across two links, `0` retr |
| 10-node super-ring control plane | `bfdd=no` | **`28/28` OSPF Full & `28/28` BFD Up** | — | `10` USB-C `/30` ring links + `4` GbE chords, BFD `50 ms x 3` |

## 9.4 Gbit/s Wire-Rate Phase 4 Cost Model & Proposals

The userspace micro-benchmark suite under `benchmarks/micro/` (`crc32c_ring_bench.c` + `phase4_bench.py`) models per-superframe CPU cost at `9.4 Gbit/s` (the USB 3.2 Gen 2x1 practical wire ceiling if `bMaxBurst > 0` or direct hubs eliminate stop-and-wait overhead).

### P1 — Hardware-Accelerated 3-Way CRC32C (`crc32c_x86_3way`) & Lockless Batching
Compare portable slice-by-8, SSE4.2 1-way, and SSE4.2 3-way with PCLMULQDQ stream combine over 64 KiB superframes; keep `v5_crc_mode=full` for TSO integrity. Keep staging/CRC work decoupled from `tx_lock` (`L698–775`), honor `xmit_more` burst batching, and size `tx_urbs` to keep the USB pipe saturated.

### P2 — Lockless SPSC TX Completion Ring (`tx_spsc`)
Decouple completion IRQ/softirq from `ndo_start_xmit` using a cache-line-aligned power-of-2 single-producer/single-consumer ring (`benchmarks/micro/` reports 2-thread pipeline capacity utilization (%)).

### P3 — Scatter-Gather TX URBs (`urb->sg`) & Packet-Aligned TDs
Avoid linear `__pi_memcpy` staging copies on TSO superframes by attaching skb frags directly via `urb->sg` (`tx_sg=Y`) and laying out target SG TDs so no 1024 B packet spans a TRB boundary (`tx_td_align=Y`).

### P4 — `page_pool` RX Recycling & `page_pool_fragment_page` / `napi_gro_frags`
Size the RX pool (`rx_pool_size`, default `2 x rx_urbs`) and use `page_pool_fragment_page` + `napi_gro_frags` or multi-subframe slicing (`dbc_rx_zerocopy=1`) to stay zero-copy above `256 KiB` socket bursts; receivers MUST NOT mark packets `CHECKSUM_UNNECESSARY` based solely on the superframe CRC32C (CRC32C proves USB link integrity only — use `CHECKSUM_NONE` unless an explicit `L4_CSUM_VERIFIED` sender flag is validated).

### P5 — Bounded Event-Ring Spin (`dbc_mwait_budget_us=25`) & IRQ P-Core Pinning
After a TX-only NAPI poll, spin up to `dbc_mwait_budget_us=25` (hard-capped at `50 us`) watching the event-ring cycle bit instead of paying a `20 us` hrtimer wake; pin xHCI MSI-X IRQ onto a dedicated P-core via `tools/xhci-irq-pin.py`.

### P6 — Native XDP Transit & Software RDMA (`siw`) Exploration
Bypass the skb path for L3 transit traffic via `xdp/xdp_usbc_transit.bpf.c` (`DEVMAP_HASH`), and evaluate `siw` (Software iWARP) over USB-C links where `CONFIG_RDMA_SIW=m` is enabled in custom kernel builds.
