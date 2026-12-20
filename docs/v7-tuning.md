# v7 Frontier Tuning Knobs (All Opt-In, Default `0`)

Patch `driver/target/patches/0005-xhci-dbc-boylenet7-adaptive-zc-txring-pcpu.patch` and the matching host-side implementation in `driver/host/usb_dbc_net.c` add four opt-in tuning controls. Every knob defaults to **`0` (disabled)** so baseline v6 behavior, wire framing, and `ethtool -S` index parity remain unchanged until opted in.

## Verified Lab Receipts vs. Unverified Baselines

- **Silicon ceiling (`8086:7f6e` rev 10, Intel Arrow Lake):** `DCCTRL[23:16]` (`bMaxBurst`) is **read-only `0x00`** per xHCI 1.2 section 7.6.8.6 (positive control: `r8152` reports `bMaxBurst = 3`). Every USB 3.2 Gen 2x1 bulk transaction is bounded to `1 x 1024 B` stop-and-wait across the Dell DA310 hub (`1d5c:5500`, `wHubDelay = 516 ns`).
- **Measured v5 lab telemetry (`iperf3 -t 11 -P 4`, Intel Arrow Lake xHCI + DA310):**
  - Unidirectional: **`T->H` = `3.424 Gbps`**, **`H->T` = `2.223 Gbps`** (`+54%` faster Target->Host).
  - Bidirectional: **`4.379 Gbps`** (`2.165` H->T + `2.214` T->H), `0` CRC errors, `0` truncations.
  - Dominant P-core 5 cycle sinks (`IPC = 0.51-0.59`, `84.4%-99.1%` idle): `crc32c_x86_3way` (`18.66%` bidir), `xhci_update_erst_dequeue` (`20.14%` T->H / `13.44%` bidir), `xhci_ring_ep_doorbell` (`13.18%` H->T / `12.15%` bidir), `__pi_memcpy` (`15.77%` H->T / `8.79%` bidir), and target VT-d IOMMU maintenance (`clflush_cache_range`, `__map_range_leaf`).
- **Unverified external baselines:** Third-party or informal reports citing `1.88-1.92 Gbps` H->T / `2.54 Gbps` T->H (`4.42 Gbps` bidir) are **`COULD NOT LOOK`** against raw logs in this repository and are intentionally kept separate from verified receipts.

## Knobs

| Knob | Target (`xhci-dbgnet`) | Host (`usb_dbc_net`) | Effect When Enabled |
|---|---|---|---|
| `dbc_adaptive_coalesce` | `0\|1` (`0644`, `-EINVAL` otherwise; latched at ifup) | `0\|1` (`0644`, `-EINVAL` otherwise; latched at probe/open) | `0 us` immediate flush when PPS `< 2,000` or avg L3 `<= 256 B` (PTP/ICMP/BFD probes); linear ramp `20..80 us` under bulk load (`>= 25,000` PPS, `avg_len >= 1024 B`, `tx_inflight >= 2`). |
| `dbc_rx_zerocopy` | `0\|1` (`0644`, `-EINVAL` otherwise; latched at ifup) | `0\|1` (`0644`, `-EINVAL` otherwise; latched at probe/open) | Slices aligned (`4 B`) v5 subframes `>= 1024 B` via `page_pool_ref_page()` + `skb_add_rx_frag()` + `skb_mark_for_recycle()`. Host allocates a fresh replacement pool page before taking any slice ref. |
| `dbc_tx_ring_depth` | `0` (`= 256`) or power-of-2 `64..1024` | `0` (`= tx_urbs`) or power-of-2 `16..64` (`0444`) | Sizes pre-mapped coherent DMA TX bounce rings to avoid per-superframe DMA map/unmap overhead. |
| Per-CPU lockless stats | `struct dbc_net_pcpu_stats` (separate `rx_syncp`/`tx_syncp`) | Opaque `struct dbc_b7_state` (separate `rx_syncp`/`tx_syncp`) | Eliminates cross-core `atomic64_t` cache-line bouncing across P-core/E-core boundaries. |

## Observability

- **Target (`xhci-dbgnet` `ethtool -S`, indices `0..25` preserved, `26..33` appended = 34 total):** `rx_zc_hits`, `rx_zc_fallbacks`, `tx_bounce_hits`, `tx_bounce_fallbacks`, `adaptive_coalesce_us`, `adapt_coalesce_holds`, `adapt_coalesce_flushes`, `tx_ring_depth`.
- **Host (`usb_dbc_net`):** `ethtool -S` stays pinned at exact **24** indices (`0..23`); v7 counters are exposed under `/sys/class/net/<iface>/boylenet7/`.

## Hardware Caveat

The v7 knobs are compile- and unit-test-verified (`./scripts/check-v7-build.sh --require-kbuild` and `pytest -q tests/test_v7_frontier_patches.py`). End-to-end throughput/latency gains require a controlled 2-node A/B sweep (`benchmarks/run_iperf3_netperf_matrix.sh` + `benchmarks/soak_24h.sh`).
