# Architecture Overview

`boylenet-usbc-net` replaces the legacy `xhci_dbc` serial TTY (`/dev/ttyDBC0` + `n_tty` + userspace `usbfs` bridge) with a pair of cooperating Linux kernel L3 network drivers and an optional native XDP cut-through forwarder.

```text
  Host (usb_dbc_net.ko, 1d6b:0010)              Target (xhci-dbgnet, built-in patch)
  ────────────────────────────────              ────────────────────────────────────
  TCP/UDP/IPv4/IPv6 + GSO/TSO                   xhci_dbc (4..8-seg rings, 4096-TRB ERST)
         │                                             │
  Coherent / SG URBs + v5 Superframes           64 KiB order-4 page_pool RX TRBs
  (optional SPSC completion ring)               (zero per-1KiB VT-d DMA map/clflush)
         │                                             │
         └── USB 3.2 Gen 2x1 Bulk ═══► DA310 ═══► adaptive hrtimer (20 us - 1 ms) + NAPI
                                                       │ (zero MMIO reads in TRB drain loop)
                                                dbc0 ──► XDP DEVMAP (xdp_usbc_transit)
                                                       │      │
                                                Linux stack   ▼ transit IPv4 (TTL>1, non-local)
                                                              dbc1 (next hop)
```

## Components

| Path | Role |
|---|---|
| `driver/target/xhci-dbgnet.{c,h}` | Target-side `net_device` (`dbc%d`, MTU `68-65500`, `NETIF_F_SG`, `NETIF_F_GRO`, `NETIF_F_HIGHDMA`, `ndo_bpf` + `ndo_xdp_xmit`). Supports `wire_mode` `0` (v3), `1` (v4), `2` (v5 superframes + CRC32C + TSO). |
| `driver/target/patches/0001-*.patch` | Fixes Bugzilla #222348 (`dbc_inc_deq` + `deq_seg`), expands transfer rings to 4-8 segments and ERST up to 4096 TRBs, and removes `ERSTBA`/`ERDP`/`DCCP` zero-writes on stop that caused VT-d DMAR fault `0x0`. |
| `driver/target/patches/0002-*.patch` | Wires `CONFIG_USB_XHCI_DBGCAP_NET`, `xhci-dbgnet.{c,h}`, and exclusive `/sys/bus/pci/devices/.../dbc_mode` (`tty` or `net`) while `DS_DISABLED`. |
| `driver/target/patches/0004-*.patch` | Adds opt-in `dbc_max_burst` (`0..15`, clamped to RO `DCCTRL.MaxBurst`). |
| `driver/target/patches/0005-*.patch` | Adds opt-in adaptive coalescing, multi-subframe RX zero-copy slicing, TX bounce ring depth tuning, and per-CPU lockless `u64_stats_sync` counters (all default `0`). |
| `driver/host/usb_dbc_net.c` | Standalone host DKMS driver (`1d6b:0010`) with coherent/SG URBs, NAPI GRO, v3/v4/v5 wire framing, `ndo_bpf`/`ndo_xdp_xmit`, `tx_spsc`, `tx_sg`, and read-only `/sys/class/net/<iface>/boylenet7/` tuning counters. |
| `xdp/xdp_usbc_transit.bpf.c` | `BPF_MAP_TYPE_DEVMAP_HASH` L3 IPv4 cut-through forwarder with `bpf_fib_lookup`, TTL decrement, RFC 1624 checksum update, and `XDP_PASS` safety guards for local IPs, OSPF (`224.0.0.0/4`), fragments, options, and `TTL <= 1`. |
| `contrib/klp-xhci-dbc/` | Optional kernel livepatch mitigation for unpatched stock `7.0.0-44/48` kernels hitting the 254-TRB wedge. |
| `contrib/xdp-wormhole/` | Experimental alternate XDP forwarding harness and `netns` smoke test using RFC 5737 fixtures. |
| `tools/` | Read-only snapshot/`perf` profiler, eBPF ring profiler, and xHCI MSI-X IRQ P-core pinning helper. |

## Wire Framing Modes (`wire_mode` / `proto_mode`)

1. **v3 (`0` / `v3`, default):** 4-byte `0x55 0x42 <be16 len>` framing over bulk stream.
2. **v4 (`1` / `v4`):** 14-byte header, one record per USB transfer (TD/URB), ZLP-terminated on `1024 B` multiples, zero deferred L4 checksums (`CHECKSUM_NONE` on RX, fail-closed `dbc_net_v4_hdr_check()`).
3. **v5 (`2` / `v5`):** Superframe aggregation (`16 B` header + up to `64` 4-byte-aligned `12 B` subframe headers, `<= 65536 B` target / `<= 63488 B` host) protected by CRC32C (`v5_crc_mode=full|hdr|off`, `full` required for TSO). Non-GSO subframes always carry finished L4 checksums.
