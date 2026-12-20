# Hardware Compatibility Matrix — Boylenet USB-C Net

Summary grounded strictly in [`docs/HARDWARE_AND_CABLE_MATRIX.md`](HARDWARE_AND_CABLE_MATRIX.md) (canonical detailed table of VID:PIDs, cable topologies, and kernel failure modes) and `docs/benchmarks.md`.

## Verified Lab Hardware

| Component | VID:PID / Detail | Status | Measured Lab Notes |
| --- | --- | :---: | --- |
| Intel 800-Series (Arrow Lake) PCH xHCI (Target) | `8086:7f6e` rev 10 | **VERIFIED** | `DCCTRL.bMaxBurst` hardwired RO `0x00` (`1 x 1024 B` stop-and-wait); positive control `r8152` reports `bMaxBurst = 3`. |
| Dell DA310 dock hub (Fresco Logic USB 3.1 Gen 2) | `413c:c010` / `1d5c:5500` / `1d5c:5510` | **VERIFIED** | `wHubDelay = 516 ns` (`1.032 us` RTT). v5 throughput: `T->H 3.424 Gbps`, `H->T 2.223 Gbps`, `BIDIR 4.379 Gbps`. Avoid concurrent traffic on internal `0bda:8153` GbE. |
| Linux Foundation USB Debug Target (DbC) | `1d6b:0010` (class `0xdc/0x02/0x01`) | **VERIFIED** | Requires `blacklist usb_debug` on Host so `usb_dbc_net.ko` binds. |
| Realtek RTL8153 GbE (inside DA310) | `0bda:8153` | **VERIFIED** | Runtime autosuspend/LPM disabled via `udev/99-usbc-hub-no-lpm.rules`. |
| USB-A-to-USB-C / DA310 downstream USB-C link | `node-a` (host) -> DA310 -> `node-b` (DbC target) | **VERIFIED** | Breaks `Rp <-> Rp` host-to-host lockout for SuperSpeedPlus (`10000M`). |

## Known Failure Modes

- **Direct passive USB-C-to-USB-C between two DFP-only ports:** zero enumeration (`Rp <-> Rp` lockout). Use an intermediate hub (e.g., DA310), USB-A-to-USB-C cable, or VBUS-free C-to-C debug cable.
- **Stock Linux `7.0.0-44/48` `xhci_dbc` without patch `0001`:** permanent TX wedge after 254 transfers (`260,096 B`, Kernel Bugzilla `#222348`). Apply `driver/target/patches/0001-*.patch` or interim `contrib/klp-xhci-dbc/`.
- **`NETIF_F_HW_CSUM` on v3/v4 / ignoring TD boundaries:** fixed via `CHECKSUM_NONE` on RX and `v5_crc_mode=full`.

## Unverified Hardware (PRs Welcome)

See [`docs/HARDWARE_AND_CABLE_MATRIX.md`](HARDWARE_AND_CABLE_MATRIX.md) for the full list of unverified hardware (`direct 10G USB-A-to-USB-C cable`, `passive VBUS-free C-to-C debug cable`, `Realtek RTS5420/RTS5411`, `VIA Labs VL822/VL820/VL817`, `Belkin 050d:*`, `Meteor/Raptor/Alder Lake xHCI`, `AMD/ASMedia/Qualcomm/Raspberry Pi xHCI DbC`, and `USB 3.2 Gen 2x2 / USB4 DbC`).
