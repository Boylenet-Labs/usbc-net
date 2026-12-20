# Hardware & Cable Compatibility Matrix

Every entry follows strict verification semantics: only configurations physically tested on hardware are marked **VERIFIED**. Everything else is explicitly marked **FAILS** or **UNVERIFIED — PRs welcome**.

## Verified Lab Hardware

| Component | VID:PID / Detail | Status | Measured Notes |
|---|---|---|---|
| Intel 800-Series (Arrow Lake) PCH xHCI (Target) | `8086:7f6e` rev 10 | **VERIFIED** | `DCCTRL[23:16]` (`bMaxBurst`) is **hardwired RO `0x00`** (`1 x 1024 B` stop-and-wait per USB 3.2 Gen 2x1 handshake). Positive control on the same controller: `r8152` reports `bMaxBurst = 3`. |
| Dell DA310 dock hub (Fresco Logic USB 3.1 Gen 2) | `413c:c010` / `1d5c:5500` / `1d5c:5510` | **VERIFIED** | `wHubDelay = 516 ns` (`1.032 us` RTT = `36.7%` of a `2.815 us` cycle at `2.91 Gbps`), `bHubDecLat = 0.4 us`. Measured v5 throughput: `T->H 3.424 Gbps`, `H->T 2.223 Gbps`, `BIDIR 4.379 Gbps`. Avoid concurrent traffic on the internal `0bda:8153` GbE NIC (measured `-43.7%` mean / `-67.7%` median H->T collapse). |
| Linux Foundation USB Debug Target (DbC) | `1d6b:0010` (class `0xdc/0x02/0x01`) | **VERIFIED** | Requires `blacklist usb_debug` on Host so `usb_dbc_net.ko` binds instead of legacy serial TTY driver. |
| Realtek RTL8153 GbE (inside DA310) | `0bda:8153` | **VERIFIED** | Runtime autosuspend/LPM disabled via `udev/99-usbc-hub-no-lpm.rules`; keep bulk GbE traffic off the shared DA310 hub during DbC saturation. |
| USB-A-to-USB-C / DA310 downstream USB-C link | `node-a` (host) -> DA310 -> `node-b` (DbC target) | **VERIFIED** | Breaks the `Rp <-> Rp` host-to-host lockout so USB 3.2 Gen 2x1 SuperSpeedPlus (`10000M`) link trains reliably. |

## Known Failure Modes

| Configuration | Symptom | Root Cause | Workaround |
|---|---|---|---|
| Direct passive USB-C-to-USB-C cable between two DFP-only ports | No link / zero enumeration | Both ports assert `Rp` (`Rp <-> Rp`) with no USB-PD DRP swap | Use an intermediate hub (e.g., DA310), a USB-A-to-USB-C cable, or a passive VBUS-free C-to-C debug cable. |
| Stock Linux `7.0.0-44/48` `xhci_dbc` (`/dev/ttyDBC0`) without patch `0001` | Permanent TX wedge after exactly 254 transfers (`260,096 B`), `failed to queue trbs` | Commit `7ee645963075` removed `num_trbs_free` while `xhci-dbgcap.c` never advanced `dep->ring->dequeue` (Bugzilla #222348) | Apply `driver/target/patches/0001-*.patch` (or temporary `contrib/klp-xhci-dbc/` livepatch on stock kernels). |
| Enabling `NETIF_F_HW_CSUM` on v3/v4 or ignoring TD transfer boundaries | Rare silent checksum/framing mismatch on corrupted USB packets | Incomplete L4 checksum deferral or cross-TD carry splice | Fixed in `xhci-dbgnet` + `usb_dbc_net`: v3/v4 finish L4 checksums before DMA (`CHECKSUM_NONE` on RX); v5 protects every superframe byte with CRC32C (`v5_crc_mode=full`). |

## Unverified Controllers & Hubs (PRs Welcome)

| Hardware / Cable | VID:PID / Detail | Status | Notes |
|---|---|---|---|
| Direct 10G USB-A-to-USB-C cable (no DA310 hub) | Direct host-to-target | **UNVERIFIED — PRs welcome** | Eliminating `1.032 us` DA310 hub delay is projected to reach `~4.5-4.8 Gbps` unidirectional (still bounded by `bMaxBurst = 0` on Arrow Lake). |
| Passive VBUS-free USB-C-to-USB-C debug cable | Direct C-to-C debug | **UNVERIFIED — PRs welcome** | Not yet bench-tested in this lab. |
| Realtek RTS5420 / RTS5411 USB 3.x hubs | `0bda:0420` / `0bda:0411` | **UNVERIFIED — PRs welcome** | Listed in `udev/99-usbc-hub-no-lpm.rules` only. |
| VIA Labs VL822 / VL820 / VL817 hubs | `2109:0822` / `0820` / `0817` | **UNVERIFIED — PRs welcome** | Listed in `udev/99-usbc-hub-no-lpm.rules` only. |
| Belkin USB 3.x hubs | `050d:*` (`bDeviceClass==09`) | **UNVERIFIED — PRs welcome** | Listed in `udev/99-usbc-hub-no-lpm.rules` only. |
| Intel Meteor Lake / Raptor Lake / Alder Lake xHCI | Various `8086:*` | **UNVERIFIED — PRs welcome** | Check whether `DCCTRL[23:16]` (`bMaxBurst`) is writable (`> 0`) on your silicon! |
| AMD / ASMedia / Qualcomm / Raspberry Pi xHCI DbC | Non-Intel xHCI | **UNVERIFIED — PRs welcome** | Submit `lspci -nn`, `DCCTRL` readout, `ethtool -S`, and `iperf3` JSON results via PR. |
| USB 3.2 Gen 2x2 (`20 Gbps`) / USB4 (`40 Gbps`) DbC | Dual-lane / tunneled | **UNVERIFIED — PRs welcome** | Not available on the tested PCH DbC engine. |
