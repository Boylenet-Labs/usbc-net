# Linux `netdev` / `linux-usb` Upstreaming Checklist (`net-next` & `usb-next`)

Concrete engineering steps required before submitting RFC patch series to `linux-usb@vger.kernel.org` and `netdev@vger.kernel.org` targeting `usb-next` and `net-next`.

## 1. Split the Bug Fix First (`linux-usb`)

- [ ] Submit `driver/target/patches/0001-xhci-dbc-fix-dequeue-pointer-and-multi-segment-rings.patch` as a standalone regression fix for commit `7ee645963075` (Kernel Bugzilla #222348) with `Fixes: 7ee645963075 ("usb: xhci: remove legacy 'num_trbs_free' tracking")` and `Cc: stable@vger.kernel.org`.
- [ ] Rebase the multi-segment ring expansion and `ERDP`/`DCERSTBA` teardown fix into separate atomic patches (one logical change per patch, `< 200` lines each).

## 2. Style, Static Analysis & Sanitizer Gates

- [ ] Run `scripts/checkpatch.pl --strict --codespell` on every patch and resolve all errors and warnings (line width, kernel-doc comments, SPDX `GPL-2.0-only`, reverse-Xmas-tree declarations).
- [ ] Run `make C=1 W=1 drivers/usb/host/xhci-dbgnet.o` (`sparse`) and verify zero endianness (`__le32`/`__be32`) or `__rcu`/`__iomem` warnings.
- [ ] Boot under `CONFIG_PROVE_LOCKING=y` (`lockdep`) covering `dbc_mode` switching (`tty` <-> `net`), `ndo_open`/`ndo_stop`, hot-unplug during bidirectional `iperf3`, and `xhci_dbc_stop_locked()` halt recovery.
- [ ] Boot under `CONFIG_KASAN=y` + `CONFIG_KASAN_VMALLOC=y` + `CONFIG_SLUB_DEBUG=y` and run the 24-hour soak (`benchmarks/soak_24h.sh`) with zero use-after-free, out-of-bounds, or `page_pool` leak reports.
- [ ] Boot under `CONFIG_KCSAN=y` targeting the lockless SPSC TX completion ring (`struct dbc_tx_spsc`), `READ_ONCE`/`WRITE_ONCE` module parameters, and per-CPU `u64_stats_sync` paths.
- [ ] Fuzz v4/v5 superframe decoders with `syzkaller` / `libFuzzer` + ASan/UBSan across truncated TDs, malformed `gso_size`/`csum_*`, and CRC edge cases.

## 3. ABI Stability, Naming & Documentation

- [ ] Rename internal sysfs group `boylenet7/` on `usb_dbc_net` to a vendor-neutral ABI name (e.g., `dbc_tuning/` or standard `ethtool`/netlink attributes) before freezing userspace ABI.
- [ ] Add `Documentation/ABI/testing/sysfs-class-net-usb-dbc` (covering `dbc_mode` and tuning sysfs attributes) and `Documentation/networking/xhci-dbgnet.rst` (wire protocol v3/v4/v5 framing spec, CRC32C contract, security threat model).
- [ ] Document and freeze `ethtool -S` counter names and ordering (`ethtool --include-statistics` / standard `get_link_ksettings` + `get_ethtool_stats`).
- [ ] Replace Ubuntu `7.0.0-48` standalone BTF-pinned shadow structs (`#ifdef XHCI_DBGNET_STANDALONE`) with direct in-tree headers against `net-next` / `usb-next` (zero private struct duplication).
- [ ] Add formal `Signed-off-by:` (DCO) lines and re-run `scripts/get_maintainer.pl` before posting `RFC PATCH v1` to `linux-usb` and `netdev`.

## 4. Target Maintainer Trees & Review Order

1. **`usb-next`** (`Greg Kroah-Hartman`, `Mathias Nyman`): `0001` Bugzilla #222348 `dbc_inc_deq` fix -> `ERSTBA`/halt DMAR fix -> multi-segment DbC rings -> `dbc_mode` sysfs toggle.
2. **`net-next`** (`David S. Miller`, `Jakub Kicinski`, `Eric Dumazet`, `Paolo Abeni`): `xhci-dbgnet` target `net_device` + `usb_dbc_net` host USB driver + v5 superframe/CRC32C wire contract + native XDP `ndo_xdp_xmit` support.
3. **Follow-up**: `Documentation/` updates and `selftests/drivers/net/usb_dbc/`.
