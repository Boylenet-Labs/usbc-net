#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Control plane for Boylenet XDP DEVMAP USB-C ring transit forwarder.

Compiles (when clang is present), loads, attaches, populates BPF maps
(tx_port DEVMAP, allowed_egress, local_ips), inspects status, and detaches
xdp_usbc_transit.bpf.c across the local USB-C ring interfaces (dbc0 <-> dbc1).

Port admission (fail closed): an ARPHRD_ETHER port (xhci-dbgnet target side)
is accepted as before. An ARPHRD_NONE port is accepted only when it is bound
to the usb_dbc_net driver AND that module reports the xdp_ndo_xmit capability
marker ``Y`` (ndo_bpf + ndo_xdp_xmit + NETDEV_XDP_ACT_NDO_XMIT), and only for
native (drv/auto) attach. Any other interface is refused before bpftool runs.
Because usb_dbc_net keeps hard_header_len 0 (GRO), --attach and
--populate-locals also require each usb_dbc_net egress mtu >= every other
attached port's mtu + ETH_HLEN; --populate-locals --watch re-checks it on every
mtu change and removes a failing egress from tx_port/allowed_egress.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

DEFAULT_PIN_DIR = Path("/sys/fs/bpf/bd_usbc_xdp")
DEFAULT_IFACES = ("dbc0", "dbc1")
SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_BPF_SRC = SCRIPT_DIR / "xdp_usbc_transit.bpf.c"
DEFAULT_BPF_OBJ = SCRIPT_DIR / "xdp_usbc_transit.bpf.o"
IFACE_RE = re.compile(r"^[a-zA-Z0-9_.:-]{1,15}$")
SYSFS_NET = Path("/sys/class/net")
# xhci-dbgnet target ports (alloc_etherdev, ndo_xdp_xmit) are DEVMAP egress.
# Host-side usb_dbc_net ports share the dbc%d name but are ARPHRD_NONE (65534):
# only a usb_dbc_net build exposing ndo_xdp_xmit (module parameter
# xdp_ndo_xmit=Y) may be a redirect target; older builds silently drop them.
ARPHRD_ETHER = "1"
ARPHRD_NONE = "65534"
USB_DBC_NET_DRIVER = "usb_dbc_net"
USB_DBC_NET_XDP_MARKER = "xdp_ndo_xmit"
# ndo_xdp_xmit frames are Ethernet; a usb_dbc_net egress needs this much mtu headroom.
ETH_HLEN = 14
PROG_PIN_NAME = "xdp_usbc_ring_transit"
# Every object `prog load ... pinmaps` pins for xdp_usbc_transit.bpf.c.
PIN_NAMES = (
    PROG_PIN_NAME,
    "tx_port",
    "allowed_egress",
    "local_ips",
    "xdp_transit_stats",
)


class ControlError(RuntimeError):
    """Raised when prerequisites, interfaces, or bpftool operations fail."""


def _run(
    argv: list[str],
    *,
    dry_run: bool = False,
    planned: list[list[str]] | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    if dry_run:
        if planned is not None:
            planned.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")
    proc = subprocess.run(argv, capture_output=True, text=True, check=False)
    if check and proc.returncode != 0:
        raise ControlError(
            f"command failed (rc={proc.returncode}): {' '.join(argv)}\n"
            f"stderr: {proc.stderr.strip()}"
        )
    return proc


def _validate_ifaces(raw: str) -> list[str]:
    ifaces = [item.strip() for item in raw.split(",") if item.strip()]
    if len(ifaces) != 2:
        raise ControlError(
            f"--ifaces must name exactly 2 transit interfaces (got {ifaces!r})"
        )
    if ifaces[0] == ifaces[1]:
        raise ControlError(f"--ifaces must be distinct (got {ifaces!r})")
    for name in ifaces:
        if not IFACE_RE.fullmatch(name):
            raise ControlError(f"invalid interface name: {name!r}")
    return ifaces


def _u32_hex_bytes(val: int) -> list[str]:
    raw = struct.pack("<I", val)
    return [f"0x{b:02x}" for b in raw]


def _u8_hex_bytes(val: int) -> list[str]:
    return [f"0x{val & 0xff:02x}"]


def _ipv4_be_hex_bytes(addr: str) -> list[str]:
    ip_obj = ipaddress.IPv4Address(addr)
    return [f"0x{b:02x}" for b in ip_obj.packed]


def discover_local_ipv4s(extra_ips: list[str] | None = None) -> list[str]:
    """Collect all IPv4 addresses configured on local interfaces + extra IPs."""
    found: set[str] = {"127.0.0.1"}
    proc = subprocess.run(
        ["ip", "-j", "-4", "addr", "show"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise ControlError(
            f"failed to discover local IPv4 addresses via `ip -j -4 addr show` "
            f"(rc={proc.returncode}): {proc.stderr.strip()}"
        )
    if not proc.stdout.strip():
        raise ControlError("empty output from `ip -j -4 addr show`")

    try:
        items = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ControlError(
            f"invalid JSON from `ip -j -4 addr show`: {exc}"
        ) from exc
    if not isinstance(items, list) or not items:
        raise ControlError("unexpected or empty interface list from `ip -j -4 addr show`")

    discovered_count = 0
    for iface in items:
        if not isinstance(iface, dict):
            raise ControlError(f"unexpected interface entry in `ip` output: {iface!r}")
        if "addr_info" not in iface or not isinstance(iface["addr_info"], list):
            raise ControlError(
                f"interface entry missing required addr_info list in `ip` output: {iface!r}"
            )
        for ainfo in iface["addr_info"]:
            if not isinstance(ainfo, dict):
                raise ControlError(f"unexpected addr_info entry in `ip` output: {ainfo!r}")
            local = ainfo.get("local")
            if not isinstance(local, str) or not local:
                raise ControlError(
                    f"addr_info entry missing required local IPv4 field in `ip` output: {ainfo!r}"
                )
            try:
                found.add(str(ipaddress.IPv4Address(local)))
            except ipaddress.AddressValueError as exc:
                raise ControlError(
                    f"invalid IPv4 address {local!r} reported by `ip -j -4 addr show`"
                ) from exc
            discovered_count += 1

    if discovered_count == 0:
        raise ControlError("discovered zero local IPv4 addresses from `ip -j -4 addr show`")

    for raw in extra_ips or []:
        found.add(str(ipaddress.IPv4Address(raw)))
    return sorted(found, key=lambda s: int(ipaddress.IPv4Address(s)))


def _usb_dbc_net_xdp_refusal(iface: str) -> str | None:
    """None when ``iface`` is a usb_dbc_net port advertising ndo_xdp_xmit, else why not."""
    driver_link = SYSFS_NET / iface / "device" / "driver"
    try:
        driver = Path(os.path.realpath(driver_link)).name if driver_link.exists() else ""
    except OSError as exc:
        return f"cannot resolve {driver_link} ({exc})"
    if driver != USB_DBC_NET_DRIVER:
        return f"driver {driver or 'none'!r} is not {USB_DBC_NET_DRIVER}"
    marker = driver_link / "module" / "parameters" / USB_DBC_NET_XDP_MARKER
    try:
        value = marker.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        return (
            f"{USB_DBC_NET_DRIVER} build has no {USB_DBC_NET_XDP_MARKER} marker "
            "(pre-ndo_xdp_xmit driver)"
        )
    except (OSError, UnicodeDecodeError) as exc:
        return f"cannot read {marker} ({exc})"
    if value != "Y":
        return f"{USB_DBC_NET_DRIVER} loaded with {USB_DBC_NET_XDP_MARKER}={value or '?'}"
    return None


def require_xdp_transit_iface(
    iface: str, *, dry_run: bool = False, xdp_mode: str = "drv"
) -> str:
    """Fail closed unless ``iface`` can be both XDP ingress and DEVMAP egress.

    Returns the port kind: ``"ether"`` (ARPHRD_ETHER, xhci-dbgnet) or
    ``"usb_dbc_net"`` (ARPHRD_NONE host port with ndo_xdp_xmit).
    """
    type_path = SYSFS_NET / iface / "type"
    try:
        arphrd = type_path.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        if dry_run:
            return "unknown"  # offline plan rendering: interface not present here
        raise ControlError(
            f"{iface}: cannot read {type_path} to verify the port type; refusing transit attach"
        ) from None
    except (OSError, UnicodeDecodeError) as exc:
        raise ControlError(
            f"{iface}: cannot read {type_path} ({exc}); refusing transit attach"
        ) from exc
    if arphrd == ARPHRD_ETHER:
        return "ether"
    if arphrd == ARPHRD_NONE:
        why = _usb_dbc_net_xdp_refusal(iface)
        if why is not None:
            raise ControlError(
                f"{iface}: ARPHRD {arphrd} port is not an XDP-capable {USB_DBC_NET_DRIVER} "
                f"({why}); DEVMAP redirects into it would be dropped; refusing transit attach"
            )
        if xdp_mode == "skb":
            raise ControlError(
                f"{iface}: {USB_DBC_NET_DRIVER} needs native XDP (--xdp-mode drv/auto); "
                "generic XDP on an L3 port shows the program no Ethernet header; "
                "refusing transit attach"
            )
        return USB_DBC_NET_DRIVER
    raise ControlError(
        f"{iface}: ARPHRD {arphrd} is neither ARPHRD_ETHER ({ARPHRD_ETHER}, xhci-dbgnet) "
        f"nor an XDP-capable {USB_DBC_NET_DRIVER} port ({ARPHRD_NONE}); refusing transit attach"
    )


def _read_mtu(iface: str) -> int | None:
    try:
        return int((SYSFS_NET / iface / "mtu").read_text(encoding="utf-8").strip())
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise ControlError(
            f"{iface}: cannot read its mtu ({exc}); refusing transit attach"
        ) from exc


def usb_dbc_net_egress_mtu_refusals(
    ifaces: list[str], *, dry_run: bool = False, xdp_mode: str = "drv"
) -> dict[str, str]:
    """``{usb_dbc_net egress iface: refusal}`` for every egress failing the mtu bound.

    Every usb_dbc_net egress mtu must be >= each other port's mtu + ETH_HLEN.
    usb_dbc_net keeps hard_header_len 0 (non-zero breaks IPv4 GRO on its
    ARPHRD_NONE port), so xdp_ok_fwd_dev() admits an Ethernet-framed redirect
    only when len <= egress mtu + VLAN_HLEN. A transit frame from an ingress
    port is up to ETH_HLEN (+ VLAN_HLEN) + ingress mtu, hence the bound.
    An unreadable mtu refuses every usb_dbc_net egress (fail closed). Port
    admission failures raise, as in require_xdp_transit_iface.
    """
    kinds = {
        i: require_xdp_transit_iface(i, dry_run=dry_run, xdp_mode=xdp_mode)
        for i in ifaces
    }
    egress = [i for i, k in kinds.items() if k == USB_DBC_NET_DRIVER]
    if not egress:
        return {}
    mtus: dict[str, int] = {}
    for iface in ifaces:
        try:
            mtu = _read_mtu(iface)
        except ControlError as exc:
            return {out: str(exc) for out in egress}
        if mtu is None:
            if dry_run:
                return {}  # offline plan rendering: interface not present here
            why = (
                f"{iface}: cannot read {SYSFS_NET / iface / 'mtu'}; "
                "cannot prove usb_dbc_net DEVMAP admission; refusing transit attach"
            )
            return {out: why for out in egress}
        mtus[iface] = mtu
    refusals: dict[str, str] = {}
    for out in egress:
        for src in ifaces:
            if src != out and mtus[out] < mtus[src] + ETH_HLEN:
                refusals[out] = (
                    f"{out}: {USB_DBC_NET_DRIVER} egress mtu {mtus[out]} < {src} mtu "
                    f"{mtus[src]} + {ETH_HLEN}; xdp_ok_fwd_dev() would drop MTU-sized "
                    f"transit frames (hard_header_len stays 0 for GRO); raise {out} mtu "
                    f"to >= {mtus[src] + ETH_HLEN} or lower {src} mtu; refusing transit attach"
                )
                break
    return refusals


def require_usb_dbc_net_egress_mtu(
    ifaces: list[str], *, dry_run: bool = False, xdp_mode: str = "drv"
) -> None:
    """Fail closed unless every usb_dbc_net egress passes the mtu bound (see refusals)."""
    refusals = usb_dbc_net_egress_mtu_refusals(ifaces, dry_run=dry_run, xdp_mode=xdp_mode)
    if refusals:
        raise ControlError(next(iter(refusals.values())))


def _mtu_snapshot(ifaces: list[str]) -> tuple[tuple[str, int | None], ...]:
    """Per-port mtu for --watch change detection (None = absent/unreadable)."""
    snap: list[tuple[str, int | None]] = []
    for iface in ifaces:
        try:
            snap.append((iface, _read_mtu(iface)))
        except ControlError:
            snap.append((iface, None))
    return tuple(snap)


def require_ether_transit_iface(iface: str, *, dry_run: bool = False) -> None:
    """Back-compat wrapper: same fail-closed admission as require_xdp_transit_iface."""
    require_xdp_transit_iface(iface, dry_run=dry_run)


def resolve_ifindexes(
    ifaces: list[str], *, dry_run: bool = False, xdp_mode: str = "drv"
) -> dict[str, int]:
    """Resolve kernel ifindex for each transit interface (admitted ports only)."""
    result: dict[str, int] = {}
    for idx, iface in enumerate(ifaces, start=1):
        require_xdp_transit_iface(iface, dry_run=dry_run, xdp_mode=xdp_mode)
        sysfs_path = SYSFS_NET / iface / "ifindex"
        if sysfs_path.exists():
            result[iface] = int(sysfs_path.read_text(encoding="utf-8").strip())
            continue
        try:
            result[iface] = socket.if_nametoindex(iface)
            continue
        except OSError:
            pass
        if dry_run:
            # Offline placeholder ifindex so --dry-run renders exact commands
            result[iface] = 100 + idx
        else:
            raise ControlError(
                f"interface {iface!r} not present in /sys/class/net (is xhci_dbc_net loaded?)"
            )
    return result


def ensure_bpf_object(
    bpf_src: Path,
    bpf_obj: Path,
    *,
    dry_run: bool,
    planned: list[list[str]],
) -> Path:
    """Compile BPF object from source when missing or stale."""
    needs_build = not bpf_obj.exists() or (
        bpf_src.exists() and bpf_src.stat().st_mtime > bpf_obj.stat().st_mtime
    )
    if not needs_build:
        return bpf_obj

    clang_bin = shutil.which("clang")
    if not clang_bin and not dry_run:
        raise ControlError(
            f"clang not found in PATH and precompiled {bpf_obj} does not exist"
        )
    clang_cmd = [
        clang_bin or "clang",
        "-O2",
        "-g",
        "-Wall",
        "-Werror",
        "-target",
        "bpf",
        "-D__TARGET_ARCH_x86",
        "-I/usr/include/x86_64-linux-gnu",
        "-c",
        str(bpf_src),
        "-o",
        str(bpf_obj),
    ]
    _run(clang_cmd, dry_run=dry_run, planned=planned)
    return bpf_obj


def _dump_entry_key_bytes(entry: dict[str, Any]) -> list[str] | None:
    raw_key = entry.get("key")
    if isinstance(raw_key, list):
        return [f"0x{int(str(b), 0) & 0xff:02x}" for b in raw_key]
    if isinstance(raw_key, int):
        return _u32_hex_bytes(raw_key)
    return None


def _reconcile_pinned_map(
    bpftool: str,
    map_path: Path,
    desired_keys: list[list[str]],
    *,
    dry_run: bool,
    planned: list[list[str]],
) -> int:
    """Remove stale entries from a pinned BPF map that are not in desired_keys."""
    if dry_run:
        planned.append([bpftool, "-j", "map", "dump", "pinned", str(map_path)])
        return 0

    proc = _run(
        [bpftool, "-j", "map", "dump", "pinned", str(map_path)],
        dry_run=False,
        planned=None,
    )
    if not proc.stdout.strip():
        raise ControlError(
            f"empty output from `bpftool -j map dump pinned {map_path}` (expected JSON list '[]')"
        )
    try:
        entries = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ControlError(
            f"invalid JSON from `bpftool -j map dump pinned {map_path}`: {exc}"
        ) from exc
    if not isinstance(entries, list):
        raise ControlError(
            f"unexpected bpftool map dump payload for {map_path}: expected list, got {type(entries).__name__}"
        )

    desired_set = {tuple(k) for k in desired_keys}
    deleted = 0
    for entry in entries:
        if not isinstance(entry, dict):
            raise ControlError(
                f"unexpected bpftool map dump element for {map_path}: {entry!r}"
            )
        key_bytes = _dump_entry_key_bytes(entry)
        if key_bytes is None:
            raise ControlError(
                f"unrecognized key encoding in bpftool map dump for {map_path}: {entry!r}"
            )
        if tuple(key_bytes) not in desired_set:
            _run(
                [bpftool, "map", "delete", "pinned", str(map_path), "key", *key_bytes],
                dry_run=False,
                planned=planned,
            )
            deleted += 1
    return deleted


def populate_maps(
    pin_dir: Path,
    ifindexes: dict[str, int],
    local_ips: list[str],
    *,
    dry_run: bool,
    planned: list[list[str]],
) -> dict[str, Any]:
    bpftool = shutil.which("bpftool") or "/usr/sbin/bpftool"
    if not dry_run and not Path(bpftool).exists():
        raise ControlError("bpftool binary not found")

    tx_port_map = pin_dir / "tx_port"
    allowed_map = pin_dir / "allowed_egress"
    local_map = pin_dir / "local_ips"

    desired_if_keys = [_u32_hex_bytes(ifidx) for ifidx in ifindexes.values()]
    desired_ip_keys = [_ipv4_be_hex_bytes(addr) for addr in local_ips]

    for key_bytes in desired_if_keys:
        _run(
            [
                bpftool,
                "map",
                "update",
                "pinned",
                str(tx_port_map),
                "key",
                *key_bytes,
                "value",
                *key_bytes,
            ],
            dry_run=dry_run,
            planned=planned,
        )
        _run(
            [
                bpftool,
                "map",
                "update",
                "pinned",
                str(allowed_map),
                "key",
                *key_bytes,
                "value",
                *_u8_hex_bytes(1),
            ],
            dry_run=dry_run,
            planned=planned,
        )

    for key_bytes in desired_ip_keys:
        _run(
            [
                bpftool,
                "map",
                "update",
                "pinned",
                str(local_map),
                "key",
                *key_bytes,
                "value",
                *_u8_hex_bytes(1),
            ],
            dry_run=dry_run,
            planned=planned,
        )

    reconciled_deleted = {
        "tx_port": _reconcile_pinned_map(
            bpftool, tx_port_map, desired_if_keys, dry_run=dry_run, planned=planned
        ),
        "allowed_egress": _reconcile_pinned_map(
            bpftool, allowed_map, desired_if_keys, dry_run=dry_run, planned=planned
        ),
        "local_ips": _reconcile_pinned_map(
            bpftool, local_map, desired_ip_keys, dry_run=dry_run, planned=planned
        ),
    }

    return {
        "ifindexes": ifindexes,
        "local_ips": local_ips,
        "tx_port_map": str(tx_port_map),
        "allowed_egress_map": str(allowed_map),
        "local_ips_map": str(local_map),
        "reconciled_deleted": reconciled_deleted,
    }


def cmd_attach(args: argparse.Namespace) -> dict[str, Any]:
    planned: list[list[str]] = []
    ifaces = _validate_ifaces(args.ifaces)
    ifindexes = resolve_ifindexes(ifaces, dry_run=args.dry_run, xdp_mode=args.xdp_mode)
    require_usb_dbc_net_egress_mtu(ifaces, dry_run=args.dry_run, xdp_mode=args.xdp_mode)
    local_ips = discover_local_ipv4s(args.local_ip)
    pin_dir = Path(args.pin_dir)
    bpftool = shutil.which("bpftool") or "/usr/sbin/bpftool"
    if not args.dry_run and not Path(bpftool).exists():
        raise ControlError("bpftool binary not found")

    bpf_obj = ensure_bpf_object(
        Path(args.bpf_src),
        Path(args.bpf_obj),
        dry_run=args.dry_run,
        planned=planned,
    )

    pin_dir_created = False
    if not args.dry_run:
        pin_dir_created = not pin_dir.exists()
        pin_dir.mkdir(parents=True, exist_ok=True)
    else:
        planned.append(["mkdir", "-p", str(pin_dir)])

    prog_pin = pin_dir / PROG_PIN_NAME
    # Snapshot before `prog load ... pinmaps` so rollback removes only the pins
    # this attach created; a retry would otherwise hit EEXIST on the prog pin.
    preexisting_pins = _list_pins(pin_dir, dry_run=args.dry_run)

    xdp_mode_flag = {"drv": "xdpdrv", "skb": "xdpgeneric", "auto": "xdp"}[
        args.xdp_mode
    ]

    # Attach every port BEFORE any DEVMAP entry exists (empty maps => XDP_PASS),
    # so a port whose driver rejects the attach can never be left half-wired as
    # a redirect target. Any failure rolls back the ports already attached and
    # unpins the program/maps this attach pinned.
    attached: list[str] = []
    try:
        _run(
            [
                bpftool,
                "prog",
                "load",
                str(bpf_obj),
                str(prog_pin),
                "type",
                "xdp",
                "pinmaps",
                str(pin_dir),
            ],
            dry_run=args.dry_run,
            planned=planned,
        )

        for iface in ifaces:
            _run(
                [bpftool, "net", "attach", xdp_mode_flag, "pinned", str(prog_pin), "dev", iface],
                dry_run=args.dry_run,
                planned=planned,
            )
            attached.append(iface)

        map_summary = populate_maps(
            pin_dir,
            ifindexes,
            local_ips,
            dry_run=args.dry_run,
            planned=planned,
        )
    except ControlError as exc:
        rollback = rollback_attach(
            bpftool,
            attached,
            xdp_mode_flag,
            dry_run=args.dry_run,
            planned=planned,
            pin_dir=pin_dir,
            preexisting_pins=preexisting_pins,
            pin_dir_created=pin_dir_created,
        )
        raise ControlError(f"{exc}\nrolled back XDP attach on: {rollback or 'none'}") from exc

    return {
        "action": "attach",
        "dry_run": args.dry_run,
        "xdp_mode": xdp_mode_flag,
        "pin_dir": str(pin_dir),
        "bpf_obj": str(bpf_obj),
        **map_summary,
        "commands": [" ".join(c) for c in planned],
    }


def rollback_attach(
    bpftool: str,
    attached: list[str],
    xdp_mode_flag: str,
    *,
    dry_run: bool,
    planned: list[list[str]],
    pin_dir: Path | None = None,
    preexisting_pins: frozenset[str] | None = None,
    pin_dir_created: bool = False,
) -> str:
    """Best-effort rollback of a failed attach.

    Detaches ports attached before the failure (reverse order), then, when
    ``pin_dir`` is given, unpins every entry that did not exist in
    ``preexisting_pins`` (the snapshot taken before ``prog load``), and removes
    ``pin_dir`` itself if this attach created it and it is now empty. Pins that
    pre-date the attach are never touched; one failed unlink does not stop the
    rest.
    """
    done: list[str] = []
    for iface in reversed(attached):
        proc = _run(
            [bpftool, "net", "detach", xdp_mode_flag, "dev", iface],
            dry_run=dry_run,
            planned=planned,
            check=False,
        )
        done.append(iface if proc.returncode == 0 else f"{iface}(rc={proc.returncode})")
    summary = ",".join(done)
    if pin_dir is None:
        return summary
    unpinned = _unpin_new(
        pin_dir,
        preexisting_pins or frozenset(),
        pin_dir_created=pin_dir_created,
        dry_run=dry_run,
        planned=planned,
    )
    return f"{summary or 'none'}; unpinned: {unpinned or 'none'}"


def _list_pins(pin_dir: Path, *, dry_run: bool = False) -> frozenset[str]:
    """Names currently pinned under pin_dir.

    A missing dir is empty. Any other read error is fatal on a live run: without
    a trustworthy snapshot rollback could not tell new pins from pre-existing ones.
    Dry runs (unprivileged, /sys/fs/bpf unreadable) plan against an empty dir.
    """
    try:
        return frozenset(p.name for p in pin_dir.iterdir())
    except FileNotFoundError:
        return frozenset()
    except OSError as exc:
        if dry_run:
            return frozenset()
        raise ControlError(f"cannot list BPF pin dir {pin_dir}: {exc}") from exc


def _unpin_new(
    pin_dir: Path,
    preexisting: frozenset[str],
    *,
    pin_dir_created: bool,
    dry_run: bool,
    planned: list[list[str]],
) -> str:
    """Remove pins under pin_dir that are not in ``preexisting``; best-effort."""
    if dry_run:
        for name in PIN_NAMES:
            if name not in preexisting:
                planned.append(["rm", "-f", str(pin_dir / name)])
        return ",".join(n for n in PIN_NAMES if n not in preexisting)
    removed: list[str] = []
    try:
        current = _list_pins(pin_dir)
    except ControlError as exc:
        print(f"warning: rollback skipped unpin: {exc}", file=sys.stderr)
        return "skipped(unlistable)"
    for name in sorted(current - preexisting):
        try:
            (pin_dir / name).unlink()
        except FileNotFoundError:
            continue
        except OSError as exc:
            print(f"warning: rollback could not unpin {pin_dir / name}: {exc}", file=sys.stderr)
            removed.append(f"{name}(err={exc.errno})")
            continue
        removed.append(name)
    if pin_dir_created:
        try:
            pin_dir.rmdir()
        except OSError:
            pass
    return ",".join(removed)


def cmd_detach(args: argparse.Namespace) -> dict[str, Any]:
    planned: list[list[str]] = []
    ifaces = _validate_ifaces(args.ifaces)
    pin_dir = Path(args.pin_dir)
    bpftool = shutil.which("bpftool") or "/usr/sbin/bpftool"
    xdp_mode_flag = {"drv": "xdpdrv", "skb": "xdpgeneric", "auto": "xdp"}[
        args.xdp_mode
    ]

    for iface in ifaces:
        _run(
            [bpftool, "net", "detach", xdp_mode_flag, "dev", iface],
            dry_run=args.dry_run,
            planned=planned,
            check=False,
        )

    for name in PIN_NAMES:
        pin_path = pin_dir / name
        if args.dry_run:
            planned.append(["rm", "-f", str(pin_path)])
        elif pin_path.exists():
            pin_path.unlink()

    return {
        "action": "detach",
        "dry_run": args.dry_run,
        "ifaces": ifaces,
        "pin_dir": str(pin_dir),
        "commands": [" ".join(c) for c in planned],
    }


def cmd_populate_locals(args: argparse.Namespace) -> dict[str, Any]:
    planned: list[list[str]] = []
    ifaces = _validate_ifaces(args.ifaces)
    xdp_mode = getattr(args, "xdp_mode", "drv")
    ifindexes = resolve_ifindexes(ifaces, dry_run=args.dry_run, xdp_mode=xdp_mode)
    pin_dir = Path(args.pin_dir)

    if not getattr(args, "watch", False):
        # Same admission as --attach: refuse before any map update.
        require_usb_dbc_net_egress_mtu(ifaces, dry_run=args.dry_run, xdp_mode=xdp_mode)
        local_ips = discover_local_ipv4s(args.local_ip)
        map_summary = populate_maps(
            pin_dir,
            ifindexes,
            local_ips,
            dry_run=args.dry_run,
            planned=planned,
        )
        return {
            "action": "populate-locals",
            "dry_run": args.dry_run,
            **map_summary,
            "commands": [" ".join(c) for c in planned],
        }

    # Periodic reconciliation loop for address/interface/mtu changes during
    # attachment. A usb_dbc_net egress failing the mtu admission is left out of
    # tx_port/allowed_egress, so reconciliation deletes any entry it already had.
    last_state: tuple[Any, ...] | None = None
    reconciliations = 0
    iterations = 0
    max_iters = getattr(args, "max_iterations", 0)
    interval = max(0.2, float(getattr(args, "interval", 5.0)))
    last_summary: dict[str, Any] = {}

    while True:
        cur_ifindexes = resolve_ifindexes(ifaces, dry_run=args.dry_run, xdp_mode=xdp_mode)
        cur_ips = discover_local_ipv4s(args.local_ip)
        refused = usb_dbc_net_egress_mtu_refusals(ifaces, dry_run=args.dry_run, xdp_mode=xdp_mode)
        state = (
            tuple(sorted(cur_ifindexes.items())),
            tuple(cur_ips),
            _mtu_snapshot(ifaces),
            tuple(sorted(refused)),
        )
        if state != last_state:
            for why in refused.values():
                print(f"warning: {why}; excluded from tx_port/allowed_egress", file=sys.stderr)
            last_summary = populate_maps(
                pin_dir,
                {i: x for i, x in cur_ifindexes.items() if i not in refused},
                cur_ips,
                dry_run=args.dry_run,
                planned=planned,
            )
            last_summary["mtu_refused"] = sorted(refused)
            last_state = state
            reconciliations += 1
        iterations += 1
        if args.dry_run or (max_iters > 0 and iterations >= max_iters):
            break
        time.sleep(interval)

    return {
        "action": "populate-locals-watch",
        "dry_run": args.dry_run,
        "watch": True,
        "interval_s": interval,
        "iterations": iterations,
        "reconciliations": reconciliations,
        **last_summary,
        "commands": [" ".join(c) for c in planned],
    }


def cmd_status(args: argparse.Namespace) -> dict[str, Any]:
    ifaces = _validate_ifaces(args.ifaces)
    pin_dir = Path(args.pin_dir)
    if args.dry_run:
        return {
            "action": "status",
            "dry_run": True,
            "ifaces": ifaces,
            "pin_dir": str(pin_dir),
            "pinned_objects": [],
        }

    net_state: Any = None
    bpftool = shutil.which("bpftool") or "/usr/sbin/bpftool"
    if Path(bpftool).exists():
        proc = subprocess.run(
            [bpftool, "-j", "net", "show"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            try:
                net_state = json.loads(proc.stdout)
            except json.JSONDecodeError:
                net_state = proc.stdout.strip()

    pinned = sorted(p.name for p in pin_dir.iterdir()) if pin_dir.exists() else []
    return {
        "action": "status",
        "dry_run": False,
        "ifaces": ifaces,
        "pin_dir": str(pin_dir),
        "pinned_objects": pinned,
        "bpftool_net": net_state,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Boylenet XDP DEVMAP USB-C Ring Transit Control"
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--attach", action="store_true", help="Load, map, and attach XDP program")
    mode.add_argument("--detach", action="store_true", help="Detach XDP program and unpin maps")
    mode.add_argument("--status", action="store_true", help="Show XDP attachment and map status")
    mode.add_argument(
        "--populate-locals",
        action="store_true",
        help="Refresh tx_port, allowed_egress, and local_ips BPF maps",
    )

    parser.add_argument("--dry-run", action="store_true", help="Print actions without mutating system")
    parser.add_argument(
        "--ifaces",
        default=",".join(DEFAULT_IFACES),
        help="Comma-separated transit interface pair (default: dbc0,dbc1)",
    )
    parser.add_argument("--pin-dir", default=str(DEFAULT_PIN_DIR), help="BPF pin directory")
    parser.add_argument("--bpf-src", default=str(DEFAULT_BPF_SRC), help="Path to BPF C source")
    parser.add_argument("--bpf-obj", default=str(DEFAULT_BPF_OBJ), help="Path to BPF ELF object")
    parser.add_argument(
        "--xdp-mode",
        choices=("drv", "skb", "auto"),
        default="drv",
        help="XDP attach mode (default: drv)",
    )
    parser.add_argument(
        "--local-ip",
        action="append",
        default=[],
        help="Additional local IPv4 address to protect via XDP_PASS (repeatable)",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")
    parser.add_argument(
        "--watch",
        action="store_true",
        help="With --populate-locals, continuously reconcile interface/IP changes",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=5.0,
        help="Polling interval in seconds for --populate-locals --watch (default: 5.0)",
    )
    parser.add_argument(
        "--max-iterations",
        type=int,
        default=0,
        help="Optional iteration cap for --watch (0 = unlimited)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.attach:
            res = cmd_attach(args)
        elif args.detach:
            res = cmd_detach(args)
        elif args.populate_locals:
            res = cmd_populate_locals(args)
        else:
            res = cmd_status(args)
    except ControlError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        print(f"[{res['action']}] dry_run={res['dry_run']}")
        for key, val in res.items():
            if key in ("action", "dry_run", "commands"):
                continue
            print(f"  {key}: {val}")
        for cmd in res.get("commands", []):
            print(f"  cmd: {cmd}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
