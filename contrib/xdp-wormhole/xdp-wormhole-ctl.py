#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""xdp-transit native DbC switch. Run locally on one ring node."""

import argparse
import ctypes as c
import errno
import fcntl
import ipaddress
import json
import os
import struct
import subprocess
import time
from pathlib import Path

ROOT = Path("/sys/fs/bpf/bd_usbc_wormhole")
OBJ = Path(__file__).with_name("xdp_usbc_wormhole.bpf.o")
MAPS = ("local_ips", "routes", "counts", "tx_port_map")
BPF_XDP = 37
XDP_FLAGS_DRV_MODE = 4


def run(*args):
    return subprocess.check_output(args, text=True, timeout=15)


def query(*args):
    return json.loads(run(*args))


def plan(links, routes, ports):
    local = {addr["local"] for dev in links for addr in dev["addr_info"]}
    indices = {
        dev["ifname"]: dev["ifindex"]
        for dev in links
        if dev["ifname"] in ports and "LOWER_UP" in dev["flags"]
    }
    if len(indices) != 2:
        raise ValueError("need two distinct active DbC interfaces")
    candidates = {f"192.0.2.{i}" for i in range(1, 18)}
    here = local & candidates
    if len(here) != 1:
        raise ValueError("expected one local ring loopback")
    table = {}
    for row in routes:
        dest = row.get("dst", "").removesuffix("/32")
        if dest not in candidates - here or row.get("protocol") not in (
            "ospf",
            188,
            "188",
        ):
            continue
        hops = row.get("nexthops", [row])
        if not hops or any(
            h.get("dev") not in indices
            or {"dead", "linkdown"}.intersection(h.get("flags", []))
            for h in hops
        ):
            continue
        if dest in table:
            raise ValueError(f"ambiguous route to {dest}")
        table[dest] = sorted({indices[h["dev"]] for h in hops})
    if len(table) != 7:
        raise ValueError("expected seven remote OSPF ring /32s")
    return {"local": sorted(local), "ports": indices, "routes": table}


def snapshot(ports):
    for port in ports:
        stats = run("ethtool", "-S", port)
        if any(
            f"xdp_{key}:" not in stats
            for key in ("pass", "drop", "redirect", "xmit", "xmit_err")
        ):
            raise ValueError(f"{port} lacks DbC XDP counters")
    return plan(
        query("ip", "-j", "-4", "addr"),
        query("ip", "-j", "-4", "route", "show", "table", "main"),
        ports,
    )


def health(ports):
    neighbors = query("vtysh", "-c", "show ip ospf neighbor json")
    peers = query("vtysh", "-c", "show bfd peers json")
    full = {}
    for router, entries in neighbors["neighbors"].items():
        for row in entries:
            dev = row["ifaceName"].split(":")[0]
            if dev in ports and row["nbrState"].lower().split("/")[0] == "full":
                full[dev] = (router, row["ifaceAddress"])
    up = {p["peer"] for p in peers if p["status"].lower() == "up"}
    if set(full) != set(ports) or any(ip not in up for _, ip in full.values()):
        raise RuntimeError("expected Full OSPF and Up BFD on both links")
    return full


def update(name, key, value):
    run(
        "bpftool",
        "map",
        "update",
        "pinned",
        ROOT / name,
        "key",
        "hex",
        *key.hex(" ").split(),
        "value",
        "hex",
        *value.hex(" ").split(),
    )


def entries(state):
    for index in state["ports"].values():
        word = struct.pack("=I", index)
        yield "tx_port_map", word, word
    for ip in state["local"]:
        yield "local_ips", ipaddress.IPv4Address(ip).packed, struct.pack("=I", 1)
    for ip, hops in state["routes"].items():
        yield (
            "routes",
            ipaddress.IPv4Address(ip).packed,
            struct.pack("=II", hops[0], hops[-1]),
        )


def populate(state):
    for entry in entries(state):
        update(*entry)


def verify_maps(state):
    # Read kernel bytes directly, independent of bpftool BTF formatting.
    lib = c.CDLL("libbpf.so.1", use_errno=True)
    for name, size in (("routes", 8), ("tx_port_map", 4), ("local_ips", 4)):
        expected = {key: val for table, key, val in entries(state) if table == name}
        fd = checked(lib.bpf_obj_get(bytes(ROOT / name)))
        try:
            key = None
            following = c.create_string_buffer(4)
            value = c.create_string_buffer(size)
            while lib.bpf_map_get_next_key(fd, key, following) == 0:
                key = following.raw
                checked(lib.bpf_map_lookup_elem(fd, key, value))
                if expected.pop(key, None) != value.raw:
                    raise RuntimeError(f"unexpected entry in {name}")
            if c.get_errno() != errno.ENOENT or expected:
                raise RuntimeError(f"incomplete {name}")
        finally:
            os.close(fd)


class LinkOpts(c.Structure):
    _fields_ = [("sz", c.c_size_t), ("flags", c.c_uint32)]


def checked(rc):
    if rc < 0:
        raise OSError(c.get_errno(), os.strerror(c.get_errno()))
    return rc


def link(index, pin):
    # BPF links never replace a pre-existing program. Closing an unpinned
    # link also undoes a partial attach if pinning failed.
    lib = c.CDLL("libbpf.so.1", use_errno=True)
    opts = LinkOpts(c.sizeof(LinkOpts), XDP_FLAGS_DRV_MODE)
    prog = checked(lib.bpf_obj_get(bytes(ROOT / "program")))
    try:
        fd = checked(lib.bpf_link_create(prog, index, BPF_XDP, c.byref(opts)))
        try:
            checked(lib.bpf_obj_pin(fd, bytes(pin)))
        finally:
            os.close(fd)
    finally:
        os.close(prog)


def rollback():
    for name in ("link0", "link1", "program", *MAPS):
        (ROOT / name).unlink(missing_ok=True)
    if ROOT.exists():
        ROOT.rmdir()


def pinned(kind, name):
    if kind == "link":
        # bpftool 7.7 can exit 255 after printing valid XDP link JSON.
        # Read the stable bpf_link_info prefix and XDP union directly.
        lib = c.CDLL("libbpf.so.1", use_errno=True)
        fd = checked(lib.bpf_obj_get(bytes(ROOT / name)))
        try:
            info = (c.c_uint32 * 6)()
            size = c.c_uint32(c.sizeof(info))
            checked(lib.bpf_obj_get_info_by_fd(fd, info, c.byref(size)))
            if info[0] != 6:  # BPF_LINK_TYPE_XDP
                raise ValueError("expected a pinned XDP link")
            return {"prog_id": info[2], "ifindex": info[4]}
        finally:
            os.close(fd)
    result = query("bpftool", "-j", kind, "show", "pinned", ROOT / name)
    if isinstance(result, list):
        (result,) = result
    return result


def verify(ports, before, state, seconds):
    prog = pinned("prog", "program")
    for i, port in enumerate(ports):
        info = pinned("link", f"link{i}")
        if info["prog_id"] != prog["id"] or info["ifindex"] != state["ports"][port]:
            raise RuntimeError(f"unexpected link on {port}")
    verify_maps(state)
    for _ in range(seconds):
        time.sleep(1)
        if health(ports) != before:
            raise RuntimeError("adjacency changed")
    if snapshot(ports) != state:
        raise RuntimeError("ring routes or addresses changed")


def attach(ports, seconds):
    state = snapshot(ports)
    before = health(ports)
    ROOT.mkdir(mode=0o700)
    try:
        run(
            "bpftool",
            "prog",
            "load",
            OBJ,
            ROOT / "program",
            "type",
            "xdp",
            "pinmaps",
            ROOT,
        )
        populate(state)
        for i, port in enumerate(ports):
            link(state["ports"][port], ROOT / f"link{i}")
        verify(ports, before, state, seconds)
    except BaseException:
        rollback()
        raise
    return state


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action", choices=["plan", "attach", "verify", "stats", "detach", "rollback"]
    )
    parser.add_argument("--ports", nargs=2, default=["sl0", "sl1"])
    parser.add_argument("--seconds", type=int, default=5)
    args = parser.parse_args()
    if args.seconds < 1:
        parser.error("seconds must be positive")
    ports = args.ports
    with open("/run/bd-usbc-wormhole.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if args.action in ("detach", "rollback"):
            rollback()
            return
        if args.action == "stats":
            print(run("bpftool", "-j", "map", "dump", "pinned", ROOT / "counts"))
            return
        if args.action == "attach":
            state = attach(ports, args.seconds)
        else:
            state = snapshot(ports)
            if args.action == "verify":
                verify(ports, health(ports), state, args.seconds)
        print(json.dumps(state, indent=2))


if __name__ == "__main__":
    main()
