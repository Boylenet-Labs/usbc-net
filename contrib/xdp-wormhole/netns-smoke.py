#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Privileged, disposable kernel integration test. Always create a new netns."""

import ctypes
import importlib.util
import socket
import struct
import tempfile
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "ctl", Path(__file__).with_name("xdp-wormhole-ctl.py")
)
ctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ctl)


def main():
    libc = ctypes.CDLL(None, use_errno=True)
    ctl.checked(libc.unshare(0x40000000))  # CLONE_NEWNET
    ports = ["k2a", "k2b"]
    for i, port in enumerate(ports):
        ctl.run("ip", "link", "add", port, "type", "veth", "peer", "name", port + "p")
        for name in [port, port + "p"]:
            ctl.run("ip", "link", "set", name, "up")
        ctl.run("ip", "addr", "add", f"192.0.{i}.1/24", "dev", port)
    ctl.run("ethtool", "-K", "k2bp", "gro", "on")
    Path("/proc/sys/net/ipv4/ip_forward").write_text("1")
    ctl.run("ip", "route", "add", "192.0.2.17/32", "via", "198.51.100.2", "dev", "k2b")
    indices = {p: socket.if_nametoindex(p) for p in ports}
    state = {
        "ports": indices,
        "local": ["192.0.0.1", "198.51.100.1"],
        "routes": {"192.0.2.17": [indices["k2b"]]},
    }
    ctl.ROOT = Path(tempfile.mkdtemp(prefix="k2_", dir="/sys/fs/bpf"))
    try:
        ctl.run(
            "bpftool",
            "prog",
            "load",
            ctl.OBJ,
            ctl.ROOT / "program",
            "type",
            "xdp",
            "pinmaps",
            ctl.ROOT,
        )
        ctl.populate(state)
        ctl.verify_maps(state)
        for i, port in enumerate(ports):
            ctl.link(indices[port], ctl.ROOT / f"link{i}")
            info = ctl.pinned("link", f"link{i}")
            assert (
                info["ifindex"] == indices[port]
                and info["prog_id"] == ctl.pinned("prog", "program")["id"]
            )
        with (
            socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x800)) as rx,
            socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as tx,
        ):
            rx.bind(("k2bp", 0))
            rx.settimeout(2)
            tx.bind(("k2ap", 0))
            tx.send(packet(64))
            assert rx.recv(2048) == packet(63)
        print("PASS kernel load, map readback, native pinned links and veth transit")
    finally:
        ctl.rollback()
    for port in ports:
        assert "xdp" not in ctl.query("ip", "-j", "link", "show", port)[0]
    print("PASS rollback")


def packet(ttl):
    header = struct.pack(
        "!BBHHHBBHII", 0x45, 0, 60, 0, 0, ttl, 17, 0, 0xC0000002, 0x0AFFFF11
    )
    total = sum(struct.unpack("!10H", header))
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    return (
        bytes(12)
        + b"\x08\x00"
        + header[:10]
        + struct.pack("!H", 65535 - total)
        + header[12:]
        + struct.pack("!HHHH", 5555, 5556, 40, 0)
        + bytes(32)
    )


if __name__ == "__main__":
    main()
