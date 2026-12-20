# SPDX-License-Identifier: GPL-2.0-only
import ctypes
import importlib.util
import struct
import subprocess
from pathlib import Path

import pytest

HERE = Path(__file__).parent
spec = importlib.util.spec_from_file_location("ctl", HERE / "xdp-wormhole-ctl.py")
ctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ctl)


@pytest.fixture(scope="module")
def packet(tmp_path_factory):
    lib = tmp_path_factory.mktemp("wormhole") / "packet.so"
    subprocess.run(
        ["clang", "-shared", "-O2", "-fPIC", HERE / "harness.c", "-o", lib], check=True
    )
    fn = ctypes.CDLL(str(lib)).packet
    fn.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int]

    def run(data, scenario=0):
        buf = ctypes.create_string_buffer(data, len(data))
        return fn(buf, len(data), scenario), buf.raw

    return run


def checksum(header):
    total = sum(struct.unpack("!10H", header))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return total ^ 65535


def frame(
    ttl=64, proto=17, src=1025, dst=1234, address=0x0AFFFF11, frag=0, ident=0, ihl=5
):
    ip = struct.pack(
        "!BBHHHBBHII", 64 + ihl, 0, 40, ident, frag, ttl, proto, 0, 0x0AFFFF01, address
    )
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return bytes(12) + b"\x08\x00" + ip + struct.pack("!HH", src, dst) + bytes(16)


def test_rfc1624(packet):
    for ttl in range(2, 256):
        for ident in (0, 1, 255, 65535, ttl * 257):
            assert packet(frame(ttl, ident=ident)) == (4, frame(ttl - 1, ident=ident))
    # RFC 1624 positive zero boundary
    ident = checksum(frame(1)[14:24] + bytes(2) + frame(1)[26:34])
    assert frame(1, ident=ident)[24:26] == bytes(2)
    assert packet(frame(2, ident=ident)) == (4, frame(1, ident=ident))


@pytest.mark.parametrize(
    "data",
    [
        frame(ttl=0),
        frame(ttl=1),
        frame(proto=89),
        frame(proto=6, src=22),
        frame(proto=6, dst=22),
        frame(address=0x0AFF140A),
        frame(address=0xE0000005),
        frame(frag=1),
        frame(frag=8192),
        frame(ihl=6),
        frame()[:-1],
        frame() + b"x",
        bytes(12) + b"\x86\xdd" + frame()[14:],
        frame()[:24] + bytes(2) + frame()[26:],
        *[
            frame(**{side: port})
            for side in ("src", "dst")
            for port in (3784, 3785, 4784, 6784)
        ],
    ],
)
def test_bypass_unchanged(packet, data):
    assert packet(data) == (2, data)


def test_short_and_route_fallback(packet):
    data = frame()
    for i in range(len(data)):
        assert packet(data[:i]) == (2, data[:i])
    for mode in range(1, 7):
        assert packet(data, mode) == (2, data)


def test_live_ecmp_and_sparse_loopbacks():
    ports = ["sl0", "sl1"]
    links = [
        {
            "ifname": p,
            "ifindex": i + 7,
            "flags": ["LOWER_UP"],
            "addr_info": [{"local": f"198.51.100.{i}"}],
        }
        for i, p in enumerate(ports)
    ]
    links.append({"ifname": "lo", "addr_info": [{"local": "192.0.2.1"}]})
    rows = [
        {"dst": f"192.0.2.{i}", "protocol": "ospf", "dev": "sl0"}
        for i in (2, 3, 4, 5, 6, 15, 17)
    ]
    rows[-1]["nexthops"] = [{"dev": p} for p in ports]
    state = ctl.plan(links, rows, ports)
    assert state["routes"]["192.0.2.17"] == [7, 8]
    assert "192.0.2.1" not in state["routes"]
    assert "198.51.100.0" in state["local"]
    rows[0]["dev"] = "eth0"
    with pytest.raises(ValueError):
        ctl.plan(links, rows, ports)


def test_peer_loss(monkeypatch):
    peers = [{"peer": str(i), "status": "up"} for i in range(2)]
    neighbors = {
        str(i): [
            {"ifaceName": f"sl{i}:addr", "ifaceAddress": str(i), "nbrState": "Full/-"}
        ]
        for i in range(2)
    }
    monkeypatch.setattr(
        ctl,
        "query",
        lambda *args: peers if "bfd" in args[-1] else {"neighbors": neighbors},
    )
    assert len(ctl.health(["sl0", "sl1"])) == 2
    peers[0]["status"] = "down"
    with pytest.raises(RuntimeError):
        ctl.health(["sl0", "sl1"])


def test_partial_rollback(monkeypatch, tmp_path):
    root = tmp_path / "pins"
    monkeypatch.setattr(ctl, "ROOT", root)
    monkeypatch.setattr(ctl, "snapshot", lambda p: {"ports": {"sl0": 7, "sl1": 8}})
    monkeypatch.setattr(ctl, "health", lambda p: {})
    monkeypatch.setattr(ctl, "run", lambda *args: (root / "program").touch())
    monkeypatch.setattr(ctl, "populate", lambda state: (root / "routes").touch())

    def attach(index, pin):
        if index == 8:
            raise RuntimeError("occupied")
        pin.touch()

    monkeypatch.setattr(ctl, "link", attach)
    with pytest.raises(RuntimeError, match="occupied"):
        ctl.attach(["sl0", "sl1"], 1)
    assert not root.exists()
    root.mkdir()
    (root / "program").touch()
    with pytest.raises(FileExistsError):
        ctl.attach(["sl0", "sl1"], 1)
    assert (root / "program").exists()
