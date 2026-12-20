# SPDX-License-Identifier: GPL-2.0-only
"""USB-C Phase 4 TX-prep micro-benchmark suite + kernel RFC.

The C benchmark is compiled with -O2 -Wall -Wextra -Werror (native and
portable builds) and run; every CRC32C implementation it exposes is checked
against the "123456789" -> 0xe3069283 vector and a pure-Python CRC32C over
odd lengths and offsets. A build with the polynomial swapped is the negative
control: its self-test must fail. The runner's JSON schema gate is checked
on a real quick run and on broken documents, the budget math on a fixed
document, and both Python files are ruff-clean under pyproject.toml.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import os
import random
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
BENCH_DIR = REPO_ROOT / "benchmarks" / "micro"
SOURCE = BENCH_DIR / "crc32c_ring_bench.c"
RUNNER = BENCH_DIR / "phase4_bench.py"
RFC = REPO_ROOT / "docs" / "benchmarks.md"
GCC = shutil.which("gcc") or shutil.which("cc")
CFLAGS = ["-O2", "-Wall", "-Wextra", "-Werror", "-std=gnu11", "-pthread"]
CHECK = 0xE3069283

needs_cc = pytest.mark.skipif(GCC is None, reason="no C compiler on PATH")


def _load_runner():
    spec = importlib.util.spec_from_file_location("bd_phase4_bench", RUNNER)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


runner = _load_runner()


def _crc32c_table() -> list[int]:
    tab = []
    for n in range(256):
        c = n
        for _ in range(8):
            c = (c >> 1) ^ 0x82F63B78 if c & 1 else c >> 1
        tab.append(c)
    return tab


_TAB = _crc32c_table()


def crc32c_py(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for b in data:
        crc = (crc >> 8) ^ _TAB[(crc ^ b) & 0xFF]
    return crc ^ 0xFFFFFFFF


def _compile(out: Path, *defines: str) -> subprocess.CompletedProcess:
    cmd = [GCC, *CFLAGS, *(f"-D{d}" for d in defines), str(SOURCE), "-o", str(out)]
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


@pytest.fixture(scope="module")
def binaries(tmp_path_factory) -> dict[str, Path]:
    if GCC is None:
        pytest.skip("no C compiler on PATH")
    d = tmp_path_factory.mktemp("phase4")
    out = {}
    for name, defines in (
        ("native", ()),
        ("portable", ("BD_FORCE_PORTABLE",)),
        ("mutant", ("BD_SELFTEST_MUTANT",)),
    ):
        r = _compile(d / name, *defines)
        assert r.returncode == 0, f"{name} build failed under -Werror:\n{r.stderr}"
        assert r.stderr.strip() == "", f"{name} build emitted diagnostics:\n{r.stderr}"
        out[name] = d / name
    return out


@pytest.fixture(scope="module")
def quick_report(binaries) -> dict:
    return runner.run_bench(binaries["native"], quick=True, timeout=300)


def test_python_reference_crc32c_vector():
    assert crc32c_py(b"123456789") == CHECK
    assert crc32c_py(b"") == 0


@needs_cc
@pytest.mark.parametrize("variant", ["native", "portable"])
def test_selftest_vector_passes(binaries, variant):
    r = subprocess.run(
        [str(binaries[variant]), "--selftest"],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert r.returncode == 0, r.stderr
    st = json.loads(r.stdout)["selftest"]
    assert st["pass"] is True
    assert int(st["crc32c_check_123456789"], 16) == CHECK
    assert st["cross_checks"] > 0
    if variant == "portable":
        assert st["hw_crc"] is False and st["pclmul"] is False


@needs_cc
def test_mutant_polynomial_selftest_fails(binaries):
    """Negative control: the self-test can say NO."""
    r = subprocess.run(
        [str(binaries["mutant"]), "--selftest"],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert r.returncode == 3
    st = json.loads(r.stdout)["selftest"]
    assert st["pass"] is False
    assert int(st["crc32c_check_123456789"], 16) != CHECK
    # The runner's schema gate rejects an otherwise valid document carrying it.
    doc = copy.deepcopy(FIXED)
    doc["selftest"].update(st, ring_order_ok=True)
    errs = runner.validate_bench_json(doc)
    assert any("0xe3069283" in e for e in errs), errs
    assert "selftest did not pass" in errs


@needs_cc
@pytest.mark.parametrize("variant", ["native", "portable"])
def test_every_impl_matches_python_crc32c(binaries, variant, tmp_path):
    rnd = random.Random(3830)
    lens = [
        0,
        1,
        7,
        8,
        9,
        23,
        24,
        25,
        1023,
        1024,
        1025,
        3071,
        4096,
        9000,
        65536,
        65536 + 13,
    ]
    impls_seen = set()
    for n in lens:
        data = bytes(rnd.getrandbits(8) for _ in range(n))
        if n == 9:
            data = b"123456789"
        f = tmp_path / f"in-{n}.bin"
        f.write_bytes(data)
        r = subprocess.run(
            [str(binaries[variant]), "--crc-file", str(f)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert r.returncode == 0, r.stderr
        out = json.loads(r.stdout)
        assert out["len"] == n
        want = crc32c_py(data)
        for impl in ("sw_slice8", "hw_sse42_1way", "hw_sse42_3way_pclmul"):
            if out[impl] is None:
                continue
            impls_seen.add(impl)
            assert int(out[impl], 16) == want, f"{impl} len {n}"
    assert "sw_slice8" in impls_seen
    if variant == "native" and runner.host_info()["machine"] == "x86_64":
        cpuinfo = Path("/proc/cpuinfo").read_text(errors="replace")
        if " sse4_2" in cpuinfo and " pclmulqdq" in cpuinfo:
            assert {"hw_sse42_1way", "hw_sse42_3way_pclmul"} <= impls_seen


@needs_cc
def test_quick_run_matches_schema(quick_report):
    assert runner.validate_bench_json(quick_report) == []
    assert quick_report["params"]["quick"] is True
    assert quick_report["params"]["superframe_bytes"] == 65536
    assert quick_report["selftest"]["ring_order_ok"] is True
    for mode in runner.PIPELINE_MODES:
        assert quick_report["pipeline"][mode]["gbit_per_s"] > 0


@needs_cc
def test_runner_main_writes_reports(tmp_path):
    rc = runner.main(["--quick", "--out-dir", str(tmp_path)])
    assert rc == 0
    report = json.loads((tmp_path / "phase4-bench.json").read_text())
    assert report["schema"] == runner.REPORT_SCHEMA_ID
    assert runner.validate_bench_json(report["bench"]) == []
    md = (tmp_path / "phase4-bench.md").read_text()
    assert "CRC32C bottleneck" in md and "9.4 Gbit/s" in md
    # --from-json round trip renders the same verdicts
    bench_json = tmp_path / "bench-only.json"
    bench_json.write_text(json.dumps(report["bench"]))
    out2 = tmp_path / "again"
    assert (
        runner.main(
            [
                "--from-json",
                str(bench_json),
                "--out-dir",
                str(out2),
                "--host-label",
                "Intel(R) Core(TM) Ultra 9 285K",
            ]
        )
        == 0
    )
    again = json.loads((out2 / "phase4-bench.json").read_text())
    assert again["host"]["arrow_lake"] is True
    assert again["budget"] == report["budget"]


FIXED = {
    "schema": "bd-usbc-phase4-bench/v1",
    "build": {"x86_intrinsics": True, "hw_crc": True, "pclmul": True},
    "params": {
        "quick": False,
        "superframe_bytes": 65536,
        "subframe_bytes": 4096,
        "subframes_per_superframe": 16,
        "v5_hdr_bytes": 16,
        "ops_ring_slots": 1024,
        "pipe_ring_slots": 64,
        "ring_ops": 1000,
        "pipeline_superframes": 100,
        "working_set_bytes": 1 << 26,
        "cpus": [-1, -1],
    },
    "selftest": {
        "crc32c_check_123456789": "0xe3069283",
        "pass": True,
        "cross_checks": 10,
        "ring_order_ok": True,
    },
    "crc32c_gb_per_s": {
        "sw_slice8": 1.175,
        "hw_sse42_1way": 5.875,
        "hw_sse42_3way_pclmul": 23.5,
        "best_impl": "hw_sse42_3way_pclmul",
        "best_working_set": 11.75,
    },
    "ring": {
        "locked_spin_1t_ns_per_pair": 20.0,
        "lockless_spsc_1t_ns_per_pair": 3.0,
        "locked_spin_2t_mops": 2.0,
        "lockless_spsc_2t_mops": 40.0,
        "locked_spin_2t_consumer_spins_per_op": 3.0,
    },
    "prep": {
        "memcpy_ns_per_superframe": 10000.0,
        "sg_ns_per_superframe": 100.0,
        "memcpy_gb_per_s": 6.5536,
    },
    "pipeline": {
        "locked_copy_in_cs": {
            "superframes_per_s": 9.0e4,
            "gbit_per_s": 47.0,
            "consumer_spins_per_op": 500.0,
        },
        "lockless_copy": {
            "superframes_per_s": 1.0e5,
            "gbit_per_s": 50.0,
            "consumer_spins_per_op": 0.0,
        },
        "lockless_sg": {
            "superframes_per_s": 5.0e6,
            "gbit_per_s": 2500.0,
            "consumer_spins_per_op": 0.0,
        },
        "lockless_sg_crc32c": {
            "superframes_per_s": 8.0e4,
            "gbit_per_s": 40.0,
            "consumer_spins_per_op": 0.0,
        },
    },
}


def test_fixed_document_is_valid():
    assert runner.validate_bench_json(FIXED) == []


def test_budget_math_on_fixed_document():
    b = runner.budget(FIXED)
    wire = 9.4e9 / 8
    share = b["core_share_at_wire"]
    assert b["superframes_per_s_at_wire"] == pytest.approx(wire / 65536)
    assert share["crc32c_best_hot"] == pytest.approx(0.05)
    assert share["crc32c_sw_slice8"] == pytest.approx(1.0)
    assert share["memcpy_bounce"] == pytest.approx(10000e-9 * wire / 65536)
    # ring handoffs are 2-thread pipeline capacity, never a one-core share
    util = b["pipeline_capacity_utilization_at_wire"]
    assert util["locked_ring_mtu1500"] == pytest.approx(wire / 1500 / 2.0e6)
    assert util["lockless_ring_mtu9000"] == pytest.approx(wire / 9000 / 40.0e6)
    assert not any("ring" in k for k in share)
    assert not any("ring" in k for k in b["ranked"])
    v = b["verdicts"]
    assert v["crc32c_is_bottleneck"] is False
    assert v["lockless_vs_locked_ring_x"] == pytest.approx(20.0)
    assert v["copy_vs_sg_prep_x"] == pytest.approx(100.0)
    assert v["pipeline_locked_vs_lockless_copy_loss"] == pytest.approx(0.06)
    assert v["bottleneck_candidates"] == ["crc32c_sw_slice8"]
    assert v["ring_capacity_candidates"] == []
    assert b["ranked"][0] == "crc32c_sw_slice8"
    # positive control: a slow best CRC is reported as the bottleneck
    slow = copy.deepcopy(FIXED)
    slow["crc32c_gb_per_s"]["hw_sse42_3way_pclmul"] = 1.0
    assert runner.budget(slow)["verdicts"]["crc32c_is_bottleneck"] is True
    md = runner.render_markdown(
        runner.make_report(
            FIXED,
            {
                "hostname": "t",
                "cpu_model": "x",
                "arrow_lake": False,
                "logical_cpus": 1,
                "virtualization": "none",
                "machine": "x86_64",
            },
        )
    )
    assert "CRC32C bottleneck: **NO**" in md
    assert "2-thread pipeline capacity utilization (%)" in md


@pytest.mark.parametrize(
    "mutate, needle",
    [
        (lambda d: d.pop("ring"), "missing section ring"),
        (lambda d: d.__setitem__("schema", "v0"), "schema"),
        (
            lambda d: d["selftest"].__setitem__("crc32c_check_123456789", "0xcbf43926"),
            "0xe3069283",
        ),
        (
            lambda d: d["selftest"].__setitem__("ring_order_ok", False),
            "selftest did not pass",
        ),
        (
            lambda d: d["prep"].__setitem__("memcpy_ns_per_superframe", "fast"),
            "type str",
        ),
        (lambda d: d["ring"].__setitem__("lockless_spsc_2t_mops", True), "type bool"),
        (lambda d: d["ring"].__setitem__("locked_spin_2t_mops", -1.0), "negative"),
        (lambda d: d["ring"].__setitem__("locked_spin_2t_mops", 0.0), "must be > 0"),
        (
            lambda d: d["crc32c_gb_per_s"].__setitem__("hw_sse42_3way_pclmul", None),
            "best_impl has no measurement",
        ),
        (lambda d: d["pipeline"].pop("lockless_sg"), "pipeline.lockless_sg missing"),
        (lambda d: d["params"].pop("cpus"), "params.cpus missing"),
        (
            lambda d: d["params"].__setitem__("superframe_bytes", 0),
            "params.superframe_bytes must be > 0",
        ),
        (
            lambda d: d["params"].__setitem__("subframe_bytes", 0),
            "params.subframe_bytes must be > 0",
        ),
        (
            lambda d: d["params"].__setitem__("superframe_bytes", -65536),
            "params.superframe_bytes negative",
        ),
        (
            lambda d: d["crc32c_gb_per_s"].__setitem__("best_working_set", 0.0),
            "best_working_set must be > 0",
        ),
        (
            lambda d: d["crc32c_gb_per_s"].__setitem__("hw_sse42_3way_pclmul", 0.0),
            "hw_sse42_3way_pclmul must be > 0",
        ),
        (
            lambda d: d["ring"].__setitem__("lockless_spsc_2t_mops", float("nan")),
            "lockless_spsc_2t_mops not finite",
        ),
        (
            lambda d: d["prep"].__setitem__("sg_ns_per_superframe", float("inf")),
            "sg_ns_per_superframe not finite",
        ),
        (
            lambda d: d["pipeline"]["lockless_copy"].__setitem__("gbit_per_s", -1.0),
            "pipeline.lockless_copy.gbit_per_s negative",
        ),
        (
            lambda d: d["pipeline"]["lockless_sg"].__setitem__(
                "superframes_per_s", float("nan")
            ),
            "pipeline.lockless_sg.superframes_per_s not finite",
        ),
        (
            lambda d: d["prep"].__setitem__("sg_ns_per_superframe", 0.0),
            "prep.sg_ns_per_superframe must be > 0",
        ),
        (
            lambda d: d["pipeline"]["lockless_copy"].__setitem__("gbit_per_s", 0.0),
            "pipeline.lockless_copy.gbit_per_s must be > 0",
        ),
        (
            lambda d: d["pipeline"]["lockless_sg_crc32c"].__setitem__("gbit_per_s", 0),
            "pipeline.lockless_sg_crc32c.gbit_per_s must be > 0",
        ),
    ],
)
def test_schema_gate_rejects_broken_documents(mutate, needle):
    doc = copy.deepcopy(FIXED)
    mutate(doc)
    errs = runner.validate_bench_json(doc)
    assert errs, "schema gate accepted a broken document"
    assert any(needle in e for e in errs), errs


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d["params"].__setitem__("superframe_bytes", 0),
        lambda d: d["ring"].__setitem__("locked_spin_2t_mops", float("inf")),
        lambda d: d["pipeline"]["lockless_copy"].__setitem__("gbit_per_s", float("nan")),
        lambda d: d["prep"].__setitem__("sg_ns_per_superframe", 0.0),
        lambda d: d["pipeline"]["lockless_copy"].__setitem__("gbit_per_s", 0.0),
    ],
)
def test_main_exits_2_on_bad_denominator(tmp_path, mutate, capsys):
    """superframe_bytes=0 used to reach budget() and raise ZeroDivisionError."""
    doc = copy.deepcopy(FIXED)
    mutate(doc)
    src = tmp_path / "bad.json"
    src.write_text(json.dumps(doc))  # json emits NaN/Infinity; json.loads reads them
    rc = runner.main(["--from-json", str(src), "--out-dir", str(tmp_path / "out")])
    assert rc == 2
    assert "SCHEMA-FAIL" in capsys.readouterr().err
    assert not (tmp_path / "out" / "phase4-bench.json").exists()
    # positive control: the unmutated document renders with rc 0
    good = tmp_path / "good.json"
    good.write_text(json.dumps(FIXED))
    assert runner.main(["--from-json", str(good), "--out-dir", str(tmp_path / "ok")]) == 0


def _inet_csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


def _udp4_packet(payload: bytes, *, corrupt_l4: bool) -> bytes:
    src, dst = bytes([10, 0, 70, 1]), bytes([10, 0, 70, 2])
    ulen = 8 + len(payload)
    udp = struct.pack("!HHHH", 40000, 5201, ulen, 0) + payload
    pseudo = src + dst + struct.pack("!BBH", 0, 17, ulen)
    csum = 0xFFFF - _inet_csum(pseudo + udp) or 0xFFFF
    if corrupt_l4:
        csum ^= 0x0101  # wrong before the sender ever hashed it
    udp = udp[:6] + struct.pack("!H", csum) + udp[8:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + ulen, 1, 0, 64, 17, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", 0xFFFF - _inet_csum(ip)) + ip[12:]
    return ip + udp


def _udp4_l4_ok(pkt: bytes) -> bool:
    ihl = (pkt[0] & 0xF) * 4
    udp = pkt[ihl:]
    pseudo = pkt[12:20] + struct.pack("!BBH", 0, 17, len(udp))
    return _inet_csum(pseudo + udp) == 0xFFFF


def _v5_superframe(pkts: list[tuple[bytes, int]], seq: int = 7) -> bytes:
    body = b"".join(struct.pack("!HH", len(p), fl) + p for p, fl in pkts)
    hdr = b"\x55\x44" + struct.pack("!BBII", len(pkts), 0x01, len(body), seq)
    return hdr + struct.pack("!I", crc32c_py(hdr + body)) + body


def _v5_rx(frame: bytes) -> list[tuple[bytes, str]]:
    """Parse a v5 superframe the way the RFC P4 receiver does."""
    nsub, total = frame[2], struct.unpack("!I", frame[4:8])[0]
    body = frame[16 : 16 + total]
    crc_ok = struct.unpack("!I", frame[12:16])[0] == crc32c_py(frame[:12] + body)
    out, off = [], 0
    for _ in range(nsub):
        ln, fl = struct.unpack("!HH", body[off : off + 4])
        out.append((body[off + 4 : off + 4 + ln], runner.v5_rx_ip_summed(crc_ok, fl)))
        off += 4 + ln
    return out


def test_p4_valid_crc_never_vouches_for_invalid_l4_checksum():
    """Codex R1 P1: CRC32C proves link integrity only, not L4 validity."""
    bad = _udp4_packet(b"phase4" * 50, corrupt_l4=True)
    good = _udp4_packet(b"phase4" * 50, corrupt_l4=False)
    assert not _udp4_l4_ok(bad) and _udp4_l4_ok(good)  # the fixtures are what they claim
    frame = _v5_superframe([(bad, 0), (good, runner.V5_SF_L4_CSUM_VERIFIED)])
    (pkt0, summed0), (pkt1, summed1) = _v5_rx(frame)
    # superframe CRC is valid, and the corrupt-L4 packet crossed byte-for-byte
    assert pkt0 == bad and pkt1 == good
    # bypass assumption rejected: valid CRC alone does not earn UNNECESSARY
    assert summed0 == "CHECKSUM_NONE"
    # positive control: explicit sender provenance does
    assert summed1 == "CHECKSUM_UNNECESSARY"
    # link damage still drops the whole superframe, provenance or not
    flipped = bytearray(frame)
    flipped[-1] ^= 0x01
    assert {s for _, s in _v5_rx(bytes(flipped))} == {"DROP"}
    # unknown sflags bits are rejected fail-closed
    assert runner.v5_rx_ip_summed(True, 0x0002) == "DROP"
    assert runner.v5_rx_ip_summed(True, 0x8001) == "DROP"
    assert runner.v5_rx_ip_summed(True, -1) == "DROP"
    assert runner.v5_rx_ip_summed(True, 0x10001) == "DROP"


def test_rfc_p4_forbids_crc_only_checksum_unnecessary():
    text = RFC.read_text()
    p4 = text[text.index("### P4") : text.index("### P5")]
    assert "MUST NOT" in p4 and "solely" in p4
    assert "L4_CSUM_VERIFIED" in p4 and "CHECKSUM_NONE" in p4
    assert "proves USB link integrity only" in p4
    # the R1 wording that granted UNNECESSARY on CRC alone is gone
    assert "mark every subframe skb `CHECKSUM_UNNECESSARY`" not in text
    p1 = text[text.index("### P1") : text.index("### P2")]
    assert "L698–775" in p1 and "xmit_more" in p1 and "tx_urbs" in p1
    assert "2-thread pipeline capacity utilization (%)" in text


def test_arrow_lake_detection():
    rx = runner.ARROW_LAKE_RE
    assert rx.search("Intel(R) Core(TM) Ultra 9 285K")
    assert rx.search("Intel(R) Core(TM) Ultra 7 255H")
    assert not rx.search("Intel(R) Core(TM) Ultra 7 258V")  # Lunar Lake
    assert not rx.search("Intel(R) Core(TM) Ultra 7 155H")  # Meteor Lake
    assert not rx.search("Intel(R) Xeon(R) Platinum 8164 CPU @ 2.00GHz")


def test_rfc_ranks_six_patches():
    text = RFC.read_text()
    for needle in (
        "P1",
        "P2",
        "P3",
        "P4",
        "P5",
        "P6",
        "urb->sg",
        "page_pool_fragment_page",
        "napi_gro_frags",
        "CHECKSUM_UNNECESSARY",
        "XDP",
        "siw",
        "dbc_mwait_budget_us=25",
        "256 KiB",
        "9.4 Gbit/s",
        "benchmarks/micro/",
    ):
        assert needle in text, needle
    order = [text.index(f"### P{i}") for i in range(1, 7)]
    assert order == sorted(order)


@pytest.mark.skipif(shutil.which("ruff") is None, reason="ruff not on PATH")
def test_ruff_clean():
    r = subprocess.run(
        [
            "ruff",
            "check",
            "--config",
            str(REPO_ROOT / "pyproject.toml"),
            str(RUNNER),
            __file__,
        ],
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
        check=False,
        env={
            **os.environ,
            "RUFF_CACHE_DIR": str(
                Path(os.environ.get("TMPDIR", "/tmp")) / "ruff-phase4_bench"
            ),
        },
    )
    assert r.returncode == 0, r.stdout + r.stderr
