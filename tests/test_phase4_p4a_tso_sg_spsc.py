# SPDX-License-Identifier: GPL-2.0-only
"""p4a: Phase 4 USB-C kernel sprint (target TSO truncation, CRC modes, SPSC, SG).

Every C harness compiles the REAL functions out of
driver/target/xhci-dbgnet.c (target) and
driver/host/usb_dbc_net.c (host) with userspace shims.

  * Fix #1 root cause: a target TSO superframe is an SG TD whose TRB
    boundaries fall mid-packet. A DbC that ends a packet at such a TRB
    boundary splits one TD into several USB transfers; the REAL host v5 RX
    path then counts exactly the live signature (rx_v5_short_trunc_drops +
    rx_superframe_errors, rx_v5_crc_err 0). dbc_net_plan_td() lays every TD
    out so no packet spans a TRB boundary: property-tested over a seeded
    corpus (byte-exact reconstruction, 64 KiB windows, alignment, bounds),
    and the same DbC model then delivers the superframe whole
  * v5_crc_mode full|hdr|off: per-frame version byte, receiver policy
    (never weaker than its own mode), TSO only under full; target, host and
    the Python reference agree on a corpus and a seeded fuzz
  * SPSC TX completion ring: capacity / wrap / order, a 2-thread stress run
    (plus ThreadSanitizer when available) and a capacity mutant as negative
    control; the host completion fast path, reap, stop/wake recheck
  * host tx_sg: one SG URB per TSO skb, valid CRC32C superframe on the
    wire, frame order behind a staged superframe, skb ownership, fallbacks
  * wiring: params and defaults, TSO gating, one CRC per superframe,
    ethtool, urb_size alignment, the p0-integrity TD invariants emit keeps
"""

from __future__ import annotations

import random
import re
import shutil
import struct
import subprocess
from pathlib import Path

import _usbc_harness as fx
import pytest
import test_phase3_v5_superframe_gso as p3

REPO_ROOT = Path(__file__).resolve().parents[1]
DBGNET_C = REPO_ROOT / "driver" / "target" / "xhci-dbgnet.c"
DBGNET_H = REPO_ROOT / "driver" / "target" / "xhci-dbgnet.h"
HOST_C = REPO_ROOT / "driver" / "host" / "usb_dbc_net.c"
GCC = fx.GCC
PKT = 1024
WIN = 1 << 16
BOUNCE_DMA = 0x7F000000
EAGAIN, EBUSY, ENODEV, E2BIG, EINVAL = 11, 16, 19, 7, 22

# the phase3 v5 harness binaries (real target + host v5 RX/codec paths)
bins = p3.bins


def _tsrc() -> str:
    return DBGNET_C.read_text(encoding="utf-8")


def _hsrc() -> str:
    return HOST_C.read_text(encoding="utf-8")


def _cc(work: Path, name: str, text: str, *extra: str) -> Path:
    if not GCC:
        pytest.skip("no C compiler available for the userspace driver harness")
    return fx._cc(work, name, text, *extra)


def _run(exe: Path, *args: str, stdin: str = "", timeout: int = 300) -> list[str]:
    r = subprocess.run(
        [str(exe), *args],
        input=stdin,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )
    assert r.returncode == 0, (r.returncode, r.stdout[-2000:], r.stderr[-2000:])
    return r.stdout.splitlines()


# ==========================================================================
# 1. Fix #1: packet-aligned TD planner (target)
# ==========================================================================

PLAN_SHIM = r"""
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;
typedef u64 dma_addr_t;
#define U32_MAX 0xffffffffU
#define TRB_MAX_BUFF_SIZE (1U << 16)
#define DBC_MAX_PACKET 1024
#define min_t(t, a, b) ((t)(a) < (t)(b) ? (t)(a) : (t)(b))
"""

PLAN_MAIN = r"""
static char line[1 << 16];
static int rd_maps(char **pp, unsigned int nr, dma_addr_t *md, u32 *ml)
{
	for (unsigned int i = 0; i < nr; i++) {
		unsigned long long d; unsigned int l; int n = 0;
		if (sscanf(*pp, "%llu %u %n", &d, &l, &n) != 2) return -1;
		*pp += n; md[i] = d; ml[i] = l;
	}
	return 0;
}
int main(void)
{
	while (fgets(line, sizeof(line), stdin)) {
		dma_addr_t md[64], td[160]; u32 ml[64], tl[160];
		struct dbc_net_td_bounce b[160];
		char *p = line + 2; int n = 0;
		if (line[0] == 'p') {
			unsigned long long bd; unsigned int maxtd, cap, maxb, nr, nb = 0;
			if (sscanf(p, "%llu %u %u %u %u %n", &bd, &maxtd, &cap, &maxb, &nr, &n) != 5) return 2;
			p += n;
			if (rd_maps(&p, nr, md, ml)) return 2;
			int r = dbc_net_plan_td(md, ml, nr, bd, cap, td, tl, maxtd, b, maxb, &nb);
			printf("R %d %u", r, r > 0 ? nb : 0U);
			for (int i = 0; i < r; i++) printf(" T%llu:%u", (unsigned long long)td[i], tl[i]);
			for (unsigned int i = 0; r > 0 && i < nb; i++) printf(" B%u:%u:%u", b[i].src_off, b[i].dst_off, b[i].len);
			printf("\n");
		} else if (line[0] == 'u') {
			unsigned int nr;
			if (sscanf(p, "%u %n", &nr, &n) != 1) return 2;
			p += n;
			if (rd_maps(&p, nr, md, ml)) return 2;
			printf("U %u\n", dbc_net_td_unaligned_ends(md, ml, nr));
		}
	}
	return 0;
}
"""


@pytest.fixture(scope="module")
def planner(tmp_path_factory: pytest.TempPathFactory) -> Path:
    work = tmp_path_factory.mktemp("p4a_plan")
    h = DBGNET_H.read_text(encoding="utf-8")
    t = _tsrc()
    text = (
        PLAN_SHIM
        + fx._extract_struct(h, "dbc_net_td_bounce")
        + "\n"
        + fx._extract_c_func(t, "dbc_net_plan_td")
        + fx._extract_c_func(t, "dbc_net_td_unaligned_ends")
        + PLAN_MAIN
    )
    return _cc(work, "plan", text)


Maps = list[tuple[int, int]]


def _maps_arg(maps: Maps) -> str:
    return " ".join(f"{d} {ln}" for d, ln in maps)


def _plan(
    exe: Path,
    maps: Maps,
    *,
    bounce: int = BOUNCE_DMA,
    max_td: int = 42,
    cap: int = 65536,
    max_b: int = 43,
) -> tuple[int, list[tuple[int, int]], list[tuple[int, int, int]]]:
    out = _run(
        exe, stdin=f"p {bounce} {max_td} {cap} {max_b} {len(maps)} {_maps_arg(maps)}\n"
    )
    parts = out[0].split()
    r = int(parts[1])
    tds = [tuple(int(x) for x in p[1:].split(":")) for p in parts[3:] if p[0] == "T"]
    bops = [tuple(int(x) for x in p[1:].split(":")) for p in parts[3:] if p[0] == "B"]
    return r, tds, bops  # type: ignore[return-value]


def _plans(exe: Path, layouts: list[Maps]) -> list[tuple[int, list, list]]:
    stdin = "".join(
        f"p {BOUNCE_DMA} 42 65536 43 {len(m)} {_maps_arg(m)}\n" for m in layouts
    )
    res = []
    for ln in _run(exe, stdin=stdin):
        parts = ln.split()
        tds = [
            tuple(int(x) for x in p[1:].split(":")) for p in parts[3:] if p[0] == "T"
        ]
        bops = [
            tuple(int(x) for x in p[1:].split(":")) for p in parts[3:] if p[0] == "B"
        ]
        res.append((int(parts[1]), tds, bops))
    return res


def _legacy_trbs(maps: Maps) -> list[int]:
    """Pre-P4A emit: one TRB run per DMA map, split only at 64 KiB windows."""
    out = []
    for d, ln in maps:
        rem = ln
        while rem:
            part = min(rem, WIN - (d & (WIN - 1)))
            out.append(part)
            d += part
            rem -= part
    return out


def _unaligned(lens: list[int]) -> int:
    cum, total, bad = 0, sum(lens), 0
    for ln in lens:
        cum += ln
        if cum < total and cum % PKT:
            bad += 1
    return bad


def _reconstruct(
    maps: Maps,
    stream: bytes,
    tds: list[tuple[int, int]],
    bops: list[tuple[int, int, int]],
) -> bytes:
    """Bytes the DbC reads for the planned TRBs: maps hold the stream, bounce holds copies."""
    regions = []
    off = 0
    for d, ln in maps:
        regions.append((d, stream[off : off + ln]))
        off += ln
    bounce = bytearray(65536)
    for src, dst, ln in bops:
        bounce[dst : dst + ln] = stream[src : src + ln]
    regions.append((BOUNCE_DMA, bytes(bounce)))
    out = b""
    for d, ln in tds:
        for base, data in regions:
            if base <= d and d + ln <= base + len(data):
                out += data[d - base : d - base + ln]
                break
        else:
            raise AssertionError(
                f"TRB {d:#x}+{ln} outside every map and the bounce buffer"
            )
    return out


def _check_plan(maps: Maps, r: int, tds: list, bops: list, max_td: int = 42) -> None:
    total = sum(ln for _d, ln in maps)
    assert 0 < r == len(tds) <= max_td
    assert sum(ln for _d, ln in tds) == total
    cum = 0
    for i, (d, ln) in enumerate(tds):
        assert ln > 0
        assert d >> 16 == (d + ln - 1) >> 16, "TRB crosses a 64 KiB window"
        cum += ln
        if i < len(tds) - 1:
            assert cum % PKT == 0, "interior TRB ends mid-packet"
    for src, dst, ln in bops:
        assert dst % PKT == 0 and dst + ln <= 65536 and src % PKT == 0
    stream = random.Random(total).randbytes(total)
    assert _reconstruct(maps, stream, tds, bops) == stream


def _tso_layout(head: int, frags: list[int], *, seed: int = 0) -> Maps:
    """A TSO SG TD: [28 B wire hdrs + IP/TCP head] + page frags, arbitrary offsets."""
    rnd = random.Random(seed)
    maps = [(0x10000000 + rnd.randrange(0, 4096, 64), head)]
    for i, ln in enumerate(frags):
        maps.append((0x20000000 + i * 0x100000 + rnd.randrange(0, 0x20000), ln))
    return maps


def test_legacy_tso_td_has_mid_packet_trb_boundaries_positive_control(
    planner: Path,
) -> None:
    """Rule 7: the hazard detector says YES on the pre-P4A TSO layout, NO on a linear TD."""
    tso = _tso_layout(28 + 52, [32768, 30000, 1500], seed=1)
    legacy = _legacy_trbs(tso)
    assert _unaligned(legacy) >= 3
    out = _run(planner, stdin=f"u {len(tso)} {_maps_arg(tso)}\n")
    assert out == [f"U {_unaligned(legacy)}"]
    # copy-path / aggregated / host TDs: one linear 64 KiB-aligned TRB
    for lin in ([(0x40000000, 65536)], [(0x40000000, 1500)], [(0x40010000, 63488)]):
        assert _run(planner, stdin=f"u 1 {_maps_arg(lin)}\n") == ["U 0"]


def test_planner_tso_layout_is_packet_aligned_and_byte_exact(planner: Path) -> None:
    tso = _tso_layout(28 + 52, [32768, 30000, 1500], seed=1)
    r, tds, bops = _plan(planner, tso)
    _check_plan(tso, r, tds, bops)
    assert _unaligned([ln for _d, ln in tds]) == 0
    # zero-copy where whole packets sit in one map; only straddlers bounce
    bounced = sum(ln for _s, _d, ln in bops)
    assert 0 < bounced <= PKT * (len(tso) + 2)
    assert any(d < BOUNCE_DMA for d, _ln in tds)


def test_planner_seeded_corpus_invariants(planner: Path) -> None:
    rnd = random.Random(0x3831)
    layouts: list[Maps] = []
    for k in range(600):
        nfr = rnd.randrange(0, 18)
        head = rnd.randrange(28 + 20, 28 + 400)
        budget = 65536 - head
        frags = []
        for _ in range(nfr):
            if budget <= 1:
                break
            mode = rnd.random()
            ln = (
                rnd.randrange(1, 64)
                if mode < 0.2
                else rnd.choice((4096, 32768, 1024, 1448))
                if mode < 0.4
                else rnd.randrange(1, min(budget, 32768) + 1)
            )
            ln = min(ln, budget)
            frags.append(ln)
            budget -= ln
        maps = [(0x10000000 + rnd.randrange(0, 4096), head)]
        for i, ln in enumerate(frags):
            base = 0x20000000 + i * 0x200000
            off = rnd.choice(
                (0, rnd.randrange(0, 0x20000), WIN - rnd.randrange(1, 2048))
            )
            maps.append((base + off, ln))
        if k % 50 == 0:  # one map that itself crosses a 64 KiB window
            maps = [(0x30000000 + WIN - 700, min(65536, 700 + 5000))]
        layouts.append(maps)
    results = _plans(planner, layouts)
    fallbacks = 0
    for maps, (r, tds, bops) in zip(layouts, results):
        if r == -E2BIG:
            fallbacks += 1  # caller copies the whole TD (tx_td_align_copies)
            continue
        _check_plan(maps, r, tds, bops)
    assert fallbacks < len(layouts) // 20


def test_planner_bounds_and_bad_input(planner: Path) -> None:
    tso = _tso_layout(80, [32768, 30000, 1500], seed=1)
    full_r, _t, _b = _plan(planner, tso)
    assert full_r > 2
    assert _plan(planner, tso, max_td=full_r - 1)[0] == -E2BIG
    assert _plan(planner, tso, max_td=full_r)[0] == full_r
    assert _plan(planner, tso, cap=512)[0] == -E2BIG
    assert _plan(planner, tso, max_b=0)[0] == -E2BIG
    assert (
        _plan(planner, tso, bounce=BOUNCE_DMA + 64)[0] == -EINVAL
    )  # not packet-aligned
    assert _plan(planner, [(0x1000, 0)])[0] == -EINVAL
    # a single linear map (copy path) plans as itself
    assert _plan(planner, [(0x40000000, 65536)]) == (1, [(0x40000000, 65536)], [])
    # many tiny frags: the whole TD is one bounced run
    tiny = [(0x50000000 + i * 0x1000, 37) for i in range(17)]
    r, tds, bops = _plan(planner, tiny)
    assert r == 1 and tds == [(BOUNCE_DMA, 37 * 17)] and bops == [(0, 0, 37 * 17)]


def _dbc_split(trb_lens: list[int], td: bytes) -> list[bytes]:
    """Worst-case DbC: a packet still open at an interior TRB boundary goes out short,
    so the host sees a transfer end there (the TD itself still completes)."""
    xfers, cum, start = [], 0, 0
    for i, ln in enumerate(trb_lens):
        cum += ln
        if i < len(trb_lens) - 1 and (cum - start) % PKT:
            xfers.append(td[start:cum])
            start = cum
    xfers.append(td[start:])
    return xfers


def test_root_cause_dbc_trb_boundary_split_reproduces_live_counters_on_real_host_rx(
    planner: Path, bins: dict[str, Path]
) -> None:
    """TSO-DIAG signature: host trunc + superframe errors, crc 0, sf lost."""
    sub = p3.s_gso4(62000, mss=1448, seed=7)
    td = p3.encode([sub])
    assert len(td) % PKT  # one TD, no ZLP: every split below is a short packet
    head = 28 + 40
    rest = len(td) - head
    maps = _tso_layout(head, [32768, rest - 32768], seed=3)
    legacy = _legacy_trbs(maps)
    xfers = _dbc_split(legacy, td)
    assert len(xfers) >= 3 and all(len(x) % PKT for x in xfers)
    out = p3._run(bins["host"], "rx", "64", stdin=p3._u(0, *xfers))
    st = p3._kv(p3._last(out, "C "))
    assert st["sf"] == 0 and st["trunc"] >= 1 and st["sferr"] >= 1 and st["crc"] == 0
    assert not p3._hdelivered(out)

    # the packet-aligned plan of the same TD never ends a packet mid-TD
    r, tds, bops = _plan(planner, maps)
    _check_plan(maps, r, tds, bops)
    planned = [ln for _d, ln in tds]
    assert _dbc_split(planned, td) == [td]
    out = p3._run(bins["host"], "rx", "64", stdin=p3._u(0, td))
    st = p3._kv(p3._last(out, "C "))
    assert st["sf"] == 1 and st["trunc"] == 0 and st["sferr"] == 0 and st["crc"] == 0


def test_target_tx_path_plans_every_sg_td_and_copies_on_fallback() -> None:
    t = _tsrc()
    enq = fx._extract_c_func(t, "dbc_net_tx_enqueue_skb")
    a = enq.index("sg_ok = likely(mapped == hdr_sz + l3_len);")
    b = enq.index("if (sg_ok && READ_ONCE(dbc_net_tx_td_align)) {")
    c = enq.index("sg_ok = dbc_net_tx_align_td(p, skb, slot);")
    d = enq.index("sg_trbs = slot->td_nr;")
    e = enq.index("p->tx_td_unaligned++;")
    f = enq.index("if (!sg_ok ||")
    g = enq.index("slot->td_nr = 0;", f)
    assert (
        a
        < b
        < c
        < d
        < e
        < f
        < g
        < enq.index("rc = dbc_net_emit_trb_chain(ring_out, slot);")
    )
    al = fx._extract_c_func(t, "dbc_net_tx_align_td")
    assert "DBC_NET_MAX_TRBS_PER_TD - 1U" in al  # one TRB left for the ZLP TD
    assert "skb_copy_bits(skb, (int)b->src_off," in al
    assert al.count("slot->td_nr = 0;") == 1 and "p->tx_td_align_copies++;" in al
    assert "static bool dbc_net_tx_td_align = true;" in t
    assert "module_param_named(tx_td_align, dbc_net_tx_td_align, bool, 0644);" in t
    clear = fx._extract_c_func(t, "dbc_net_clear_tx_slot_meta")
    assert "slot->td_nr = 0;" in clear
    # the bounce scratch is per device, under tx_lock (no 0.5 KiB on the stack)
    h = DBGNET_H.read_text(encoding="utf-8")
    assert "struct dbc_net_td_bounce tx_bops[DBC_NET_MAX_TRBS_PER_TD];" in h


def test_emit_trb_chain_keeps_p0_integrity_invariants() -> None:
    """emit changed on purpose (it emits the plan); its p0-integrity rules did not."""
    em = fx._extract_c_func(_tsrc(), "dbc_net_emit_trb_chain")
    assert "const dma_addr_t *src_dma = slot->td_nr ? slot->td_dma : slot->dma;" in em
    assert "u8 nr_src = slot->td_nr ? slot->td_nr : slot->nr_maps;" in em
    assert "zlp = dbc_net_needs_zlp(total_len);" in em
    assert "total_trbs > ARRAY_SIZE(slot->trbs)" in em
    assert "dbc_net_num_trbs_free(ring) <= total_trbs" in em
    assert "else if (!zlp)\n\t\t\t\tctrl |= TRB_IOC;" in em
    assert "u32 ctrl = TRB_TYPE(TRB_NORMAL) | TRB_IOC;" in em  # the ZLP TD
    assert "cpu_to_le32(lower_32_bits(slot->coherent_dma))" in em  # never IOVA 0
    assert em.index("wmb();") < em.index(
        "first_trb->generic.field[3] |= cpu_to_le32(TRB_CYCLE);"
    )
    assert "slot->dma[i]" not in em and "slot->len[i]" not in em


# ==========================================================================
# 2. v5_crc_mode full | hdr | off
# ==========================================================================


def _sf_mode(
    subs: list[p3.Sub], mode: int, seq: int = 0, *, crc: int | None = None
) -> bytes:
    """Python reference encoder for a superframe in CRC mode 0/1/2."""
    full = p3.encode(subs, seq)
    if mode == 0:
        return full
    total = len(full)
    raw = bytearray(full)
    raw[2] = {1: 3, 2: 4}[mode]
    raw[12:16] = bytes(4)
    if mode == 1:
        hc = p3.ref_hdr_crc(bytes(raw), total, len(subs))
        assert hc is not None
        val = p3.hdr_crc(bytes(raw[:16]), hc) if crc is None else crc
    else:
        val = 0 if crc is None else crc
    raw[12:16] = struct.pack(">I", val)
    return bytes(raw)


def _checks_at(
    bins: dict[str, Path], cases: list[bytes], accept: int
) -> tuple[list[int], list[int]]:
    stdin = f"accept {accept}\n" + "".join(f"c {c.hex()}\n" for c in cases)
    t = [int(x.split()[1]) for x in p3._run(bins["tgt"], "codec", stdin=stdin)]
    h = [int(x.split()[1]) for x in p3._run(bins["host"], "codec", stdin=stdin)]
    return t, h


def test_crc_mode_receiver_policy_matrix_three_way(bins: dict[str, Path]) -> None:
    subs = [p3.s_udp4(40), p3.s_tcp6(300)]
    frames = [_sf_mode(subs, m, seq=m) for m in (0, 1, 2)]
    for accept in (0, 1, 2):
        t, h = _checks_at(bins, frames, accept)
        ref = [p3.ref_check(f, accept) for f in frames]
        assert t == h == ref, accept
        want = [len(f) if m <= accept else -p3.EPROTO for m, f in enumerate(frames)]
        assert ref == want, accept


def test_hdr_mode_covers_headers_not_payload_and_off_needs_zero_crc(
    bins: dict[str, Path],
) -> None:
    subs = [p3.s_udp4(400), p3.s_tcp6(300)]
    hdr = _sf_mode(subs, 1)
    cases, expect = [], []
    for i in range(len(hdr)):
        b = bytearray(hdr)
        b[i] ^= 0x01
        cases.append(bytes(b))
        expect.append(p3.ref_check(bytes(b), 1))
    t, h = _checks_at(bins, cases, 1)
    assert t == h == expect
    # every subframe header byte is covered (CRC or structure), the L3 bytes are not
    sub0 = range(16, 28)
    assert all(expect[i] in (-p3.EILSEQ, -p3.EBADMSG) for i in sub0)
    l3_first = range(28 + 20, 28 + 400)  # UDP payload of subframe 0
    assert all(expect[i] == len(hdr) for i in l3_first)
    # OFF: crc32c must be 0
    off_ok, off_bad = _sf_mode(subs, 2), _sf_mode(subs, 2, crc=1)
    t, h = _checks_at(bins, [off_ok, off_bad], 2)
    assert t == h == [len(off_ok), -p3.EBADMSG]


def test_tso_never_travels_under_hdr_or_off(bins: dict[str, Path]) -> None:
    gso = [p3.s_gso4(3000, mss=1448)]
    cases = [_sf_mode(gso, m) for m in (1, 2)]
    t, h = _checks_at(bins, cases, 2)
    assert t == h == [p3.ref_check(c, 2) for c in cases] == [-p3.EBADMSG] * 2
    # the same TSO subframe is fine under FULL
    full = _sf_mode(gso, 0)
    assert _checks_at(bins, [full], 0) == ([len(full)], [len(full)])


def test_crc_mode_header_writers_and_hdr_crc_match_reference(
    bins: dict[str, Path],
) -> None:
    subs = [p3.s_udp4(40), p3.s_tcp6(301), p3.s_udp4(7)]
    for mode in (0, 1, 2):
        want = _sf_mode(subs, mode, seq=9)
        body = want[16:]
        if mode == 0:
            body_crc = p3.crc32c_raw(p3.M32, body)
        elif mode == 1:
            body_crc = p3.ref_hdr_crc(want, len(want), len(subs))
        else:
            body_crc = 0
        cmd = f"mode {mode}\nsf {len(subs)} {len(want)} 9 {body_crc}\n"
        for exe in (bins["tgt"], bins["host"]):
            assert p3._run(exe, "codec", stdin=cmd) == [want[:16].hex()], (mode, exe)
    sf = _sf_mode(subs, 1)
    want = p3.ref_hdr_crc(sf, len(sf), len(subs))
    for exe in (bins["tgt"], bins["host"]):
        out = p3._run(exe, "codec", stdin=f"h {len(subs)} {sf.hex()}\n")
        assert out[0].split()[1:] == ["0", str(want)]
        # a walk that leaves the superframe is a structure error
        bad = p3._run(exe, "codec", stdin=f"h {len(subs) + 1} {sf.hex()}\n")
        assert bad[0].split()[1] == str(-p3.EBADMSG)


def test_crc_mode_seeded_fuzz_target_host_reference_agree(
    bins: dict[str, Path],
) -> None:
    rnd = random.Random(0x3831C)
    cases: list[tuple[int, bytes]] = []
    for _ in range(300):
        subs = [
            rnd.choice((p3.s_udp4, p3.s_tcp6))(rnd.randrange(8, 900), rnd.random())
            for _ in range(rnd.randrange(1, 5))
        ]
        f = bytearray(_sf_mode(subs, rnd.randrange(0, 3), seq=rnd.randrange(0, 65536)))
        for _ in range(rnd.randrange(0, 3)):
            f[rnd.randrange(len(f))] ^= 1 << rnd.randrange(8)
        if rnd.random() < 0.2:
            f = f[: rnd.randrange(len(f))]
        cases.append((rnd.randrange(0, 3), bytes(f)))
    for accept in (0, 1, 2):
        sel = [c for a, c in cases if a == accept]
        t, h = _checks_at(bins, sel, accept)
        assert t == h == [p3.ref_check(c, accept) for c in sel], accept


def test_crc_mode_params_latch_and_tso_gating_wiring() -> None:
    t, h = _tsrc(), _hsrc()
    # defaults: full on both ends, unknown values refused
    assert "static unsigned int dbc_net_v5_crc_mode_param = DBC_NET_V5_CRC_FULL;" in t
    assert (
        "module_param_cb(v5_crc_mode, &dbc_net_v5_crc_mode_ops,\n\t\t&dbc_net_v5_crc_mode_param, 0644);"
        in t
    )
    st = fx._extract_c_func(t, "dbc_net_v5_crc_mode_set")
    assert "return -EINVAL;" in st and '"full", "hdr", "off"' in st
    assert 'static char *v5_crc_mode = "full";' in h
    assert "module_param(v5_crc_mode, charp, 0444);" in h
    pr = fx._extract_c_func(h, "usb_dbc_probe")
    assert (
        "crc_mode = dbc_v5_crc_mode_parse(v5_crc_mode);" in pr
        and "return -EINVAL;" in pr
    )
    # target latches with wire_mode, only while down, discarding an open superframe
    lt = fx._extract_c_func(t, "dbc_net_latch_wire_mode")
    assert "(mode == p->wire_mode && crc == p->v5_crc_mode)" in lt
    assert lt.index("dbc_net_v5_tx_discard_locked(p);") < lt.index(
        "p->v5_crc_mode = crc;"
    )
    # TSO only under FULL: features, features_check and xmit on both ends
    fix = fx._extract_c_func(t, "dbc_net_fix_features")
    assert (
        "else if (p->v5_crc_mode != DBC_NET_V5_CRC_FULL)\n\t\tfeatures &= ~(NETIF_F_HW_CSUM | DBC_NET_V5_GSO_FEATURES);"
        in fix
    )
    assert "p->v5_crc_mode != DBC_NET_V5_CRC_FULL ||" in fx._extract_c_func(
        t, "dbc_net_features_check"
    )
    assert "p->v5_crc_mode != DBC_NET_V5_CRC_FULL ||" in fx._extract_c_func(
        t, "dbc_net_tx_enqueue_skb"
    )
    assert "if (use_v5 && crc_mode == DBC_NET_V5_CRC_FULL) {" in pr
    assert "priv->v5_crc_mode != DBC_NET_V5_CRC_FULL ||" in fx._extract_c_func(
        h, "usb_dbc_features_check"
    )
    assert "priv->v5_crc_mode != DBC_NET_V5_CRC_FULL ||" in fx._extract_c_func(
        h, "usb_dbc_v5_start_xmit"
    )
    # RX: -EPROTO is its own counter on both ends
    rx_t = fx._extract_c_func(t, "dbc_net_v5_rx_xfer")
    assert "dbc_net_v5_sf_check(sf, len, p->v5_crc_mode)" in rx_t
    assert "else if (total == -EPROTO)\n\t\tp->rx_v5_crc_mode_drops++;" in rx_t
    rx_h = fx._extract_c_func(h, "usb_dbc_v5_rx_xfer")
    assert "dbc_v5_sf_check(sf, (u32)len, priv->v5_crc_mode)" in rx_h
    assert "atomic64_inc(&priv->rx_v5_crc_mode_drops);" in rx_h


def test_one_crc32c_pass_per_superframe_on_every_path() -> None:
    """No double hashing: each TX path hashes its bytes once, RX checks once."""
    t, h = _tsrc(), _hsrc()

    def calls(src: str, fn: str, pat: str) -> int:
        return len(re.findall(pat, fx._extract_c_func(src, fn)))

    plain = r"(?<![_\w])crc32c\("
    # target aggregated flush: one pass over the body (FULL) or the hdr walk
    assert calls(t, "dbc_net_v5_tx_flush_locked", plain) == 1
    assert calls(t, "dbc_net_v5_tx_flush_locked", r"dbc_net_v5_hdr_crc\(") == 1
    # target single-subframe TD: sub header seeds the skb pass (one stream)
    assert calls(t, "dbc_net_v5_skb_body_crc", plain) == 1
    assert calls(t, "dbc_net_v5_skb_body_crc", r"skb_crc32c\(") == 1
    enq = fx._extract_c_func(t, "dbc_net_tx_enqueue_skb")
    assert enq.count("dbc_net_v5_skb_body_crc(") == 1 and enq.index(
        "dbc_net_v5_skb_body_crc("
    ) < enq.index("spin_lock_irqsave(&p->tx_lock")
    # host: staged superframe once at submit; SG TSO once over the skb, outside tx_lock
    assert calls(h, "dbc_submit_tx_locked", plain) == 1
    sg = fx._extract_c_func(h, "usb_dbc_v5_xmit_sg")
    assert sg.count("skb_crc32c(") == 1 and sg.index("skb_crc32c(") < sg.index(
        "spin_lock_irqsave(&priv->tx_lock"
    )
    # RX: one sf_check per transfer end, one CRC pass inside it
    assert calls(t, "dbc_net_v5_rx_xfer", r"dbc_net_v5_sf_check\(") == 1
    assert calls(h, "usb_dbc_v5_rx_xfer", r"dbc_v5_sf_check\(") == 1
    assert calls(t, "dbc_net_v5_sf_check", plain) == 1
    assert calls(h, "dbc_v5_sf_check", plain) == 1
    # Kconfig/DKMS use the kernel's arch crc32c() (SSE4.2 crc32c_x86_3way), no table
    for src in (t, h):
        assert "#include <linux/crc32c.h>" in src
        assert "0x82F63B78" not in src


# ==========================================================================
# 3. Host lockless SPSC TX completion ring
# ==========================================================================

SPSC_SHIM = r"""
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
typedef uint32_t u32;
struct dbc_urb_slot;
#define ____cacheline_aligned_in_smp __attribute__((aligned(64)))
#define READ_ONCE(x) __atomic_load_n(&(x), __ATOMIC_RELAXED)
#define smp_load_acquire(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define smp_store_release(p, v) __atomic_store_n((p), (v), __ATOMIC_RELEASE)
"""

SPSC_MAIN = r"""
static struct dbc_tx_spsc R;
#define S(i) ((struct dbc_urb_slot *)(uintptr_t)(i))
static long N;
static void *producer(void *arg)
{
	(void)arg;
	for (long i = 1; i <= N; i++)
		while (!dbc_tx_spsc_push(&R, S(i)))
			;
	return NULL;
}
int main(int argc, char **argv)
{
	u32 start = (u32)strtoul(argv[2], NULL, 0);
	R.head = start; R.tail = start;
	if (!strcmp(argv[1], "cap")) {
		for (long i = 1; i <= DBC_TX_SPSC_SIZE; i++)
			if (!dbc_tx_spsc_push(&R, S(i))) { printf("FAIL push %ld\n", i); return 0; }
		if (dbc_tx_spsc_push(&R, S(999))) { printf("FAIL overfill accepted\n"); }
		for (long i = 1; i <= DBC_TX_SPSC_SIZE; i++) {
			struct dbc_urb_slot *s = dbc_tx_spsc_pop(&R);
			if (s != S(i)) { printf("FAIL pop %ld got %ld\n", i, (long)(uintptr_t)s); return 0; }
		}
		printf("%s\n", dbc_tx_spsc_empty(&R) && !dbc_tx_spsc_pop(&R) ? "CAP ok" : "FAIL not empty");
		return 0;
	}
	N = strtol(argv[3], NULL, 0);
	pthread_t th;
	pthread_create(&th, NULL, producer, NULL);
	long want = 1, empty = 0;
	while (want <= N) {
		struct dbc_urb_slot *s = dbc_tx_spsc_pop(&R);
		if (!s) { empty++; continue; }
		if (s != S(want)) { printf("FAIL order want %ld got %ld\n", want, (long)(uintptr_t)s); return 0; }
		want++;
	}
	pthread_join(th, NULL);
	printf("STRESS ok n=%ld wrapped=%d empty_polls=%ld\n", N, R.head < start, empty);
	return 0;
}
"""


def _spsc_src(mutant: bool = False) -> str:
    h = _hsrc()
    funcs = "".join(
        fx._extract_c_func(h, n)
        for n in ("dbc_tx_spsc_push", "dbc_tx_spsc_pop", "dbc_tx_spsc_empty")
    )
    if mutant:
        assert funcs.count(">= DBC_TX_SPSC_SIZE") == 1
        funcs = funcs.replace(">= DBC_TX_SPSC_SIZE", "> DBC_TX_SPSC_SIZE")
    defs = "".join(
        ln + "\n" for ln in h.splitlines() if ln.startswith("#define DBC_TX_SPSC_SIZE")
    )
    return (
        SPSC_SHIM
        + defs
        + fx._extract_struct(h, "dbc_tx_spsc")
        + "\n"
        + funcs
        + SPSC_MAIN
    )


def test_spsc_capacity_order_and_u32_wrap(tmp_path: Path) -> None:
    exe = _cc(tmp_path, "spsc", _spsc_src(), "-O2", "-pthread")
    for start in ("0", "0xffffffe0", "0xfffffffe"):
        assert _run(exe, "cap", start) == ["CAP ok"], start


def test_spsc_capacity_mutant_is_caught_negative_control(tmp_path: Path) -> None:
    exe = _cc(tmp_path, "spsc_mut", _spsc_src(mutant=True), "-O2", "-pthread")
    out = _run(exe, "cap", "0")
    assert out and out[0].startswith("FAIL"), out


def test_spsc_two_thread_stress_across_index_wrap(tmp_path: Path) -> None:
    exe = _cc(tmp_path, "spsc_st", _spsc_src(), "-O2", "-pthread")
    out = _run(exe, "stress", "0xfff00000", "3000000", timeout=600)
    assert out[0].startswith("STRESS ok n=3000000 wrapped=1"), out


def test_spsc_stress_under_thread_sanitizer(tmp_path: Path) -> None:
    probe = tmp_path / "tsan_probe.c"
    probe.write_text("int main(void){return 0;}\n", encoding="utf-8")
    if (
        not GCC
        or subprocess.run(
            [GCC, "-fsanitize=thread", str(probe), "-o", str(tmp_path / "tp")],
            capture_output=True,
            check=False,
        ).returncode
    ):
        pytest.skip("no ThreadSanitizer runtime on this host")
    exe = _cc(
        tmp_path, "spsc_tsan", _spsc_src(), "-O1", "-g", "-pthread", "-fsanitize=thread"
    )
    r = subprocess.run(
        [str(exe), "stress", "0xffff0000", "200000"],
        capture_output=True,
        text=True,
        check=False,
        timeout=600,
    )
    assert r.returncode == 0 and "WARNING: ThreadSanitizer" not in r.stderr, r.stderr[
        -3000:
    ]
    assert r.stdout.startswith("STRESS ok n=200000 wrapped=1"), r.stdout


# ---- host completion fast path, reap and stop/wake recheck (real code) ----

TXC_EXTRA = r"""
#define MAX_SKB_FRAGS 17U
static int g_locks, g_wakes, g_stops_q, g_sched, g_consumed, g_kfreed;
#undef spin_lock_irqsave
#define spin_lock_irqsave(l, f) do { (void)(l); (f) = 0; g_locks++; } while (0)
#define smp_mb() __atomic_thread_fence(__ATOMIC_SEQ_CST)
#define smp_load_acquire(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define smp_store_release(p, v) __atomic_store_n((p), (v), __ATOMIC_RELEASE)
struct netdev_queue { int stopped; };
static struct netdev_queue g_txq;
static inline struct netdev_queue *netdev_get_tx_queue(struct net_device *d, int i) { (void)d; (void)i; return &g_txq; }
static inline bool netif_xmit_stopped(const struct netdev_queue *q) { return q->stopped; }
static inline void netif_wake_queue(struct net_device *d) { (void)d; g_wakes++; g_txq.stopped = 0; }
static inline void netif_stop_queue(struct net_device *d) { (void)d; g_stops_q++; g_txq.stopped = 1; }
static inline bool schedule_work(struct work_struct *w) { (void)w; g_sched++; return true; }
static inline void dev_consume_skb_any(struct sk_buff *s) { g_consumed++; free(s); }
static inline void dev_kfree_skb_any(struct sk_buff *s) { g_kfreed++; free(s); }
static u32 crc32c(u32 c, const void *p, size_t l) { (void)p; (void)l; __builtin_trap(); return c; }
static int dbc_v5_hdr_crc(const u8 *b, u32 t, u16 n, u32 *c) { (void)b; (void)t; (void)n; (void)c; __builtin_trap(); }
static void dbc_v5_put_sf_hdr(u8 *d, u16 n, u32 t, u16 s, u32 c, u8 m)
{ (void)d; (void)n; (void)t; (void)s; (void)c; (void)m; __builtin_trap(); }
"""

TXC_FUNCS = (
    "dbc_tx_spsc_push",
    "dbc_tx_spsc_pop",
    "dbc_tx_spsc_empty",
    "usb_dbc_tx_reap_locked",
    "usb_dbc_tx_spsc_recheck_locked",
    "usb_dbc_tx_sg_done",
    "dbc_submit_tx_locked",
    "usb_dbc_tx_reap",
    "usb_dbc_tx_complete",
)

TXC_MAIN = r"""
static struct usb_dbc_net PR;
static struct net_device ND;
static struct dbc_urb_slot SL[8];
static struct urb URB[8];
static u8 BUF[8][64];
static int nfree(void) { int n = 0; for (struct list_head *e = PR.tx_free_list.next; e != &PR.tx_free_list; e = e->next) n++; return n; }
static char line[256];
int main(void)
{
	g_priv = &PR; PR.netdev = &ND; ND.carrier = 1; PR.urb_buf_size = 64;
	INIT_LIST_HEAD(&PR.tx_free_list);
	for (int i = 0; i < 8; i++) {
		SL[i].priv = &PR; SL[i].urb = &URB[i]; URB[i].context = &SL[i]; SL[i].buf = BUF[i];
		INIT_LIST_HEAD(&SL[i].list); list_add_tail(&SL[i].list, &PR.tx_free_list);
	}
	cur = "t";
	while (fgets(line, sizeof(line), stdin)) {
		unsigned int k; int st; unsigned long fl = 0;
		if (!strncmp(line, "on", 2)) {
			PR.tx_spsc_on = true;
		} else if (sscanf(line, "submit %u", &k) == 1) {
			list_del_init(&SL[k].list);
			SL[k].tx_pkt_count = 1; SL[k].tx_pkt_bytes = 100 + k;
			g_bql_sent += 100 + k; PR.tx_in_flight++;
		} else if (sscanf(line, "skb %u", &k) == 1) {
			SL[k].tx_skb = calloc(1, sizeof(struct sk_buff));
		} else if (sscanf(line, "complete %u %d", &k, &st) == 2) {
			URB[k].status = st;
			usb_dbc_tx_complete(&URB[k]);
		} else if (!strncmp(line, "stopq", 5)) {
			g_txq.stopped = 1;
		} else if (sscanf(line, "stage %u", &k) == 1) {
			list_del_init(&SL[k].list);
			SL[k].tx_pkt_count = 1; SL[k].tx_pkt_bytes = 7;
			PR.tx_staging = &SL[k]; PR.tx_staging_len = 8;
		} else if (!strncmp(line, "reap", 4)) {
			spin_lock_irqsave(&PR.tx_lock, fl);
			usb_dbc_tx_reap_locked(&PR);
			spin_unlock_irqrestore(&PR.tx_lock, fl);
		} else if (!strncmp(line, "recheck", 7)) {
			spin_lock_irqsave(&PR.tx_lock, fl);
			usb_dbc_tx_spsc_recheck_locked(&PR);
			spin_unlock_irqrestore(&PR.tx_lock, fl);
		} else if (line[0] == 'S') {
			printf("S locks=%d sent=%lld done=%lld inflight=%u free=%d handoffs=%lld wakes=%d stopped=%d "
			       "submits=%d staged=%d consumed=%d kfreed=%d sched=%d halted=%d\n",
			       g_locks, g_bql_sent, g_bql_done, PR.tx_in_flight, nfree(), PR.tx_spsc_handoffs.counter,
			       g_wakes, g_txq.stopped, g_submits, PR.tx_staging != NULL, g_consumed, g_kfreed, g_sched,
			       PR.tx_halted);
		}
	}
	return 0;
}
"""


def _host_harness_text(
    extra: str, funcs: tuple[str, ...], main: str, shim_fix=None
) -> str:
    h = _hsrc()
    shim = fx.HOST_SHIM.replace(
        "static void usb_dbc_tx_complete(struct urb *urb) { (void)urb; }\n", ""
    )
    assert "usb_dbc_tx_complete" not in shim
    if shim_fix:
        shim = shim_fix(shim)
    structs = "\n".join(
        fx._extract_struct(h, n)
        for n in (
            "dbc_net_v4_hdr",
            "dbc_net_v5_sf_hdr",
            "dbc_net_v5_sub_hdr",
            "dbc_rx_meta",
            "dbc_urb_slot",
            "dbc_tx_spsc",
            "usb_dbc_net",
        )
    )
    return (
        shim
        + fx._host_defines(h)
        + "struct usb_dbc_net;\n"
        + structs
        + extra
        + "static void usb_dbc_tx_complete(struct urb *urb);\n"
        + "".join(fx._extract_c_func(h, n) for n in funcs)
        + main
    )


@pytest.fixture(scope="module")
def txc(tmp_path_factory: pytest.TempPathFactory) -> Path:
    work = tmp_path_factory.mktemp("p4a_txc")
    return _cc(
        work,
        "txc",
        _host_harness_text(TXC_EXTRA, TXC_FUNCS, TXC_MAIN),
        "-Wno-unused-variable",
    )


def _st(out: list[str]) -> dict[str, int]:
    line = [ln for ln in out if ln.startswith("S ")][-1]
    return {k: int(v) for k, v in (p.split("=") for p in line.split()[1:])}


def test_spsc_off_keeps_the_locked_completion_path(txc: Path) -> None:
    st = _st(_run(txc, stdin="submit 0\nsubmit 1\ncomplete 0 0\ncomplete 1 0\nS\n"))
    assert st["locks"] == 2 and st["handoffs"] == 0
    assert st["done"] == st["sent"] == 201 and st["inflight"] == 0 and st["free"] == 8


def test_spsc_fast_path_takes_no_lock_and_reap_settles_bql(txc: Path) -> None:
    out = _run(
        txc,
        stdin="on\nsubmit 0\nsubmit 1\nsubmit 2\ncomplete 0 0\ncomplete 1 0\nS\nreap\nS\ncomplete 2 0\nreap\nS\n",
    )
    s1, s2, s3 = (_st(out[: i + 1]) for i, ln in enumerate(out) if ln.startswith("S "))
    # two completions, zero tx_lock acquisitions; BQL deferred to the consumer
    assert s1["locks"] == 0 and s1["handoffs"] == 2 and s1["done"] == 0
    assert s1["inflight"] == 3 and s1["free"] == 5
    assert (
        s2["locks"] == 1
        and s2["done"] == 201
        and s2["inflight"] == 1
        and s2["free"] == 7
    )
    assert s3["done"] == s3["sent"] == 303 and s3["inflight"] == 0 and s3["free"] == 8


def test_spsc_completion_on_stopped_queue_reaps_and_wakes(txc: Path) -> None:
    """The xmit side stopped (no free slot): the fast path must not strand it."""
    st = _st(_run(txc, stdin="on\nsubmit 0\nstopq\ncomplete 0 0\nS\n"))
    assert (
        st["handoffs"] == 1
        and st["locks"] == 1
        and st["wakes"] == 1
        and st["stopped"] == 0
    )
    assert st["done"] == st["sent"] and st["inflight"] == 0


def test_spsc_xmit_side_recheck_closes_the_stop_race(txc: Path) -> None:
    """Completion published before the stop was visible: recheck after stop reaps it."""
    st = _st(_run(txc, stdin="on\nsubmit 0\ncomplete 0 0\nstopq\nrecheck\nS\n"))
    assert st["handoffs"] == 1 and st["wakes"] == 1 and st["stopped"] == 0
    assert st["done"] == st["sent"] and st["free"] == 8
    # positive control: recheck on a running queue does nothing
    st = _st(_run(txc, stdin="on\nsubmit 0\ncomplete 0 0\nrecheck\nS\n"))
    assert st["wakes"] == 0 and st["done"] == 0 and st["free"] == 7


def test_spsc_staged_burst_flushes_when_the_pipe_drains(txc: Path) -> None:
    st = _st(_run(txc, stdin="on\nsubmit 0\nstage 1\ncomplete 0 0\nS\n"))
    assert st["locks"] == 1 and st["submits"] == 1 and st["staged"] == 0


def test_spsc_errors_and_halts_keep_the_locked_path(txc: Path) -> None:
    st = _st(
        _run(txc, stdin="on\nsubmit 0\nsubmit 1\ncomplete 0 0\ncomplete 1 -32\nS\n")
    )
    # the EPIPE completion locks, reaps the earlier hand-off first, then halts
    assert (
        st["handoffs"] == 1
        and st["locks"] == 1
        and st["halted"] == 1
        and st["sched"] == 1
    )
    assert st["done"] == st["sent"] and st["inflight"] == 0 and st["free"] == 8


def test_sg_skb_is_released_exactly_once_on_any_completion(txc: Path) -> None:
    st = _st(
        _run(
            txc,
            stdin="on\nsubmit 0\nskb 0\ncomplete 0 0\nsubmit 1\nskb 1\ncomplete 1 -2\nS\n",
        )
    )
    assert st["consumed"] == 1 and st["kfreed"] == 1


def test_spsc_wiring_in_every_tx_lock_section() -> None:
    h = _hsrc()
    assert "static bool tx_spsc;" in h and "module_param(tx_spsc, bool, 0444);" in h
    for fn in (
        "usb_dbc_start_xmit",
        "usb_dbc_v5_start_xmit",
        "usb_dbc_v5_xmit_sg",
        "usb_dbc_xdp_xmit",
        "usb_dbc_tx_timer_fn",
        "usb_dbc_tx_halt_work",
        "usb_dbc_tx_timeout",
        "usb_dbc_stop",
    ):
        assert "usb_dbc_tx_reap_locked(priv);" in fx._extract_c_func(h, fn), fn
    for fn in (
        "usb_dbc_start_xmit",
        "usb_dbc_v5_start_xmit",
        "usb_dbc_v5_xmit_sg",
        "usb_dbc_xdp_xmit",
    ):
        body = fx._extract_c_func(h, fn)
        assert body.count("usb_dbc_tx_spsc_recheck_locked(priv);") >= 1, fn
        # every stop for want of a free URB is rechecked before tx_lock drops
        # (a halted link's stop is not: tx_halt_work wakes it after clear_halt)
        stops = [m.start() for m in re.finditer(r"netif_stop_queue\(dev\);", body)]
        for at in stops:
            if "tx_halted" in body[max(0, at - 80) : at]:
                continue
            upto = body[at : body.index("spin_unlock_irqrestore", at)]
            assert "usb_dbc_tx_spsc_recheck_locked(priv);" in upto, (fn, upto)
    # XDP_TX hairpins (usb_dbc_rx_xdp) never stop the queue: staging reaps and
    # the flush rechecks, so parked URBs are never stranded (review R1 finding)
    stg = fx._extract_c_func(h, "usb_dbc_xdp_stage_locked")
    assert stg.index("usb_dbc_tx_reap_locked(priv);") < stg.index(
        "_tx_reserve_locked(priv,"
    )
    fl = fx._extract_c_func(h, "usb_dbc_xdp_flush_locked")
    assert fl.rstrip().endswith("usb_dbc_tx_spsc_recheck_locked(priv);\n}")
    rxx = fx._extract_c_func(h, "usb_dbc_rx_xdp")
    tx = rxx[rxx.index("case XDP_TX:") : rxx.index("case XDP_REDIRECT:")]
    assert (
        "usb_dbc_xdp_stage_locked(" in tx
        and "usb_dbc_xdp_flush_locked(priv, true);" in tx
    )
    stop = fx._extract_c_func(h, "usb_dbc_stop")
    assert stop.rindex("usb_kill_anchored_urbs(&priv->tx_anchor);") < stop.index(
        "usb_dbc_tx_reap_locked(priv);"
    )
    alloc = fx._extract_c_func(h, "usb_dbc_alloc_rings")
    assert "WRITE_ONCE(priv->tx_done.head, 0U);" in alloc
    assert "#define DBC_TX_SPSC_SIZE\t64U" in h and "#define DBC_MAX_URBS\t\t64U" in h


# ==========================================================================
# 4. Host tx_sg: one SG URB per TSO skb
# ==========================================================================

SG_EXTRA = r"""
#define MAX_SKB_FRAGS 17U
static int g_locks, g_wakes, g_stops_q, g_sched, g_consumed, g_kfreed, g_sgvec_fail;
#define smp_mb() __atomic_thread_fence(__ATOMIC_SEQ_CST)
#define smp_load_acquire(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define smp_store_release(p, v) __atomic_store_n((p), (v), __ATOMIC_RELEASE)
struct netdev_queue { int stopped; };
static struct netdev_queue g_txq;
static inline struct netdev_queue *netdev_get_tx_queue(struct net_device *d, int i) { (void)d; (void)i; return &g_txq; }
static inline bool netif_xmit_stopped(const struct netdev_queue *q) { return q->stopped; }
static inline void netif_wake_queue(struct net_device *d) { (void)d; g_wakes++; g_txq.stopped = 0; }
static inline void netif_stop_queue(struct net_device *d) { (void)d; g_stops_q++; g_txq.stopped = 1; }
static inline bool schedule_work(struct work_struct *w) { (void)w; g_sched++; return true; }
static inline void dev_consume_skb_any(struct sk_buff *s) { g_consumed++; free(s->head); free(s); }
static inline void dev_kfree_skb_any(struct sk_buff *s) { g_kfreed++; free(s->head); free(s); }
static u32 g_crc_t[256];
static u32 crc32c(u32 crc, const void *p, size_t len)
{
	const u8 *b = p;
	if (!g_crc_t[1])
		for (u32 i = 0; i < 256; i++) {
			u32 c = i;
			for (int k = 0; k < 8; k++)
				c = (c >> 1) ^ ((c & 1U) ? 0x82F63B78U : 0U);
			g_crc_t[i] = c;
		}
	while (len--)
		crc = g_crc_t[(crc ^ *b++) & 0xffU] ^ (crc >> 8);
	return crc;
}
static u32 skb_crc32c(const struct sk_buff *s, int off, int len, u32 crc) { return crc32c(crc, s->data + off, (size_t)len); }
static inline bool skb_has_frag_list(const struct sk_buff *s) { return s->fl; }
#define skb_shinfo(s) (&(s)->sh)
static inline void sg_init_table(struct scatterlist *sg, unsigned int n) { memset(sg, 0, n * sizeof(*sg)); sg[n - 1].end = 1; }
static inline void sg_set_buf(struct scatterlist *sg, const void *b, unsigned int l) { sg->p = b; sg->len = l; }
/* head chunk, then nr_frags equal frags (the last takes the remainder) */
static int skb_to_sgvec(struct sk_buff *s, struct scatterlist *sg, int off, int len)
{
	unsigned int nf = s->sh.nr_frags, head = (unsigned int)len < 68U ? (unsigned int)len : 68U, i, o;
	(void)off;
	if (g_sgvec_fail) return -EMSGSIZE;
	sg[0].p = s->data; sg[0].len = head; sg[0].end = 0;
	for (i = 0, o = head; i < nf; i++) {
		unsigned int l = i + 1 == nf ? (unsigned int)len - o : ((unsigned int)len - head) / nf;
		sg[i + 1].p = s->data + o; sg[i + 1].len = l; sg[i + 1].end = 0; o += l;
	}
	sg[nf].end = 1;
	return (int)nf + 1;
}
"""

SG_FUNCS = (
    "dbc_v5_crc_finish",
    "dbc_v5_put_sf_hdr",
    "dbc_v5_put_sub_hdr",
    "dbc_v5_hdr_crc",
    "dbc_tx_spsc_push",
    "dbc_tx_spsc_pop",
    "dbc_tx_spsc_empty",
    "usb_dbc_tx_reap_locked",
    "usb_dbc_tx_spsc_recheck_locked",
    "usb_dbc_tx_sg_done",
    "dbc_submit_tx_locked",
    "usb_dbc_tx_reap",
    "usb_dbc_tx_complete",
    "usb_dbc_v5_xmit_sg",
)

SG_MAIN = r"""
static struct usb_dbc_net PR;
static struct net_device ND;
static struct dbc_urb_slot SL[4];
static struct urb URB[4];
static struct sk_buff *LAST;
static int nfree(void) { int n = 0; for (struct list_head *e = PR.tx_free_list.next; e != &PR.tx_free_list; e = e->next) n++; return n; }
static char line[1 << 18];
int main(void)
{
	g_priv = &PR; PR.netdev = &ND; ND.carrier = 1; PR.urb_buf_size = 65536; PR.is_v5 = true; PR.tx_sg_on = true;
	INIT_LIST_HEAD(&PR.tx_free_list);
	for (int i = 0; i < 4; i++) {
		SL[i].priv = &PR; SL[i].urb = &URB[i]; URB[i].context = &SL[i];
		SL[i].buf = calloc(1, 65536); SL[i].buf_size = 65536;
		SL[i].sg = calloc(DBC_TX_SG_ENTS, sizeof(struct scatterlist));
		SL[i].sg_table.sgl = SL[i].sg; SL[i].sg_table.orig_nents = DBC_TX_SG_ENTS;
		SL[i].sg_hdr = calloc(1, DBC_V5_HDRS_LEN);
		INIT_LIST_HEAD(&SL[i].list); list_add_tail(&SL[i].list, &PR.tx_free_list);
	}
	cur = "h";
	while (fgets(line, sizeof(line), stdin)) {
		unsigned int nf, fl, gs, cs, co, k; int off = 0, st;
		if (sscanf(line, "x %u %u %u %u %u %n", &nf, &fl, &gs, &cs, &co, &off) == 5) {
			struct sk_buff *s = calloc(1, sizeof(*s));
			s->head = calloc(1, 1 << 17); s->data = s->head;
			s->len = (u32)unhex(line + off, s->data); s->sh.nr_frags = nf; s->fl = (int)fl;
			LAST = s;
			int r = usb_dbc_v5_xmit_sg(&PR, s, DBC_NET_V5_F_NEEDS_CSUM | DBC_NET_V5_F_GSO, DBC_NET_V5_GSO_TCPV4,
						   (u16)gs, (u16)cs, (u16)co);
			printf("X %d\n", r);
			if (r) { free(s->head); free(s); }
		} else if (sscanf(line, "stage %u %n", &k, &off) == 1) {
			struct dbc_urb_slot *sl = list_first_entry(&PR.tx_free_list, struct dbc_urb_slot, list);
			list_del_init(&sl->list);
			PR.tx_staging_len = unhex(line + off, sl->buf);
			sl->tx_pkt_count = k; sl->tx_pkt_bytes = 1;
			g_bql_sent += 1;
			PR.tx_staging = sl;
		} else if (sscanf(line, "complete %u %d", &k, &st) == 2) {
			URB[k].status = st;
			usb_dbc_tx_complete(&URB[k]);
		} else if (sscanf(line, "fail %d", &st) == 1) {
			g_submit_rc = st;
		} else if (sscanf(line, "sgfail %d", &st) == 1) {
			g_sgvec_fail = st;
		} else if (sscanf(line, "take %u", &k) == 1) {
			while (k--) { struct dbc_urb_slot *sl = list_first_entry(&PR.tx_free_list, struct dbc_urb_slot, list); list_del_init(&sl->list); }
		} else if (line[0] == 'S') {
			printf("S sent=%lld done=%lld inflight=%u free=%d consumed=%d kfreed=%d sf=%lld sgsf=%lld stopped=%d dead=%d "
			       "sg0=%d nsg0=%d\n",
			       g_bql_sent, g_bql_done, PR.tx_in_flight, nfree(), g_consumed, g_kfreed, PR.tx_superframes.counter,
			       PR.tx_sg_superframes.counter, g_txq.stopped, PR.dead, URB[0].sg != NULL, URB[0].num_sgs);
		}
	}
	return 0;
}
"""


def _sg_shim(shim: str) -> str:
    shim = shim.replace(
        "struct scatterlist { int x; };",
        "struct scatterlist { const u8 *p; u32 len; int end; };",
    ).replace(
        "struct sg_table { struct scatterlist *sgl; unsigned int nents; unsigned int orig_nents; };",
        "struct sg_table { struct scatterlist *sgl; unsigned int nents; unsigned int orig_nents; };",
    )
    shim = shim.replace(
        "struct skb_shared_info { u8 b[320]; };",
        "struct skb_shared_info { unsigned int nr_frags; };",
    )
    shim = shim.replace(
        "int frag; struct net_device *dev; };",
        "int frag; struct net_device *dev; struct skb_shared_info sh; int fl; };",
    )
    old = (
        '\tprintf("%s.urb%d zlp=%d ", cur, g_submits++, !!(u->transfer_flags & URB_ZERO_PACKET));\n'
        '\tphex(u->transfer_buffer, (size_t)u->transfer_buffer_length); printf("\\n");'
    )
    assert old in shim
    new = (
        '\tprintf("%s.urb%d zlp=%d nsg=%d dmamap=%d ", cur, g_submits++, !!(u->transfer_flags & URB_ZERO_PACKET),\n'
        "\t       u->num_sgs, !(u->transfer_flags & URB_NO_TRANSFER_DMA_MAP));\n"
        "\tif (u->num_sgs) { int t = 0; for (int i = 0; i < u->num_sgs; i++) { phex(u->sg[i].p, u->sg[i].len); t += (int)u->sg[i].len; }\n"
        '\t\tif (t != u->transfer_buffer_length) printf(" LENMISMATCH"); }\n'
        "\telse phex(u->transfer_buffer, (size_t)u->transfer_buffer_length);\n"
        '\tprintf("\\n");'
    )
    shim = shim.replace(old, new)
    for must in (
        "const u8 *p; u32 len; int end;",
        "unsigned int nr_frags;",
        "struct skb_shared_info sh;",
        "LENMISMATCH",
    ):
        assert must in shim, must
    return shim


@pytest.fixture(scope="module")
def sgx(tmp_path_factory: pytest.TempPathFactory) -> Path:
    work = tmp_path_factory.mktemp("p4a_sg")
    return _cc(
        work,
        "sgx",
        _host_harness_text(SG_EXTRA, SG_FUNCS, SG_MAIN, _sg_shim),
        "-Wno-unused-variable",
        "-Wno-unused-but-set-variable",
    )


def _urbs(out: list[str]) -> list[tuple[dict[str, int], bytes]]:
    res = []
    for ln in out:
        if ln.startswith("h.urb"):
            parts = ln.split()
            assert "LENMISMATCH" not in ln
            kv = {k: int(v) for k, v in (p.split("=") for p in parts[1:-1])}
            res.append((kv, bytes.fromhex(parts[-1])))
    return res


def _x(out: list[str]) -> str:
    (line,) = [ln for ln in out if ln.startswith("X ")]
    return line


def _gso_cmd(sub: p3.Sub, nfrags: int, fl: int = 0) -> str:
    return f"x {nfrags} {fl} {sub.gso_size} {sub.cs} {sub.co} {sub.l3.hex()}\n"


def test_sg_tso_skb_goes_out_as_one_valid_superframe_urb(sgx: Path) -> None:
    sub = p3.s_gso4(20000, mss=1448, seed=11)
    out = _run(sgx, stdin=_gso_cmd(sub, 3) + "S\n")
    assert _x(out) == "X 0"
    ((kv, wire),) = _urbs(out)
    assert kv["nsg"] == 1 + 1 + 3 and kv["zlp"] == 1 and kv["dmamap"] == 1
    # the wire bytes are exactly the FULL-CRC superframe of that one TSO subframe
    assert p3.ref_check(wire) == len(wire) == 28 + len(sub.l3)
    assert wire == p3.encode([sub])
    st = _st(out)
    assert (
        st["sent"] == len(sub.l3)
        and st["inflight"] == 1
        and st["sf"] == 1
        and st["sgsf"] == 1
    )
    assert (
        st["consumed"] == 0 and st["sg0"] == 1
    )  # the URB owns the skb until completion
    st = _st(_run(sgx, stdin=_gso_cmd(sub, 3) + "complete 0 0\nS\n"))
    assert (
        st["consumed"] == 1
        and st["done"] == st["sent"]
        and st["sg0"] == 0
        and st["nsg0"] == 0
    )


def test_sg_keeps_frame_order_behind_a_staged_superframe(sgx: Path) -> None:
    staged = p3.encode([p3.s_udp4(100), p3.s_udp4(40)])
    body = bytes(16) + staged[16:]
    sub = p3.s_gso4(9000, mss=1448, seed=12)
    out = _run(sgx, stdin=f"stage 2 {body.hex()}\n" + _gso_cmd(sub, 2) + "S\n")
    urbs = _urbs(out)
    assert [len(w) for _kv, w in urbs] == [len(staged), 28 + len(sub.l3)]
    assert urbs[0][0]["nsg"] == 0 and urbs[1][0]["nsg"] == 1 + 1 + 2
    assert p3.ref_check(urbs[0][1]) == len(staged) and p3.ref_check(urbs[1][1]) > 0
    # seq advances across both paths
    assert (
        struct.unpack_from(">H", urbs[1][1], 6)[0]
        == struct.unpack_from(">H", urbs[0][1], 6)[0] + 1
    )


def test_sg_fallbacks_busy_and_submit_failure(sgx: Path) -> None:
    sub = p3.s_gso4(5000, mss=1448, seed=13)
    # frag_list, too many frags, skb_to_sgvec refusal: -EAGAIN, nothing queued
    for cmd in (
        _gso_cmd(sub, 2, fl=1),
        _gso_cmd(sub, 18),
        "sgfail 1\n" + _gso_cmd(sub, 2),
    ):
        out = _run(sgx, stdin=cmd + "S\n")
        assert _x(out) == f"X {-EAGAIN}" and not _urbs(out)
        st = _st(out)
        assert st["sent"] == 0 and st["free"] == 4 and st["consumed"] == 0
    # 17 frags still fit DBC_TX_SG_ENTS
    assert _x(_run(sgx, stdin=_gso_cmd(sub, 17))) == "X 0"
    # no free URB: NETDEV_TX_BUSY with the queue stopped
    out = _run(sgx, stdin="take 4\n" + _gso_cmd(sub, 2) + "S\n")
    assert _x(out) == f"X {-EBUSY}" and _st(out)["stopped"] == 1
    # submit failure: BQL symmetric, slot back, device dead on -ENODEV
    st = _st(_run(sgx, stdin=f"fail {-ENODEV}\n" + _gso_cmd(sub, 2) + "S\n"))
    assert (
        st["sent"] == st["done"]
        and st["free"] == 4
        and st["dead"] == 1
        and st["sg0"] == 0
    )


def test_sg_wiring_and_gating() -> None:
    h = _hsrc()
    assert "static bool tx_sg;" in h and "module_param(tx_sg, bool, 0444);" in h
    pr = fx._extract_c_func(h, "usb_dbc_probe")
    gate = pr[
        pr.index("priv->tx_sg_on = tx_sg") : pr.index("if (tx_sg && !priv->tx_sg_on)")
    ]
    for cond in (
        "use_v5",
        "crc_mode == DBC_NET_V5_CRC_FULL",
        "sg_tablesize >= DBC_TX_SG_ENTS",
        "no_sg_constraint",
    ):
        assert cond in gate, cond
    x5 = fx._extract_c_func(h, "usb_dbc_v5_start_xmit")
    assert x5.index("if (gso && priv->tx_sg_on) {") < x5.index(
        "spin_lock_irqsave(&priv->tx_lock, flags);"
    )
    assert "if (ret != -EAGAIN)\n\t\t\tgoto drop;" in x5
    # the linear path forgets any SG table the URB carried before
    sub = fx._extract_c_func(h, "dbc_submit_tx_locked")
    assert "slot->urb->sg = NULL;" in sub and "slot->urb->num_sgs = 0;" in sub
    assert "slot->urb->num_mapped_sgs = 0;" in sub
    assert "URB_NO_TRANSFER_DMA_MAP | URB_ZERO_PACKET" in sub
    # sg_table and headers are allocated once per URB at ifup, freed at ifdown
    alloc = fx._extract_c_func(h, "usb_dbc_alloc_rings")
    assert "sg_alloc_table(&slot->sg_table, DBC_TX_SG_ENTS," in alloc
    free = fx._extract_c_func(h, "usb_dbc_free_rings")
    assert "sg_free_table(&slot->sg_table);" in free and "dev_kfree_skb_any(slot->tx_skb);" in free


# ==========================================================================
# 5. Host RX page_pool attribution + urb_size alignment
# ==========================================================================


def test_host_rx_pool_size_param_and_attribution_counters() -> None:
    h = _hsrc()
    assert "static unsigned int rx_pool_size;" in h
    pc = fx._extract_c_func(h, "usb_dbc_v5_rx_pool_create")
    assert "pp.pool_size = rx_pool_size ?" in pc and "priv->rx_urb_count * 2U;" in pc
    assert "DBC_MAX_RX_POOL_SIZE)" in pc and "#define DBC_MAX_RX_POOL_SIZE\t1024U" in h
    gs = fx._extract_c_func(h, "usb_dbc_get_stats")
    assert "pps.alloc_stats.slow + pps.alloc_stats.slow_high_order" in gs
    assert "ring_full = pps.recycle_stats.ring_full;" in gs


def test_host_urb_size_is_a_whole_number_of_bulk_packets() -> None:
    pr = fx._extract_c_func(_hsrc(), "usb_dbc_probe")
    assert "clamped_urb_sz = rounddown(clamp_t(unsigned int, urb_size," in pr
    assert "DBC_MAX_PACKET);" in pr
    for v in (4096, 5000, 65536, 65537, 100000, 262144, 999999):
        clamped = min(max(v, 4096), 262144)
        assert (
            clamped - clamped % 1024
        ) % 1024 == 0 and clamped - clamped % 1024 >= 4096


def test_target_tso_superframe_always_fits_the_host_rx_carry() -> None:
    """Every target TD <= 64 KiB fits any legal host urb_size (multi-URB carry)."""
    h, t = _hsrc(), DBGNET_H.read_text(encoding="utf-8")
    assert (
        "#define DBC_NET_V5_MAX_SF\t\t65536U" in t
        and "#define DBC_NET_V5_MAX_SF\t\t65536U" in h
    )
    alloc = fx._extract_c_func(h, "usb_dbc_alloc_rings")
    assert "max_frame = max_t(size_t, max_frame, DBC_NET_V5_MAX_SF);" in alloc
    assert "priv->rx_carry_cap = priv->urb_buf_size + max_frame + 64U;" in alloc
    assert "netif_set_tso_max_size(ndev, DBC_NET_V5_MAX_L3);" in _tsrc()


def test_patch_0002_in_sync_and_kbuild_markers() -> None:
    if not shutil.which("git"):
        pytest.skip("git not available")
    tool = REPO_ROOT / "driver" / "target" / "scripts" / "sync-dbgnet-patch.py"
    r = subprocess.run(
        ["python3", "-I", str(tool), "--check"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 0 and "IN-SYNC" in r.stdout, r.stdout + r.stderr
