# SPDX-License-Identifier: GPL-2.0-only
"""p0-integrity: Target -> Host USB-C DbC framing integrity (framing-splice RCA fix).

Covers the two defects the framing-splice RCA identified, each driven through the
REAL driver code compiled into userspace harnesses, and each run against the
pre-fix base commit as a negative control (RED) beside this tree (GREEN):

  1. Host usb_dbc_net v4 RX spliced a record that a terminating short packet
     had truncated onto the next transfer: real usb_dbc_rx_complete() +
     usb_dbc_napi_poll() fed URB completions exactly as xHCI delivers them.
  2. Deferred L4 checksums (NETIF_F_HW_CSUM / F_NEEDS_CSUM): a receiver
     installed CHECKSUM_PARTIAL (or computed a checksum) over bytes that
     crossed the USB link. F_NEEDS_CSUM is now rejected fail-closed.

Plus the Target TX completion audit (residual on short TX, no-op on recognized
transfer errors) through the real dbc_net_complete_tx_event(), a no-splice
fuzz over random truncations / holes / header damage, the ethtool -S index
contract, and the minimal-fast Phase 3 kconfig enablers.
"""

from __future__ import annotations

import os
import random
import re
import shutil
import struct
import subprocess
from pathlib import Path

import _usbc_harness as dmar
import _usbc_harness as fr
import _usbc_harness as p2c
import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
HOST_C = REPO_ROOT / "driver" / "host" / "usb_dbc_net.c"
KDIR = REPO_ROOT / "driver" / "target"
DBGNET_C = KDIR / "xhci-dbgnet.c"
DBGNET_H = KDIR / "xhci-dbgnet.h"
BUILD_SH = KDIR / "scripts" / "build-linux-image-usbc.sh"
PARITY_SH = REPO_ROOT / "scripts" / "check-wire-parity.sh"
SYNC_TOOL = KDIR / "scripts" / "sync-dbgnet-patch.py"
GIT = shutil.which("git")
GCC = shutil.which("gcc") or shutil.which("cc")
# origin/main before p0-integrity: the pre-fix negative control
BASE_COMMIT = "2f813cff"

EPROTO, EINVAL, EMSGSIZE, EBADMSG = 71, 22, 90, 74


def _git_show(rel: str) -> str | None:
    if not GIT:
        return None
    r = subprocess.run(
        [GIT, "-C", str(REPO_ROOT), "show", f"{BASE_COMMIT}:{rel}"],
        capture_output=True,
        text=True,
        check=False,
    )
    return r.stdout if r.returncode == 0 else None


# --------------------------------------------------------------------------
# wire builders (independent Python reference)
# --------------------------------------------------------------------------


def _ipv4_udp(seq: int, size: int) -> bytes:
    """IPv4/UDP packet of exactly `size` bytes with a seq-derived payload."""
    assert size >= 28
    rnd = random.Random(seq)
    payload = bytes(rnd.getrandbits(8) for _ in range(size - 28))
    udp = struct.pack("!HHHH", 4000 + (seq & 0xFF), 5201, size - 20, 0) + payload
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        size,
        seq & 0xFFFF,
        0,
        64,
        17,
        0,
        bytes([10, 255, 20, 37]),
        bytes([10, 255, 20, 38]),
    )
    return ip + udp


def _v4(
    pkt: bytes,
    *,
    fl: int = 0,
    rsv: int = 0,
    gso: int = 0,
    cs: int = 0,
    co: int = 0,
    plen: int | None = None,
) -> bytes:
    n = len(pkt) if plen is None else plen
    return struct.pack("!HIBBHHH", 0x5543, n, fl, rsv, gso, cs, co) + pkt


def _v3(pkt: bytes) -> bytes:
    return b"\x55\x42" + struct.pack("!H", len(pkt)) + pkt


def _td_urbs(td: bytes, cap: int) -> list[bytes]:
    """IN URB completions USB produces for one TD into `cap`-byte URBs
    (cap is a wMaxPacketSize multiple): full URBs, then the short remainder,
    or a ZLP completion when the TD is a 1024 multiple ending on a full URB."""
    out, off = [], 0
    while len(td) - off >= cap:
        out.append(td[off : off + cap])
        off += cap
    rem = len(td) - off
    if rem > 0 or len(td) % 1024 == 0:
        out.append(td[off:])
    return out


def _urb_lines(urbs: list[bytes], *, status: int = 0, poll: int = 64) -> str:
    return "".join(f"urb {status} {u.hex()}\npoll {poll}\n" for u in urbs)


# --------------------------------------------------------------------------
# host harness: real usb_dbc_rx_complete() + usb_dbc_napi_poll()
# --------------------------------------------------------------------------

HOST_EXTRA_SHIM = r"""
typedef unsigned int gfp_t;
#define rcu_read_lock() do { } while (0)
#define rcu_read_unlock() do { } while (0)
static int g_napi_sched, g_resubmits, g_parked;
static inline void napi_schedule(struct napi_struct *n) { (void)n; g_napi_sched++; }
static inline bool napi_complete_done(struct napi_struct *n, int w) { (void)n; (void)w; return true; }
static inline void xdp_do_flush(void) { }
static inline void schedule_work(struct work_struct *w) { (void)w; }
static inline void schedule_delayed_work(struct delayed_work *w, unsigned long j) { (void)w; (void)j; }
static inline unsigned long msecs_to_jiffies(unsigned int m) { return m; }
"""

HOST_STUBS = r"""
static int usb_dbc_submit_rx_slot(struct usb_dbc_net *priv, struct dbc_urb_slot *slot, gfp_t f)
{ (void)priv; (void)slot; (void)f; g_resubmits++; return 0; }
static void usb_dbc_park_rx_slot(struct usb_dbc_net *priv, struct dbc_urb_slot *slot)
{ (void)priv; (void)slot; g_parked++; }
"""

HOST_P0_MAIN = r"""
#define NURB 8
static struct usb_dbc_net PR;
static struct net_device ND;
static struct dbc_urb_slot RS[NURB];
static struct urb RU[NURB];
static u8 RB[NURB][65536];
static char line[1 << 20];

int main(int argc, char **argv)
{
	unsigned int next = 0, cap, hl;
	int v4;

	if (argc < 3) return 2;
	v4 = !strcmp(argv[1], "v4");
	cap = (unsigned int)atoi(argv[2]);
	hl = v4 ? 14U : 4U;
	/* usb_dbc_net_probe(): max_mtu = min(DBC_MAX_MTU, urb_buf_size - hdr) */
	ND.mtu = 16384; ND.max_mtu = cap - hl < 65500U ? cap - hl : 65500U; ND.carrier = 1;
	PR.netdev = &ND; g_napi_dev = &ND; PR.is_v4 = v4; PR.urb_buf_size = cap;
#ifdef P0_NEW
	PR.napi_enabled = true;
#endif
	PR.rx_carry_cap = cap + hl + ND.max_mtu + 64U; PR.rx_carry = calloc(1, PR.rx_carry_cap);
	INIT_LIST_HEAD(&PR.rx_done_list); INIT_LIST_HEAD(&PR.rx_parked_list); INIT_LIST_HEAD(&PR.tx_free_list);
	for (unsigned int i = 0; i < NURB; i++) {
		RS[i].priv = &PR; RS[i].urb = &RU[i]; RS[i].buf = RB[i]; RS[i].buf_size = cap;
		INIT_LIST_HEAD(&RS[i].list);
		RU[i].context = &RS[i]; RU[i].transfer_buffer = RB[i]; RU[i].transfer_buffer_length = (int)cap;
	}
	cur = "p0";
	while (fgets(line, sizeof(line), stdin)) {
		int st, off = 0, b;
		if (sscanf(line, "urb %d %n", &st, &off) == 1) {
			struct dbc_urb_slot *s = &RS[next++ % NURB];
			s->urb->actual_length = (u32)unhex(line + off, s->buf);
			s->urb->status = st;
			usb_dbc_rx_complete(s->urb);
		} else if (sscanf(line, "poll %d", &b) == 1) {
			printf("p0.poll work=%d\n", usb_dbc_napi_poll(&PR.napi, b));
		}
	}
	printf("p0.cnt rx_packets=%lld rx_errors=%lld rx_frame_errors=%lld",
	       PR.rx_packets.counter, PR.rx_errors.counter, PR.rx_frame_errors.counter);
#ifdef P0_NEW
	printf(" rx_short_trunc_drops=%lld rx_v4_flag_drops=%lld rx_v4_len_mismatch=%lld carry=%zu desync=%d",
	       PR.rx_short_trunc_drops.counter, PR.rx_v4_flag_drops.counter,
	       PR.rx_v4_len_mismatch.counter, PR.rx_carry_len, PR.rx_v4_desync);
#endif
	printf("\n");
	return 0;
}
"""

NEW_HOST_FUNCS = fr.HOST_FUNCS + ("usb_dbc_rx_complete", "usb_dbc_napi_poll")
# pre-fix source: the checksum helpers sit where the strict gate sits now
OLD_HOST_FUNCS = tuple(
    m
    for n in fr.HOST_FUNCS
    if n
    not in (
        "dbc_v4_ip_len_ok",
        "usb_dbc_rx_v4_deliver",
        "usb_dbc_rx_v4_xfer",
        "usb_dbc_rx_deliver_skb",  # v5 tuning: Phase 5 GRO/netif_rx helper, absent pre-fix
        "usb_dbc_deliver_l3",  # v5: v5 metadata entry, absent pre-fix
    )
    for m in (
        ("dbc_v4_csum_meta_ok", "dbc_v4_csum_finish")
        if n == "dbc_v4_hdr_check"
        else (n,)
    )
) + ("usb_dbc_rx_complete", "usb_dbc_napi_poll")


def _host_source(src: str, *, new: bool) -> str:
    shim = fr.HOST_SHIM.replace(
        "struct urb { int status;", "struct urb { u32 actual_length; int status;"
    )
    assert "u32 actual_length;" in shim
    structs = (
        ("dbc_net_v4_hdr", "dbc_rx_meta", "dbc_urb_slot", "dbc_tx_spsc", "usb_dbc_net")
        if new
        else ("dbc_net_v4_hdr", "dbc_rx_meta", "dbc_urb_slot", "usb_dbc_net")
    )
    hstructs = "\n".join(fr._extract_struct(src, n) for n in structs)
    protos = (
        "static int usb_dbc_xdp_stage_locked(struct usb_dbc_net *priv, const u8 *data, u32 len);\n"
        "static void usb_dbc_xdp_flush_locked(struct usb_dbc_net *priv, bool flush);\n"
    )
    funcs = "\n".join(
        fr._extract_c_func(src, n) for n in (NEW_HOST_FUNCS if new else OLD_HOST_FUNCS)
    )
    return (
        ("#define P0_NEW 1\n" if new else "")
        + shim
        + HOST_EXTRA_SHIM
        + fr._host_defines(src)
        + "struct usb_dbc_net;\n"
        + hstructs
        + protos
        + HOST_STUBS
        + (fr.HOST_V5_TRAPS if new else "")
        + funcs
        + HOST_P0_MAIN
    )


@pytest.fixture(scope="module")
def host_exe(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    if not GCC:
        pytest.skip("no C compiler available for the userspace driver harness")
    work = tmp_path_factory.mktemp("p0_host")
    exes = {
        "new": fr._cc(
            work, "host_new", _host_source(HOST_C.read_text(encoding="utf-8"), new=True)
        )
    }
    old = _git_show("infra/usbc-dkms/usb_dbc_net/usb_dbc_net.c")
    if old is not None:
        exes["old"] = fr._cc(work, "host_old", _host_source(old, new=False))
    return exes


def _host(
    exes: dict[str, Path], which: str, mode: str, cap: int, stdin: str
) -> tuple[list[tuple[int, bytes]], dict[str, int]]:
    if which not in exes:
        pytest.skip(f"{BASE_COMMIT} not in this clone (negative control unavailable)")
    out = fr._run(exes[which], mode, str(cap), stdin=stdin)
    rx = []
    for ln in out.splitlines():
        if ln.startswith("p0.rx"):
            f = ln.split()
            rx.append((int(f[3].split("=")[1]), bytes.fromhex(f[6])))
    cnt = {
        k: int(v) for k, v in (kv.split("=") for kv in fr._kv(out, "p0.cnt").split())
    }
    return rx, cnt


# ==========================================================================
# 1. Short-packet truncation must never splice into the next transfer
# ==========================================================================

A = _ipv4_udp(1, 16384)
B = _ipv4_udp(2, 16384)
C = _ipv4_udp(3, 1400)
NEXT_HDR = bytes.fromhex("5543000040000000")  # next v4 record header, flags 0


def test_rca_header_prefix_is_the_next_frame_header() -> None:
    # framing-splice RCA: 18/35 bad envelopes started 55 43 00 00 40 00 01 00, i.e.
    # a v4 header (len 0x4000) of the following frame (then with flags 1)
    assert _v4(B)[:8] == NEXT_HDR
    assert _v4(B, fl=1)[:8] == bytes.fromhex("5543000040000100")


@pytest.mark.parametrize(
    "cut", [1024, 15426], ids=["exact_1KiB_short_urb", "rca_972B_short"]
)
def test_truncated_short_urb_then_next_frame_never_splices(
    host_exe: dict[str, Path], cut: int
) -> None:
    """A short IN completion ends the TD; its incomplete record is dropped and
    the next record (55 43 00 00 40 00 ..) is delivered clean, zero spliced bytes."""
    a_wire = _v4(A)
    urbs = [a_wire[:cut]] + _td_urbs(_v4(B), 65536) + _td_urbs(_v4(C), 65536)
    assert (
        len(urbs[0]) < 65536 and len(urbs[0]) == cut
    )  # completes short (or 1 KiB + ZLP)
    rx, c = _host(host_exe, "new", "v4", 65536, _urb_lines(urbs))
    assert [p for _, p in rx] == [B, C]
    assert all(s == 0 for s, _ in rx)
    assert c["rx_short_trunc_drops"] == 1 and c["rx_packets"] == 2
    assert c["rx_v4_len_mismatch"] == 0 and c["carry"] == 0
    for _, p in rx:
        assert NEXT_HDR not in p


@pytest.mark.parametrize(
    "cut", [1024, 15426], ids=["exact_1KiB_short_urb", "rca_972B_short"]
)
def test_negative_control_base_commit_splices_next_header(
    host_exe: dict[str, Path], cut: int
) -> None:
    """Rule 7 positive control: the same probe says YES on the pre-fix code."""
    urbs = [_v4(A)[:cut]] + _td_urbs(_v4(B), 65536)
    rx, _ = _host(host_exe, "old", "v4", 65536, _urb_lines(urbs))
    assert rx, "pre-fix parser delivered nothing"
    spliced = rx[0][1]
    assert spliced != A and spliced != B
    assert spliced[: cut - 14] == A[: cut - 14]
    assert NEXT_HDR in spliced  # the RCA signature: next header inside payload


def test_hole_inside_one_td_drops_whole_td(host_exe: dict[str, Path]) -> None:
    # 1 KiB lost INSIDE a TD that still ends short: A prefix + all of B in one
    # completion. Bytes after the declared record end make every boundary in
    # the TD untrusted, so nothing in it is delivered.
    td = _v4(A)[:15360] + _v4(B)
    rx, c = _host(
        host_exe,
        "new",
        "v4",
        65536,
        _urb_lines([td]) + _urb_lines(_td_urbs(_v4(C), 65536)),
    )
    assert [p for _, p in rx] == [C]
    assert c["rx_v4_len_mismatch"] == 1 and c["rx_packets"] == 1
    rx_old, _ = _host(host_exe, "old", "v4", 65536, _urb_lines([td]))
    assert rx_old and NEXT_HDR in rx_old[0][1]  # pre-fix: spliced delivery


def test_probe_clamp_mirrored_by_harness() -> None:
    # the harness max_mtu must be the probe's, not a wider one (R1 lens)
    src = HOST_C.read_text(encoding="utf-8")
    assert re.search(
        r"netdev->max_mtu = min_t\(unsigned int, DBC_MAX_MTU,\s*priv->urb_buf_size - hdr_sz\);",
        src,
    )
    assert "cap - hl < 65500U ? cap - hl : 65500U" in HOST_P0_MAIN


@pytest.mark.parametrize("cap", [4096, 8192, 65536])
def test_records_up_to_max_mtu_and_zlp_delivered_intact(
    host_exe: dict[str, Path], cap: int
) -> None:
    mx = min(65500, cap - 14)
    pk = [
        _ipv4_udp(10, mx),  # largest record the probe advertises
        _ipv4_udp(11, 1000),
        _ipv4_udp(12, cap - 14 if cap - 14 <= mx else 4096 - 14),  # TD = full URB + ZLP
        _ipv4_udp(14, 28),
    ]
    urbs = [u for p in pk for u in _td_urbs(_v4(p), cap)]
    assert any(len(u) == 0 for u in urbs) or cap == 65536  # a real ZLP completion
    assert all(len(u) <= cap for u in urbs)  # no record spans URBs
    rx, c = _host(host_exe, "new", "v4", cap, _urb_lines(urbs))
    assert [p for _, p in rx] == pk
    assert c["rx_packets"] == len(pk) and c["rx_short_trunc_drops"] == 0
    assert (
        c["rx_v4_len_mismatch"] == 0 and c["rx_frame_errors"] == 0 and c["carry"] == 0
    )


def test_record_over_max_mtu_discarded_through_td_end(
    host_exe: dict[str, Path],
) -> None:
    # 12000 B cannot be valid behind 4096-byte URBs (max_mtu 4082): refused at
    # its header, the rest of its TD is discarded, then traffic resumes
    wire = _v4(_ipv4_udp(20, 12000))
    urbs = [wire[:4096], wire[4096:8192], wire[8192:]]
    rx, c = _host(
        host_exe,
        "new",
        "v4",
        4096,
        _urb_lines(urbs) + _urb_lines(_td_urbs(_v4(C), 4096)),
    )
    assert [p for _, p in rx] == [C] and c["rx_frame_errors"] == 1
    assert c["desync"] == 0 and c["carry"] == 0


def test_full_urb_record_held_until_its_zlp(host_exe: dict[str, Path]) -> None:
    """R1 lens: an exact full-URB record was delivered before its ZLP, so
    [4096, 22, 314] delivered [4082, 300] although bytes followed it."""
    rec = _ipv4_udp(5, 4096 - 14)
    nxt = _ipv4_udp(33, 300)
    full = _v4(rec)
    assert len(full) == 4096
    # nothing is delivered while the ZLP is outstanding
    rx, c = _host(host_exe, "new", "v4", 4096, _urb_lines([full]))
    assert rx == [] and c["carry"] == 4096
    # the ZLP proves the TD ended with the record
    rx, c = _host(host_exe, "new", "v4", 4096, _urb_lines([full, b"", _v4(nxt)]))
    assert [p for _, p in rx] == [rec, nxt] and c["rx_v4_len_mismatch"] == 0
    # 22 trailing bytes in the ZLP's place: the whole TD is dropped
    rx, c = _host(host_exe, "new", "v4", 4096, _urb_lines([full, b"x" * 22, _v4(nxt)]))
    assert [p for _, p in rx] == [nxt]
    assert c["rx_v4_len_mismatch"] == 1 and c["rx_packets"] == 1 and c["carry"] == 0
    # same at the largest URB: 65500 + 14 = 65514 is short, delivered at once
    big = _ipv4_udp(6, 65500)
    rx, c = _host(host_exe, "new", "v4", 65536, _urb_lines([_v4(big), _v4(nxt)]))
    assert [p for _, p in rx] == [big, nxt]
    # 65536 bytes behind a 65514-byte record: TD dropped, then the ZLP ends it
    rx, c = _host(
        host_exe,
        "new",
        "v4",
        65536,
        _urb_lines([_v4(big) + b"x" * 22, b"", _v4(nxt)]),
    )
    assert [p for _, p in rx] == [nxt] and c["rx_v4_len_mismatch"] == 1


def test_lost_zlp_after_full_urb_record_drops_merged_td(
    host_exe: dict[str, Path],
) -> None:
    # TD = 4096 ends on a full URB; its ZLP is lost so the next TD's bytes
    # arrive where the ZLP belonged. The held record is never delivered (its
    # end is unproven), the merged TD is dropped, then traffic resumes.
    a = _ipv4_udp(30, 4096 - 14)
    d = _ipv4_udp(31, 700)
    urbs = [_v4(a)] + _td_urbs(_v4(C), 4096) + _td_urbs(_v4(d), 4096)
    rx, c = _host(host_exe, "new", "v4", 4096, _urb_lines(urbs))
    assert [p for _, p in rx] == [d]
    assert c["rx_v4_len_mismatch"] == 1 and c["desync"] == 0


def test_bad_header_discards_to_td_end_without_magic_search(
    host_exe: dict[str, Path],
) -> None:
    # A damaged TD whose payload hides a perfectly valid-looking v4 record:
    # the pre-fix memchr() resync delivers that phantom; the fix never
    # searches payload for magic and drops through the TD end.
    phantom = _v4(_ipv4_udp(40, 600))
    td = b"\x00" * 100 + phantom + b"\x00" * 3000
    urbs = _td_urbs(td, 4096)
    rx, c = _host(
        host_exe,
        "new",
        "v4",
        4096,
        _urb_lines(urbs) + _urb_lines(_td_urbs(_v4(C), 4096)),
    )
    assert [p for _, p in rx] == [C] and c["rx_frame_errors"] == 1
    # a bad header on a FULL URB keeps discarding through the following URBs of that TD
    td2 = b"\xab" * 4096 + phantom + b"\x00" * 50
    rx, c = _host(
        host_exe,
        "new",
        "v4",
        4096,
        _urb_lines(_td_urbs(td2, 4096)) + _urb_lines(_td_urbs(_v4(C), 4096)),
    )
    assert [p for _, p in rx] == [C] and c["desync"] == 0
    rx_old, _ = _host(host_exe, "old", "v4", 4096, _urb_lines(urbs))
    assert [p for _, p in rx_old] == [_ipv4_udp(40, 600)]  # pre-fix: phantom delivered


EMBEDDED = _ipv4_udp(40, 600)
NEXT300 = _ipv4_udp(33, 300)


def _eproto_tail_lines() -> str:
    """R1 lens repro: full URB, -EPROTO partial, then the damaged TD's tail
    whose bytes hold a valid-looking 600-byte record, then a clean 300."""
    wire = _v4(_ipv4_udp(50, 8192 + 600))[:8192] + _v4(EMBEDDED)
    return (
        _urb_lines([wire[:4096]])
        + _urb_lines([wire[4096:6000]], status=-EPROTO)
        + _urb_lines([wire[8192:]])
        + _urb_lines(_td_urbs(_v4(NEXT300), 4096))
    )


def test_urb_error_mid_td_never_splices(host_exe: dict[str, Path]) -> None:
    wire = _v4(_ipv4_udp(50, 12000))
    lines = (
        _urb_lines([wire[:4096]])
        + _urb_lines([wire[4096:6000]], status=-71)  # -EPROTO, partial data
        + _urb_lines([wire[8192:]])  # tail of the same TD
        + _urb_lines(_td_urbs(_v4(C), 4096))
    )
    rx, c = _host(host_exe, "new", "v4", 4096, lines)
    assert [p for _, p in rx] == [C]
    assert c["rx_errors"] == 1 and c["carry"] == 0


def test_urb_error_tail_with_embedded_record_never_delivered(
    host_exe: dict[str, Path],
) -> None:
    rx, c = _host(host_exe, "new", "v4", 4096, _eproto_tail_lines())
    assert [len(p) for _, p in rx] == [300]
    assert [p for _, p in rx] == [NEXT300]
    assert all(p != EMBEDDED for _, p in rx)  # zero phantom 600-byte packets
    assert c["rx_errors"] == 1 and c["rx_packets"] == 1
    assert c["desync"] == 0 and c["carry"] == 0


def test_negative_control_r1_resync_delivers_embedded_phantom(
    tmp_path: Path,
) -> None:
    """Rule 7: with R1's resync (desync cleared on a URB error) the same
    probe delivers the 600-byte phantom from the damaged TD's tail."""
    if not GCC:
        pytest.skip("no C compiler available for the userspace driver harness")
    src = HOST_C.read_text(encoding="utf-8")
    new = "\tpriv->rx_v4_desync = priv->is_v4;\n"
    assert src.count(new) == 1
    r1 = src.replace(new, "\tpriv->rx_v4_desync = false;\n")
    exe = {"r1": fr._cc(tmp_path, "host_r1", _host_source(r1, new=True))}
    rx, _ = _host(exe, "r1", "v4", 4096, _eproto_tail_lines())
    assert [p for _, p in rx] == [EMBEDDED, NEXT300]


def test_urb_error_at_td_end_drops_through_next_proven_boundary(
    host_exe: dict[str, Path],
) -> None:
    # the errored URB may itself have ended its TD: the next TD (full URB +
    # ZLP) is then dropped too, fail-closed, and the ZLP resynchronizes
    a = _ipv4_udp(51, 4096 - 14)
    lines = (
        _urb_lines([_v4(C)[:700]], status=-EPROTO)
        + _urb_lines([_v4(a), b""])
        + _urb_lines([_v4(NEXT300)])
    )
    rx, c = _host(host_exe, "new", "v4", 4096, lines)
    assert [p for _, p in rx] == [NEXT300] and c["desync"] == 0
    # an error while a full-URB record awaits its ZLP drops that record
    lines = (
        _urb_lines([_v4(a)])
        + _urb_lines([b"\x00" * 10], status=-EPROTO)
        + _urb_lines([b""])
        + _urb_lines([_v4(NEXT300)])
    )
    rx, c = _host(host_exe, "new", "v4", 4096, lines)
    assert [p for _, p in rx] == [NEXT300]
    assert c["rx_frame_errors"] == 1 and c["rx_errors"] == 1


def test_budget_never_strands_or_reorders_records(host_exe: dict[str, Path]) -> None:
    pk = [_ipv4_udp(60 + i, 300 + 97 * i) for i in range(8)]
    lines = (
        "".join(f"urb 0 {_v4(p).hex()}\n" for p in pk)
        + "poll 3\npoll 3\npoll 1\npoll 64\n"
    )
    rx, c = _host(host_exe, "new", "v4", 65536, lines)
    assert [p for _, p in rx] == pk and c["rx_packets"] == 8


# ==========================================================================
# 2. F_NEEDS_CSUM / non-zero header fields are rejected fail-closed
# ==========================================================================


@pytest.mark.parametrize(
    ("fields", "counter"),
    [
        (
            {"fl": 1, "cs": 20, "co": 6},
            "rx_v4_flag_drops",
        ),  # valid-looking F_NEEDS_CSUM
        ({"fl": 0x80}, "rx_v4_flag_drops"),  # unknown flag
        ({"rsv": 1}, "rx_frame_errors"),
        ({"gso": 1448}, "rx_frame_errors"),
        ({"cs": 20}, "rx_frame_errors"),  # csum metadata without the flag
    ],
)
def test_peer_frame_with_flags_or_metadata_rejected(
    host_exe: dict[str, Path], fields: dict[str, int], counter: str
) -> None:
    bad = _v4(A, **fields)
    rx, c = _host(host_exe, "new", "v4", 65536, _urb_lines([bad, _v4(B)]))
    assert [p for _, p in rx] == [B]
    assert c[counter] == 1 and c["rx_packets"] == 1
    assert all(s == 0 for s, _ in rx)  # CHECKSUM_NONE only


def test_negative_control_base_commit_installs_checksum_partial(
    host_exe: dict[str, Path],
) -> None:
    rx, _ = _host(host_exe, "old", "v4", 65536, _urb_lines([_v4(A, fl=1, cs=20, co=6)]))
    assert rx and rx[0][0] == 3  # pre-fix: peer-claimed CHECKSUM_PARTIAL accepted


def test_ip_length_beyond_record_rejected(host_exe: dict[str, Path]) -> None:
    pkt = bytearray(_ipv4_udp(70, 1000))
    pkt[2:4] = struct.pack("!H", 1500)  # IPv4 tot_len claims more than the record
    rx, c = _host(host_exe, "new", "v4", 65536, _urb_lines([_v4(bytes(pkt)), _v4(C)]))
    assert [p for _, p in rx] == [C] and c["rx_frame_errors"] == 1


def test_v3_stream_semantics_unchanged_across_short_urbs(
    host_exe: dict[str, Path],
) -> None:
    # v3 peers (ttyDBC0) split records across arbitrary short transfers: a
    # short URB must NOT end a record there.
    stream = _v3(_ipv4_udp(80, 1500)) + _v3(_ipv4_udp(81, 900))
    urbs = [stream[:700], stream[700:1024], stream[1024:]]
    rx, c = _host(host_exe, "new", "v3", 65536, _urb_lines(urbs))
    assert [p for _, p in rx] == [_ipv4_udp(80, 1500), _ipv4_udp(81, 900)]
    assert c["rx_short_trunc_drops"] == 0


# ==========================================================================
# 3. No-splice fuzz: every delivered packet is byte-identical to one sent
# ==========================================================================


def _fuzz_stream(seed: int, cap: int) -> tuple[str, list[bytes], set[int]]:
    rnd = random.Random(seed)
    lines, sent, faulted = [], [], set()
    for i in range(60):
        size = rnd.choice(
            [28, 40, 576, 1400, 1490, 4096 - 14, 8192 - 14, 9000, 16384, 30000]
        )
        pkt = _ipv4_udp(seed * 1000 + i, min(size, 65500, cap - 14))
        sent.append(pkt)
        wire = bytearray(_v4(pkt))
        fault = rnd.random()
        if fault < 0.15:  # truncation (short packet ends the TD early)
            wire = wire[: rnd.randrange(1, len(wire))]
            faulted.add(i)
        elif fault < 0.25:  # hole inside the TD
            a = rnd.randrange(0, len(wire) - 1)
            wire = wire[:a] + wire[a + rnd.randrange(1, min(4096, len(wire) - a) + 1) :]
            faulted.add(i)
        elif fault < 0.30:  # header damage
            wire[rnd.randrange(0, 14)] ^= 1 << rnd.randrange(8)
            faulted.add(i)
        elif fault < 0.33:  # legacy F_NEEDS_CSUM
            wire[6] = 1
            faulted.add(i)
        elif fault < 0.38:  # URB error mid-TD, the TD's tail lands in the next URB
            cut = rnd.randrange(1, len(wire))
            lines.append(f"urb -{EPROTO} {bytes(wire[:cut]).hex()}\npoll 64\n")
            lines.append(f"urb 0 {bytes(wire[cut:]).hex()}\npoll 64\n")
            faulted.add(i)
            continue
        urbs = _td_urbs(bytes(wire), cap) if wire else [b""]
        for u in urbs:
            lines.append(f"urb 0 {u.hex()}\npoll 64\n")
    return "".join(lines), sent, faulted


@pytest.mark.parametrize("seed", [1, 2, 3, 4])
@pytest.mark.parametrize("cap", [4096, 65536])
def test_fuzz_zero_spliced_bytes_and_clean_tds_delivered(
    host_exe: dict[str, Path], seed: int, cap: int
) -> None:
    lines, sent, faulted = _fuzz_stream(seed, cap)
    rx, c = _host(host_exe, "new", "v4", cap, lines)
    got = [p for _, p in rx]
    sent_set = set(sent)
    assert all(p in sent_set for p in got), "spliced/fabricated packet delivered"
    assert all(s == 0 for s, _ in rx)
    clean = [p for i, p in enumerate(sent) if i not in faulted]
    assert got == clean  # every clean TD delivered, in order, nothing else
    assert c["rx_packets"] == len(clean)


def test_fuzz_negative_control_base_commit_delivers_spliced_bytes(
    host_exe: dict[str, Path],
) -> None:
    lines, sent, _ = _fuzz_stream(1, 65536)
    rx, _ = _host(host_exe, "old", "v4", 65536, lines)
    sent_set = set(sent)
    assert any(p not in sent_set for _, p in rx)


# ==========================================================================
# 4. Target TX completion audit (real dbc_net_complete_tx_event)
# ==========================================================================

TX_P0_MAIN = r"""
static void res(const char *name)
{
	printf("%s inflight=%u pkts=%llu errs=%llu residual=%llu warns=%d inter=%llu\n",
	       name, p.tx_inflight, (unsigned long long)p.tx_packets,
	       (unsigned long long)p.tx_errors, (unsigned long long)p.tx_evt_short_residual,
	       g_warns, (unsigned long long)p.tx_evt_intermediate);
}

static int noops(union xhci_trb **t, int n)
{
	int k = 0;
	for (int i = 0; i < n; i++)
		k += TRB_FIELD_TO_TYPE(le32_to_cpu(t[i]->generic.field[3])) == TRB_TR_NOOP;
	return k;
}

static void own(const char *name, struct dbc_net_tx_slot *s)
{
	printf("%s halted=%d work=%d stops=%d unmaps=%d pages=%d freed=%d active=%d held=%d inflight=%u pkts=%llu errs=%llu\n",
	       name, dbc.eps[BULK_OUT].halted, g_mod_work, g_stops, g_unmaps, g_unmap_pages,
	       g_freed, s->active, p.tx_err_held, p.tx_inflight,
	       (unsigned long long)p.tx_packets, (unsigned long long)p.tx_errors);
}

/* R1 lens: SG TD fails while the xHC dequeue is pinned on the failing TRB. */
static dma_addr_t err_setup(unsigned int kind, int on_first, u32 comp,
			    union xhci_trb **t, int *n)
{
	dma_addr_t at;

	reset();
	dbc.dev = (struct device *)&p;  /* non-NULL: unmaps are performed */
	queue_td(kind);
	*n = tx_slots[0].nr_trbs;
	for (int i = 0; i < *n; i++)
		t[i] = tx_slots[0].trbs[i];
	at = on_first ? tx_slots[0].first_dma : tx_slots[0].last_dma;
	dbc_bulkout_ctx(&dbc)->deq = cpu_to_le64(at | 1U);
	dbc_net_complete_tx_event(&p, at, comp, 0, 64);
	return at;
}

static void err_case(const char *name, unsigned int kind, int on_first, u32 comp)
{
	union xhci_trb *t[32];
	char k[64];
	int n;
	dma_addr_t at = err_setup(kind, on_first, comp, t, &n);

	printf("%s_trbs n=%d noop=%d ioc_last=%d\n", name, n, noops(t, n),
	       !!(le32_to_cpu(t[n - 1]->generic.field[3]) & TRB_IOC));
	res(name);
	snprintf(k, sizeof(k), "%s_held", name);
	own(k, &tx_slots[0]);
	/* a repeat error event on the held TD changes nothing */
	dbc_net_complete_tx_event(&p, at, comp, 0, 64);
	snprintf(k, sizeof(k), "%s_repeat", name);
	own(k, &tx_slots[0]);
	/* the xHC executes past the TD: the terminal no-op's IOC completes */
	dbc_net_complete_tx_event(&p, tx_slots[0].last_dma, COMP_SUCCESS, 0, 64);
	snprintf(k, sizeof(k), "%s_resumed", name);
	own(k, &tx_slots[0]);
	/* a duplicate of that completion never reclaims twice */
	dbc_net_complete_tx_event(&p, tx_slots[0].last_dma, COMP_SUCCESS, 0, 64);
	snprintf(k, sizeof(k), "%s_dup", name);
	own(k, &tx_slots[0]);
	/* restart: the next TD queues behind and completes as sent */
	queue_td(3);
	dbc_net_complete_tx_event(&p, tx_slots[1].last_dma, COMP_SUCCESS, 0, 64);
	snprintf(k, sizeof(k), "%s_restart", name);
	own(k, &tx_slots[1]);

	/* quiesced teardown reclaims a held TD exactly once */
	err_setup(kind, on_first, comp, t, &n);
	dbc_net_drain_slots_locked(&p);
	snprintf(k, sizeof(k), "%s_drain", name);
	own(k, &tx_slots[0]);
	dbc_net_drain_slots_locked(&p);
	snprintf(k, sizeof(k), "%s_drain2", name);
	own(k, &tx_slots[0]);
}

/* A later TD's completion proves the xHC left the held TD (TDs run in order). */
static void later_td(void)
{
	reset();
	dbc.dev = (struct device *)&p;
	queue_td(0);
	queue_td(3);
	dbc_net_complete_tx_event(&p, tx_slots[0].first_dma, COMP_USB_TRANSACTION_ERROR, 0, 64);
	dbc_net_complete_tx_event(&p, tx_slots[1].last_dma, COMP_SUCCESS, 0, 64);
	own("later_td", &tx_slots[0]);
}

/*
 * R2 Codex: a STALL on a TD already held by a transaction/babble error, with
 * the dequeue still pinned on the failing TRB and the TRB's original 56 B
 * residual. The no-op conversion zeroed the TRB length, so the spurious-stall
 * proof cannot match; the slot must stay held until quiesced drain.
 */
static void stall_after_err(const char *name, u32 comp)
{
	union xhci_trb *t[32];
	char k[64];
	int n;
	dma_addr_t at = err_setup(0, 1, comp, t, &n);

	dbc_net_complete_tx_event(&p, at, COMP_STALL_ERROR, 56, 64);
	snprintf(k, sizeof(k), "%s_stall", name);
	own(k, &tx_slots[0]);
	dbc_net_drain_slots_locked(&p);
	snprintf(k, sizeof(k), "%s_stall_drain", name);
	own(k, &tx_slots[0]);
	dbc_net_drain_slots_locked(&p);
	snprintf(k, sizeof(k), "%s_stall_drain2", name);
	own(k, &tx_slots[0]);
}

int main(void)
{
	reset(); queue_td(1);
	dbc_net_complete_tx_event(&p, tx_slots[0].last_dma, COMP_SHORT_PACKET, 1024, 64);
	res("short_res");
	reset(); queue_td(1);
	dbc_net_complete_tx_event(&p, tx_slots[0].last_dma, COMP_SHORT_PACKET, 0, 64);
	res("short_zero");
	reset(); queue_td(1);
	dbc_net_complete_tx_event(&p, tx_slots[0].last_dma, COMP_SUCCESS, 512, 64);
	res("success_res");
	reset(); queue_td(0);
	dbc_net_complete_tx_event(&p, tx_slots[0].first_dma, COMP_SHORT_PACKET, 100, 64);
	res("short_inter");
	reset(); queue_td(2);  /* 2048 B: data TD + separate ZLP TD */
	dbc_net_complete_tx_event(&p, tx_slots[0].last_dma, COMP_SUCCESS, 0, 64);
	res("zlp_ok");
	err_case("xact_inter", 0, 1, COMP_USB_TRANSACTION_ERROR);
	err_case("trberr_last", 1, 0, COMP_TRB_ERROR);
	err_case("babble_inter", 0, 1, COMP_BABBLE_DETECTED_ERROR);
	later_td();
	stall_after_err("xact", COMP_USB_TRANSACTION_ERROR);
	stall_after_err("babble", COMP_BABBLE_DETECTED_ERROR);
	return 0;
}
"""


TX_DRAIN_SHIM = r"""
#define page_pool_put_full_page(pp, pg, d) ((void)(pp), (void)(pg), (void)(d))
/* v5: no v5 superframe is ever open in this v3/v4 TX harness */
static void dbc_net_v5_tx_discard_locked(struct xhci_dbc_net *p) { (void)p; }
"""


def _tx_source(c: str) -> str:
    helpers = "".join(dmar._c_func(c, n) for n in p2c.HELPER_FUNCS)
    fixed = "".join(
        dmar._c_func(c, n) for n in p2c.FIXED_FUNCS + ("dbc_net_drain_slots_locked",)
    )
    prefix = p2c.BURST_MAIN.split("int main(void)", 1)[0]
    return (
        dmar.SHIM
        + dmar.TX_HARNESS_PRE
        + TX_DRAIN_SHIM
        + helpers
        + fixed
        + prefix
        + TX_P0_MAIN
    )


@pytest.fixture(scope="module")
def tx_new(tmp_path_factory: pytest.TempPathFactory) -> dict[str, str]:
    return dmar._build_and_run(
        tmp_path_factory.mktemp("p0_tx_new"),
        _tx_source(DBGNET_C.read_text(encoding="utf-8")),
        standalone_hdr=True,
    )


@pytest.fixture(scope="module")
def tx_old(tmp_path_factory: pytest.TempPathFactory) -> dict[str, str]:
    old = _git_show("infra/usbc-kernel-boylenet/src/xhci-dbgnet.c")
    if old is None:
        pytest.skip(f"{BASE_COMMIT} not in this clone")
    return dmar._build_and_run(
        tmp_path_factory.mktemp("p0_tx_old"), _tx_source(old), standalone_hdr=True
    )


def _kvs(s: str) -> dict[str, int]:
    return {k: int(v) for k, v in (kv.split("=") for kv in s.split())}


def test_tx_short_completion_residual_counted_and_failed(
    tx_new: dict[str, str],
) -> None:
    assert _kvs(tx_new["short_res"]) == {
        "inflight": 0,
        "pkts": 0,
        "errs": 1,
        "residual": 1,
        "warns": 1,
        "inter": 0,
    }
    # no residual: unchanged success path
    assert _kvs(tx_new["short_zero"]) == {
        "inflight": 0,
        "pkts": 1,
        "errs": 0,
        "residual": 0,
        "warns": 0,
        "inter": 0,
    }
    # XHCI_TRUST_TX_LENGTH quirk: counted + logged, still a sent packet
    assert _kvs(tx_new["success_res"]) == {
        "inflight": 0,
        "pkts": 1,
        "errs": 0,
        "residual": 1,
        "warns": 1,
        "inter": 0,
    }
    # short on a non-terminal TRB: visible, nothing retired early
    assert _kvs(tx_new["short_inter"]) == {
        "inflight": 1,
        "pkts": 0,
        "errs": 0,
        "residual": 1,
        "warns": 1,
        "inter": 1,
    }
    assert (
        _kvs(tx_new["zlp_ok"])["pkts"] == 1 and _kvs(tx_new["zlp_ok"])["residual"] == 0
    )


def test_tx_negative_control_base_commit_swallowed_short_tx(
    tx_old: dict[str, str],
) -> None:
    kv = _kvs(tx_old["short_res"])
    assert (
        kv["pkts"] == 1 and kv["errs"] == 0 and kv["residual"] == 0 and kv["warns"] == 0
    )
    assert _kvs(tx_old["short_inter"])["warns"] == 0


TX_ERR_CASES = ["xact_inter", "trberr_last", "babble_inter"]


@pytest.mark.parametrize("case", TX_ERR_CASES)
def test_tx_error_noops_td_and_keeps_terminal_ioc(
    tx_new: dict[str, str], case: str
) -> None:
    n = _kvs(tx_new[f"{case}_trbs"])
    assert n["n"] >= 1 and n["noop"] == n["n"] and n["ioc_last"] == 1


@pytest.mark.parametrize("case", TX_ERR_CASES)
def test_tx_error_retains_dma_and_skb_until_xhc_moves_past(
    tx_new: dict[str, str], case: str
) -> None:
    """R1 lens: dequeue pinned on the failing TRB; nothing is unmapped or
    freed, the queue stops and the halt handling is kicked."""
    sg = case != "trberr_last"  # kind 0: linear head + 2 frag page maps
    held = _kvs(tx_new[f"{case}_held"])
    assert held == {
        "halted": 1,
        "work": 1,
        "stops": 1,
        "unmaps": 0,
        "pages": 0,
        "freed": 0,
        "active": 1,
        "held": 1,
        "inflight": 1,
        "pkts": 0,
        "errs": 1,
    }
    assert _kvs(tx_new[case])["inflight"] == 1
    assert _kvs(tx_new[f"{case}_repeat"]) == {**held, "work": 1, "stops": 1}
    # reclaimed once the terminal completion proves the xHC left the TD:
    # every map paired with its own unmap call, skb freed once, counted once
    done = {
        **held,
        "unmaps": 3 if sg else 0,
        "pages": 2 if sg else 0,
        "freed": 1,
        "active": 0,
        "held": 0,
        "inflight": 0,
    }
    assert _kvs(tx_new[f"{case}_resumed"]) == done
    assert _kvs(tx_new[f"{case}_dup"]) == done
    restart = _kvs(tx_new[f"{case}_restart"])
    assert restart["pkts"] == 1 and restart["errs"] == 1 and restart["inflight"] == 0
    assert restart["freed"] == 2 and restart["held"] == 0


@pytest.mark.parametrize("case", TX_ERR_CASES)
def test_tx_error_held_td_reclaimed_once_on_quiesce(
    tx_new: dict[str, str], case: str
) -> None:
    sg = case != "trberr_last"
    d1 = _kvs(tx_new[f"{case}_drain"])
    assert d1["unmaps"] == (3 if sg else 0) and d1["pages"] == (2 if sg else 0)
    assert d1["freed"] == 1 and d1["active"] == 0 and d1["held"] == 0
    assert d1["inflight"] == 0 and d1["errs"] == 1
    assert _kvs(tx_new[f"{case}_drain2"]) == d1


def test_tx_later_td_completion_reclaims_held_td_in_order(
    tx_new: dict[str, str],
) -> None:
    kv = _kvs(tx_new["later_td"])
    assert kv["inflight"] == 0 and kv["held"] == 0 and kv["active"] == 0
    assert kv["errs"] == 1 and kv["pkts"] == 1 and kv["freed"] == 2
    assert kv["unmaps"] == 3 and kv["pages"] == 2


@pytest.mark.parametrize("case", ["xact_inter", "babble_inter"])
def test_tx_error_negative_control_base_commit_released_live_td(
    tx_old: dict[str, str], case: str
) -> None:
    # Rule 7: pre-fix, the same probe sees the failed TD's TRBs left live and
    # its slot released while the xHC dequeue is still on the failing TRB
    o = _kvs(tx_old[f"{case}_trbs"])
    assert o["n"] >= 1 and o["noop"] == 0
    held = _kvs(tx_old[f"{case}_held"])
    assert held["active"] == 0 and held["freed"] == 1 and held["inflight"] == 0
    assert held["unmaps"] == 3 and held["pages"] == 0  # frag pages via unmap_single


def _r2_stall_source(c: str) -> str:
    """R2 kernel: the COMP_STALL_ERROR arm without the err_held hold."""
    head, tail = c.split("case COMP_STALL_ERROR:", 1)
    m = re.search(r"\t*if \(mslot->err_held\) \{.*?\n\t*\}\n", tail, re.S)
    assert m is not None and m.start() < tail.index("if (ep_ctx &&")
    return head + "case COMP_STALL_ERROR:" + tail[: m.start()] + tail[m.end() :]


@pytest.fixture(scope="module")
def tx_r2(tmp_path_factory: pytest.TempPathFactory) -> dict[str, str]:
    return dmar._build_and_run(
        tmp_path_factory.mktemp("p0_tx_r2"),
        _tx_source(_r2_stall_source(DBGNET_C.read_text(encoding="utf-8"))),
        standalone_hdr=True,
    )


STALL_CASES = ["xact", "babble"]


@pytest.mark.parametrize("case", STALL_CASES)
def test_tx_stall_on_err_held_td_keeps_dma_and_skb(
    tx_new: dict[str, str], case: str
) -> None:
    """R2 Codex: STALL (56 B residual) on a held SG TD, dequeue pinned."""
    kv = _kvs(tx_new[f"{case}_stall"])
    assert kv["unmaps"] == 0 and kv["pages"] == 0 and kv["freed"] == 0
    assert kv["active"] == 1 and kv["held"] == 1 and kv["inflight"] == 1
    assert kv["halted"] == 1 and kv["stops"] >= 1 and kv["work"] >= 1
    assert kv["pkts"] == 0 and kv["errs"] == 1
    # quiesced drain reclaims it exactly once
    d1 = _kvs(tx_new[f"{case}_stall_drain"])
    assert d1["unmaps"] == 3 and d1["pages"] == 2 and d1["freed"] == 1
    assert d1["active"] == 0 and d1["held"] == 0 and d1["inflight"] == 0
    assert d1["errs"] == 1 and d1["pkts"] == 0
    assert _kvs(tx_new[f"{case}_stall_drain2"]) == d1


@pytest.mark.parametrize("case", STALL_CASES)
def test_tx_stall_negative_control_r2_released_held_td(
    tx_r2: dict[str, str], case: str
) -> None:
    # Rule 7: R2's STALL arm retires the held, still-pinned TD
    kv = _kvs(tx_r2[f"{case}_stall"])
    assert kv["active"] == 0 and kv["freed"] == 1
    assert kv["unmaps"] == 3 and kv["pages"] == 2


def test_tx_enqueue_refused_while_a_td_is_held() -> None:
    c = DBGNET_C.read_text(encoding="utf-8")
    t = dmar._c_func(c, "dbc_net_tx_enqueue_skb")
    g = t.index("if (unlikely(p->tx_err_held))")
    assert g < t.index("slot = &p->tx_slots[") and "netif_stop_queue(p->ndev);" in t[g:]
    assert "slot->map_kind[0] = DBC_NET_MAP_SINGLE;" in t
    assert "slot->map_kind[slot->nr_maps] = DBC_NET_MAP_PAGE;" in t
    x = dmar._c_func(c, "dbc_net_xdp_xmit_one")
    assert x.index("p->tx_err_held") < x.index("slot = &p->tx_slots[")
    u = dmar._c_func(c, "dbc_net_unmap_tx_slot")
    assert "dma_unmap_page(" in u and "slot->dma[i] &&" not in u
    ev = dmar._c_func(c, "dbc_net_complete_tx_event")
    assert "!p->tx_err_held && netif_queue_stopped(p->ndev)" in ev
    assert "p->tx_err_held = 0;" in dmar._c_func(c, "dbc_net_drain_slots_locked")


def test_tx_slot_reuse_guard_and_exact_length_before_dma() -> None:
    c = DBGNET_C.read_text(encoding="utf-8")
    t = dmar._c_func(c, "dbc_net_tx_enqueue_skb")
    assert t.index("if (unlikely(slot->active))") < t.index(
        "dbc_net_clear_tx_slot_meta(slot);"
    )
    assert "skb_has_frag_list(skb)" in t
    # p4a: the exact-length gate feeds sg_ok; !sg_ok copies the TD
    chk = t.index("sg_ok = likely(mapped == hdr_sz + l3_len);")
    assert t.index("mapped += slot->len[f];") < chk < t.index("dbc_net_emit_trb_chain(")
    assert chk < t.index("if (!sg_ok ||") < t.index("use_copy = true;", chk)
    x = dmar._c_func(c, "dbc_net_xdp_xmit_one")
    assert x.index("if (unlikely(slot->active))") < x.index(
        "dbc_net_clear_tx_slot_meta(slot);"
    )


# ==========================================================================
# 5. Interfaces: ethtool -S indexes, patch 0002, Phase 3 kconfig
# ==========================================================================


def _gstrings(src: str, name: str) -> list[str]:
    body = src.split(f"{name}[][ETH_GSTRING_LEN] = {{", 1)[1].split("};", 1)[0]
    return re.findall(r'"([a-z0-9_]+)"', body)


def test_ethtool_indexes_preserved_new_counters_appended() -> None:
    t = DBGNET_C.read_text(encoding="utf-8")
    names = _gstrings(t, "dbc_net_gstrings")
    assert names[:10] == [
        "tx_evt_intermediate",
        "tx_evt_stale",
        "tx_evt_unmatched",
        "tx_ring_full_stops",
        "wire_mode",
        "xdp_pass",
        "xdp_drop",
        "xdp_redirect",
        "xdp_xmit",
        "xdp_xmit_err",
    ]
    assert names[10:12] == ["tx_evt_short_residual", "rx_v4_flag_drops"]
    # v5 v5 counters are appended strictly after the p0-integrity ones
    assert names[12:21] == [
        "rx_superframes",
        "rx_subframes",
        "tx_superframes",
        "tx_subframes",
        "rx_page_pool_recycles",
        "rx_superframe_errors",
        "rx_v5_crc_err",
        "rx_v5_seq_gaps",
        "rx_v5_short_trunc_drops",
    ]
    # ... and the p4a ones strictly after those
    assert names[21:] == [
        "v5_crc_mode",
        "rx_v5_crc_mode_drops",
        "tx_td_bounce_pkts",
        "tx_td_align_copies",
        "tx_td_unaligned",
    ]
    st = dmar._c_func(t, "dbc_net_get_ethtool_stats")
    assert "data[4] = p->wire_mode;" in st
    assert f"data[{len(names) - 1}]" in st and f"data[{len(names)}]" not in st
    h = HOST_C.read_text(encoding="utf-8")
    hn = _gstrings(h, "usb_dbc_stats")
    assert hn[:5] == [
        "xdp_pass",
        "xdp_drop",
        "xdp_redirect",
        "xdp_xmit",
        "xdp_xmit_err",
    ]
    assert hn[5:8] == ["rx_short_trunc_drops", "rx_v4_flag_drops", "rx_v4_len_mismatch"]
    assert hn[8] == "wire_mode" and hn[15:18] == [
        "rx_v5_crc_err",
        "rx_v5_seq_gaps",
        "rx_v5_short_trunc_drops",
    ]
    assert hn[18:] == [
        "v5_crc_mode",
        "rx_v5_crc_mode_drops",
        "rx_page_pool_slow_allocs",
        "rx_page_pool_ring_full",
        "tx_spsc_handoffs",
        "tx_sg_superframes",
    ]
    hs = dmar._c_func(h, "usb_dbc_get_stats")
    assert f"data[{len(hn) - 1}]" in hs and f"data[{len(hn)}]" not in hs
    # bd-usbc-wire-parity.sh reads the latched mode by NAME
    assert "/^[[:space:]]*wire_mode$/" in PARITY_SH.read_text(encoding="utf-8")


def test_patch_0002_byte_exact() -> None:
    r = subprocess.run(
        ["python3", str(SYNC_TOOL), "--check"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 0 and "IN-SYNC" in r.stdout, r.stdout + r.stderr


PHASE3 = ["INFINIBAND", "INFINIBAND_USER_ACCESS", "RDMA_SIW", "BLK_DEV_UBLK"]


@pytest.mark.parametrize(
    ("env", "want"),
    [
        ({}, PHASE3),
        ({"BD_KERNEL_PHASE3_RDMA": "0"}, ["BLK_DEV_UBLK"]),
        ({"BD_KERNEL_PHASE3_UBLK": "0"}, PHASE3[:3]),
        ({"BD_KERNEL_PHASE3_RDMA": "0", "BD_KERNEL_PHASE3_UBLK": "0"}, []),
    ],
)
def test_phase3_kconfig_plan_and_opt_outs(env: dict[str, str], want: list[str]) -> None:
    r = subprocess.run(
        [
            "bash",
            str(BUILD_SH),
            "--dry-run",
            "--build-deb",
            "--profile",
            "minimal-fast",
        ],
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, **env},
    )
    assert r.returncode == 0, r.stderr
    line = next(ln for ln in r.stdout.splitlines() if "Phase 3 modules" in ln)
    shown = line.split("(", 1)[1].rstrip(")").split()
    assert shown == (want or ["none"])


def test_phase3_modules_enabled_after_localmodconfig_and_verified() -> None:
    s = BUILD_SH.read_text(encoding="utf-8")
    bd = s.split("build_deb() {", 1)[1]
    lmc = bd.index("localmodconfig\n")
    enable = bd.index('--module "$drv"')
    olddef = bd.index('LOCALVERSION="$LOCAL_SUFFIX" olddefconfig')
    assert lmc < enable < olddef
    vf = s.split("verify_config_file() {", 1)[1].split("\n}\n", 1)[0]
    assert (
        '"${MINIMAL_FAST_PHASE3_MODULES[@]}"' in vf
        and 'grep -Fxq "CONFIG_${drv}=m"' in vf
    )
    # INFINIBAND precedes its dependents
    arr = s.split("MINIMAL_FAST_PHASE3_MODULES+=(INFINIBAND", 1)[1].split(")", 1)[0]
    assert arr.split() == ["INFINIBAND_USER_ACCESS", "RDMA_SIW"]


HDRS = Path("/usr/src/linux-headers-7.0.0-48")
HDRS_GEN = Path("/usr/src/linux-headers-7.0.0-48-generic")


@pytest.mark.skipif(
    not (HDRS / "Kconfig").is_file()
    or not (HDRS_GEN / "scripts" / "kconfig" / "conf").is_file(),
    reason="7.0.0-48 kconfig tree not installed",
)
def test_phase3_symbols_resolve_to_m_after_localmodconfig_drop(tmp_path: Path) -> None:
    """Real Kconfig resolution: drop the four (as localmodconfig does), apply
    the script's --module steps, olddefconfig, and require =m for all."""
    cfg = tmp_path / "cfg"
    shutil.copy2(HDRS_GEN / ".config", cfg)
    sc = HDRS / "scripts" / "config"

    def conf() -> None:
        env = {
            **os.environ,
            "srctree": str(HDRS),
            "ARCH": "x86",
            "SRCARCH": "x86",
            "KERNELVERSION": "7.0.0",
            "CC": "gcc",
            "LD": "ld",
            "HOSTCC": "gcc",
            "RUSTC": "rustc",
            "BINDGEN": "bindgen",
            "KCONFIG_CONFIG": str(cfg),
        }
        r = subprocess.run(
            [
                str(HDRS_GEN / "scripts" / "kconfig" / "conf"),
                "--olddefconfig",
                "Kconfig",
            ],
            cwd=HDRS,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-2000:]

    for sym in reversed(PHASE3):
        subprocess.run([str(sc), "--file", str(cfg), "--disable", sym], check=True)
    conf()
    txt = cfg.read_text(encoding="utf-8")
    assert (
        "CONFIG_RDMA_SIW=m" not in txt and "CONFIG_BLK_DEV_UBLK=m" not in txt
    )  # control
    for sym in PHASE3:
        subprocess.run([str(sc), "--file", str(cfg), "--module", sym], check=True)
    conf()
    lines = set(cfg.read_text(encoding="utf-8").splitlines())
    for sym in PHASE3:
        assert f"CONFIG_{sym}=m" in lines, sym
