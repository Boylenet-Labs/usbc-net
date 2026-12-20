# SPDX-License-Identifier: GPL-2.0-only
"""Phase-2 USB-C kernel adversarial audit (pool-b-1, 2026-12-17): P1 #1-#6 + P2/P3 hardening.

Behavioural checks compile the real driver functions (extracted verbatim from
driver/target/xhci-dbgnet.c) into a userspace harness with
kernel shims, so ZLP emission, ring accounting, poll-timer policy and timer
shortening are exercised as code rather than grepped.
"""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
PHASE2_DIR = REPO_ROOT / "driver" / "target"
SRC_DIR = PHASE2_DIR
PATCH_DIR = PHASE2_DIR / "patches"
DBGNET_C = SRC_DIR / "xhci-dbgnet.c"
DBGNET_H = SRC_DIR / "xhci-dbgnet.h"
BLEST_C = SRC_DIR / "mptcp_usbc_blest.c"
PATCH_1 = PATCH_DIR / "0001-xhci-dbc-fix-dequeue-pointer-and-multi-segment-rings.patch"
PATCH_2 = PATCH_DIR / "0002-xhci-dbc-wire-xhci-dbgnet-and-dbc-mode-sysfs.patch"
XDP_CTL_PY = REPO_ROOT / "xdp" / "xdp-transit-ctl.py"
HOST_C = REPO_ROOT / "driver" / "host" / "usb_dbc_net.c"

GCC = shutil.which("gcc") or shutil.which("cc")


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------


def _extract_c_func(src: str, name: str) -> str:
    """Return the full definition of top-level C function `name` (signature .. closing brace)."""
    pat = re.compile(rf"^[A-Za-z_][\w \t\*]*?\b{re.escape(name)}\(", flags=re.M)
    for m in pat.finditer(src):
        sig_end = src.index(")", m.end())
        nxt = src[sig_end + 1 : sig_end + 3].lstrip(" \t")
        if nxt.startswith(";"):
            continue  # forward declaration
        end = src.index("\n}\n", m.start())
        return src[m.start() : end + 3]
    raise AssertionError(f"function {name} not found")


def _block(src: str, start: str, stop: str) -> str:
    assert start in src, start
    tail = src.split(start, 1)[1]
    assert stop in tail, stop
    return tail.split(stop, 1)[0]


def _load_xdp_ctl():
    spec = importlib.util.spec_from_file_location(
        "bd_xdp_ring_transit_ctl_p1", XDP_CTL_PY
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _patch_result_lines(patch_text: str, path: str) -> list[str]:
    """Post-image (context + added) lines of every hunk for `path` in a patch."""
    marker = f"diff --git a/{path} b/{path}\n"
    assert marker in patch_text, path
    chunk = patch_text.split(marker, 1)[1].split("\ndiff --git ", 1)[0]
    return [
        ln[1:]
        for ln in chunk.splitlines()
        if ln[:1] in (" ", "+") and not ln.startswith("+++")
    ]


SHIM_H = r"""
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <errno.h>
#include <arpa/inet.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;
typedef uint32_t __le32; typedef uint64_t __le64; typedef uint16_t __be16; typedef uint32_t __be32;
typedef uint64_t dma_addr_t; typedef int64_t ktime_t;
#define __iomem
#define __rcu
#define __packed __attribute__((packed))
#define BIT(n) (1U << (n))
#define MAX_SKB_FRAGS 17U
#define XDP_PACKET_HEADROOM 256U
#define NSEC_PER_USEC 1000ULL
#define cpu_to_le32(x) ((u32)(x))
#define le32_to_cpu(x) ((u32)(x))
#define cpu_to_le64(x) ((u64)(x))
#define le64_to_cpu(x) ((u64)(x))
#define be16_to_cpu(x) ntohs(x)
#define be32_to_cpu(x) ntohl(x)
#define lower_32_bits(x) ((u32)((x) & 0xffffffffULL))
#define upper_32_bits(x) ((u32)((u64)(x) >> 32))
#define DIV_ROUND_UP(n, d) (((n) + (d) - 1) / (d))
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define min(a, b) ((a) < (b) ? (a) : (b))
#define clamp_t(t, v, lo, hi) ((t)(v) < (t)(lo) ? (t)(lo) : ((t)(v) > (t)(hi) ? (t)(hi) : (t)(v)))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define likely(x) (x)
#define unlikely(x) (x)
#define wmb() do { } while (0)
#define dma_wmb() do { } while (0)
#define container_of(ptr, type, member) ((type *)((char *)(ptr) - offsetof(type, member)))
typedef int spinlock_t;
#define spin_lock_irqsave(l, f) do { (void)(l); (f) = 0; } while (0)
#define spin_unlock_irqrestore(l, f) do { (void)(l); (void)(f); } while (0)
struct list_head { struct list_head *next, *prev; };
struct mutex { int x; };
struct delayed_work { int x; };
struct u64_stats_sync { int x; };
struct xdp_rxq_info { int x; };
struct napi_struct { int sched_count; };
struct hrtimer { int queued; int running; ktime_t remaining; int starts; ktime_t last_start; ktime_t fwd; };
struct device; struct net_device; struct page; struct sk_buff; struct xdp_frame; struct bpf_prog; struct page_pool;
enum hrtimer_restart { HRTIMER_NORESTART = 0, HRTIMER_RESTART = 1 };
#define HRTIMER_MODE_REL_PINNED 0
static inline ktime_t ns_to_ktime(u64 ns) { return (ktime_t)ns; }
static inline int ktime_compare(ktime_t a, ktime_t b) { return a < b ? -1 : (a > b ? 1 : 0); }
static inline int hrtimer_callback_running(struct hrtimer *t) { return t->running; }
static inline int hrtimer_is_queued(struct hrtimer *t) { return t->queued; }
static inline ktime_t hrtimer_get_remaining(struct hrtimer *t) { return t->remaining; }
static inline void hrtimer_start(struct hrtimer *t, ktime_t d, int mode) { (void)mode; t->starts++; t->last_start = d; t->queued = 1; t->remaining = d; }
static inline u64 hrtimer_forward_now(struct hrtimer *t, ktime_t d) { t->fwd = d; return 1; }
static inline void napi_schedule(struct napi_struct *n) { n->sched_count++; }
"""

HARNESS_PREFIX = """
#define TRB_SEGMENT_SIZE_BYTES_GUARD (TRBS_PER_SEGMENT * sizeof(union xhci_trb))
"""

HARNESS_MAIN = r"""
#include <stdio.h>
#include <stdlib.h>

#define NSEGS 2
static struct xhci_segment segs[NSEGS];
static struct xhci_ring ring;

static void ring_reset(unsigned int enq_idx, unsigned int deq_idx)
{
	for (int s = 0; s < NSEGS; s++) {
		if (!segs[s].trbs)
			segs[s].trbs = aligned_alloc(4096, TRB_SEGMENT_SIZE);
		memset(segs[s].trbs, 0, TRB_SEGMENT_SIZE);
		segs[s].num = s;
		segs[s].dma = 0x40000000ULL + (u64)s * 0x10000ULL;
		segs[s].next = &segs[(s + 1) % NSEGS];
		union xhci_trb *lk = &segs[s].trbs[TRBS_PER_SEGMENT - 1U];
		lk->link.segment_ptr = segs[(s + 1) % NSEGS].dma;
		lk->link.control = TRB_TYPE(TRB_LINK) | (s == NSEGS - 1 ? LINK_TOGGLE : 0);
	}
	memset(&ring, 0, sizeof(ring));
	ring.first_seg = &segs[0];
	ring.last_seg = &segs[NSEGS - 1];
	ring.num_segs = NSEGS;
	ring.cycle_state = 1;
	ring.enq_seg = &segs[0];
	ring.enqueue = &segs[0].trbs[enq_idx];
	ring.deq_seg = &segs[0];
	ring.dequeue = &segs[0].trbs[deq_idx];
}

static void emit_case(const char *name, unsigned int enq, unsigned int deq,
		      int nmaps, const dma_addr_t *dma, const u32 *len)
{
	static struct dbc_net_tx_slot slot;
	memset(&slot, 0, sizeof(slot));
	ring_reset(enq, deq);
	for (int i = 0; i < nmaps; i++) { slot.dma[i] = dma[i]; slot.len[i] = len[i]; }
	slot.nr_maps = (u8)nmaps;
	int rc = dbc_net_emit_trb_chain(&ring, &slot);
	printf("%s rc=%d nr_trbs=%u", name, rc, rc ? 0U : slot.nr_trbs);
	if (!rc) {
		for (unsigned int i = 0; i < slot.nr_trbs; i++) {
			u32 c = slot.trbs[i]->generic.field[3];
			printf(" t%u=len:%u,ioc:%u,chain:%u,cyc:%u,type:%u,seg:%u", i,
			       TRB_LEN(slot.trbs[i]->generic.field[2]), !!(c & TRB_IOC),
			       !!(c & TRB_CHAIN), c & TRB_CYCLE, TRB_FIELD_TO_TYPE(c),
			       slot.segs[i]->num);
		}
		printf(" last_is_final=%d",
		       slot.last_dma == dbc_net_trb_dma(slot.segs[slot.nr_trbs - 1],
							 slot.trbs[slot.nr_trbs - 1]));
		printf(" link0_chain=%u", !!(segs[0].trbs[TRBS_PER_SEGMENT - 1U].link.control & TRB_CHAIN));
	}
	printf("\n");
}

int main(void)
{
	/* needs_zlp truth table */
	printf("zlp 0=%d 1023=%d 1024=%d 2048=%d 63488=%d 65514=%d\n",
	       dbc_net_needs_zlp(0), dbc_net_needs_zlp(1023), dbc_net_needs_zlp(1024),
	       dbc_net_needs_zlp(2048), dbc_net_needs_zlp(63488), dbc_net_needs_zlp(65514));

	{ dma_addr_t d[] = {0x100000}; u32 l[] = {1024};  emit_case("A_coherent_1024", 0, 0, 1, d, l); }
	{ dma_addr_t d[] = {0x100000}; u32 l[] = {1000};  emit_case("B_coherent_1000", 0, 0, 1, d, l); }
	{ dma_addr_t d[] = {0x200000, 0x300000}; u32 l[] = {4, 1020}; emit_case("C_sg_1024", 0, 0, 2, d, l); }
	{ dma_addr_t d[] = {0x10000 - 1024}; u32 l[] = {2048}; emit_case("D_cross64k_2048", 0, 0, 1, d, l); }
	/* capacity: data(1)+zlp(1)=2; free==2 must refuse, free==3 must succeed */
	{ dma_addr_t d[] = {0x100000}; u32 l[] = {1024}; emit_case("E_full_free2", 10, 12, 1, d, l); }
	{ dma_addr_t d[] = {0x100000}; u32 l[] = {1024}; emit_case("E_ok_free3", 10, 13, 1, d, l); }
	{ dma_addr_t d[] = {0x100000}; u32 l[] = {1000}; emit_case("E_nozlp_free2", 10, 12, 1, d, l); }
	/* ZLP TD lands after the Link TRB; link must not carry CHAIN */
	{ dma_addr_t d[] = {0x100000}; u32 l[] = {1024}; emit_case("F_zlp_after_link", 254, 0, 1, d, l); }

	ring_reset(250, 0);
	printf("before_link_enq250 %u\n", dbc_net_trbs_before_link(&ring));
	ring_reset(0, 0);
	printf("before_link_enq0 %u\n", dbc_net_trbs_before_link(&ring));

	/* ---- poll timer policy (P1 #4 + P2 #14) ---- */
	static struct xhci_dbc_net p;
	static struct xhci_dbc dbc;
	ring_reset(0, 0);
	memset(&p, 0, sizeof(p));
	memset(&dbc, 0, sizeof(dbc));
	dbc.ring_evt = &ring;               /* event at dequeue has cycle 0 != cycle_state 1: no events */
	p.dbc = &dbc;
	p.carrier_up = true;
	p.rx_count = 256;
	p.poll_us = DBC_NET_POLL_MIN_US;

	/* starved RX ring, idle TX, no events -> NAPI must be scheduled, with backoff */
	p.rx_prod = 7; p.rx_cons = 7;
	for (int i = 0; i < 4; i++) {
		int r = dbc_net_poll_timer(&p.poll_tmr);
		printf("rxlow%d ret=%d napi=%d poll_us=%u\n", i, r, p.napi.sched_count, p.poll_us);
	}
	/* healthy RX ring (>= rx_count/2 posted), idle -> no NAPI, plain backoff */
	p.napi.sched_count = 0; p.poll_us = DBC_NET_POLL_MIN_US;
	p.rx_prod = 255; p.rx_cons = 0;
	int r = dbc_net_poll_timer(&p.poll_tmr);
	printf("idle ret=%d napi=%d poll_us=%u\n", r, p.napi.sched_count, p.poll_us);
	/* u16 wrap: prod wrapped past cons, 200 posted -> healthy */
	p.napi.sched_count = 0; p.rx_prod = 100; p.rx_cons = (u16)(100 - 200);
	r = dbc_net_poll_timer(&p.poll_tmr);
	printf("wrap ret=%d napi=%d\n", r, p.napi.sched_count);

	/* TX-only in flight: bounded 20us polling without NAPI, then backoff */
	p.rx_prod = 255; p.rx_cons = 0;
	p.napi.sched_count = 0; p.poll_us = DBC_NET_POLL_MIN_US; p.tx_idle_polls = 0;
	p.tx_inflight = 3;
	int min_polls = 0;
	for (unsigned int i = 0; i < DBC_NET_TX_IDLE_POLLS + 3U; i++) {
		r = dbc_net_poll_timer(&p.poll_tmr);
		if (r == HRTIMER_RESTART && p.poll_us == DBC_NET_POLL_MIN_US)
			min_polls++;
	}
	printf("txonly min_polls=%d napi=%d final_poll_us=%u\n", min_polls, p.napi.sched_count, p.poll_us);

	/* an event pending -> NAPI, min poll, idle budget reset */
	ring.dequeue->event_cmd.flags = TRB_CYCLE;
	r = dbc_net_poll_timer(&p.poll_tmr);
	printf("event ret=%d napi=%d poll_us=%u idle=%u\n", r, p.napi.sched_count, p.poll_us, p.tx_idle_polls);

	/* ---- arm_timer shortening (P2 #8) ---- */
	struct hrtimer *t = &p.poll_tmr;
	memset(t, 0, sizeof(*t));
	t->queued = 1; t->remaining = 1000 * NSEC_PER_USEC;
	dbc_net_arm_timer(&p, DBC_NET_POLL_MIN_US);
	printf("arm_queued_long starts=%d last=%lld\n", t->starts, (long long)t->last_start);
	memset(t, 0, sizeof(*t));
	t->queued = 1; t->remaining = 5 * NSEC_PER_USEC;
	dbc_net_arm_timer(&p, DBC_NET_POLL_MIN_US);
	printf("arm_queued_short starts=%d\n", t->starts);
	memset(t, 0, sizeof(*t));
	t->running = 1;
	dbc_net_arm_timer(&p, DBC_NET_POLL_MIN_US);
	printf("arm_running starts=%d\n", t->starts);
	memset(t, 0, sizeof(*t));
	dbc_net_arm_timer(&p, 5000);
	printf("arm_idle starts=%d last=%lld\n", t->starts, (long long)t->last_start);

	/* ---- latched framing (P2 #13) ---- */
	u8 v3[] = {0x55, 0x42, 0x00, 0x14};
	u8 v4[] = {0x55, 0x43, 0x00, 0x00, 0x00, 0x14, 0x01, 0, 0, 0, 0, 20, 0, 16};
	struct dbc_net_v4_hdr h4; size_t hl = 0; u32 pl = 0; bool is4 = false;
	p.wire_mode = DBC_NET_WIRE_V3;
	printf("parse_v3mode v3=%d", dbc_net_parse_hdr(&p, v3, sizeof(v3), &hl, &pl, &h4, &is4));
	printf(" len=%u v4=%d\n", pl, dbc_net_parse_hdr(&p, v4, sizeof(v4), &hl, &pl, &h4, &is4));
	p.wire_mode = DBC_NET_WIRE_V4;
	printf("parse_v4mode v4=%d", dbc_net_parse_hdr(&p, v4, sizeof(v4), &hl, &pl, &h4, &is4));
	printf(" hl=%zu v3=%d\n", hl, dbc_net_parse_hdr(&p, v3, sizeof(v3), &hl, &pl, &h4, &is4));
	/* ---- rx_resync (P2 #13): clears carry + flag only when flagged ---- */
	p.rx_carry_len = 77; p.rx_resync = false;
	dbc_net_rx_resync(&p);
	printf("resync_unflagged carry=%u flag=%d\n", p.rx_carry_len, p.rx_resync);
	p.rx_resync = true;
	dbc_net_rx_resync(&p);
	printf("resync_flagged carry=%u flag=%d\n", p.rx_carry_len, p.rx_resync);
	return 0;
}
"""

HARNESS_FUNCS = (
    "dbc_net_trb_dma",
    "dbc_net_num_trbs_free",
    "dbc_net_inc_enq",
    "dbc_net_arm_timer",
    "dbc_net_poll_backoff_locked",
    "dbc_net_poll_timer",
    "dbc_net_count_64k_trbs",
    "dbc_net_trbs_before_link",
    "dbc_net_needs_zlp",
    "dbc_net_emit_trb_chain",
    "dbc_net_is_frame_magic",
    "dbc_net_parse_hdr",
    "dbc_net_rx_resync",
)


@pytest.fixture(scope="module")
def harness_output(tmp_path_factory: pytest.TempPathFactory) -> dict[str, str]:
    if not GCC:
        pytest.skip("no C compiler available for the userspace driver harness")
    work = tmp_path_factory.mktemp("dbgnet_harness")
    inc = work / "inc"
    for rel in (
        "linux/types.h",
        "linux/mutex.h",
        "linux/netdevice.h",
        "linux/hrtimer.h",
        "linux/spinlock.h",
        "linux/workqueue.h",
        "linux/io.h",
        "linux/list.h",
        "linux/scatterlist.h",
        "net/xdp.h",
    ):
        (inc / rel).parent.mkdir(parents=True, exist_ok=True)
        (inc / rel).write_text("", encoding="utf-8")
    (work / "shim.h").write_text(SHIM_H, encoding="utf-8")
    shutil.copy2(DBGNET_H, work / "xhci-dbgnet.h")
    src = DBGNET_C.read_text(encoding="utf-8")
    funcs = "\n".join(_extract_c_func(src, name) for name in HARNESS_FUNCS)
    (work / "harness.c").write_text(
        '#include "xhci-dbgnet.h"\n' + HARNESS_PREFIX + funcs + HARNESS_MAIN,
        encoding="utf-8",
    )
    exe = work / "harness"
    build = subprocess.run(
        [
            GCC,
            "-std=gnu11",
            "-O0",
            "-Wall",
            "-Werror",
            "-Wno-unused-function",
            "-DXHCI_DBGNET_STANDALONE",
            f"-I{inc}",
            f"-I{work}",
            "-include",
            str(work / "shim.h"),
            str(work / "harness.c"),
            "-o",
            str(exe),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert build.returncode == 0, f"harness build failed:\n{build.stderr}"
    run = subprocess.run(
        [str(exe)], capture_output=True, text=True, check=False, timeout=60
    )
    assert run.returncode == 0, run.stderr
    out: dict[str, str] = {}
    for line in run.stdout.splitlines():
        key, _, rest = line.partition(" ")
        assert key not in out, f"duplicate harness key {key!r}"
        out[key] = rest
    return out


# --------------------------------------------------------------------------
# P1 #2: ZLP (target TX TD emission)
# --------------------------------------------------------------------------


def test_zlp_truth_table(harness_output: dict[str, str]) -> None:
    assert harness_output["zlp"] == "0=0 1023=0 1024=1 2048=1 63488=1 65514=0"


def test_zlp_td_appended_for_maxpacket_multiple(harness_output: dict[str, str]) -> None:
    a = harness_output["A_coherent_1024"]
    assert "rc=0 nr_trbs=2" in a
    # data TD: no IOC (moved to ZLP), no CHAIN (separate TDs); ZLP: len 0 + IOC
    assert "t0=len:1024,ioc:0,chain:0,cyc:1,type:1" in a
    assert "t1=len:0,ioc:1,chain:0,cyc:1,type:1" in a
    assert "last_is_final=1" in a


def test_no_zlp_for_short_packet_terminated_payload(
    harness_output: dict[str, str],
) -> None:
    b = harness_output["B_coherent_1000"]
    assert "rc=0 nr_trbs=1" in b
    assert "t0=len:1000,ioc:1,chain:0" in b


def test_zlp_after_sg_and_64k_split_tds(harness_output: dict[str, str]) -> None:
    c = harness_output["C_sg_1024"]
    assert "rc=0 nr_trbs=3" in c
    assert "t0=len:4,ioc:0,chain:1" in c
    assert "t1=len:1020,ioc:0,chain:0" in c
    assert "t2=len:0,ioc:1,chain:0" in c
    d = harness_output["D_cross64k_2048"]
    assert "rc=0 nr_trbs=3" in d
    assert "t0=len:1024,ioc:0,chain:1" in d and "t2=len:0,ioc:1" in d


def test_zlp_trb_counted_in_ring_capacity(harness_output: dict[str, str]) -> None:
    # Positive control: a non-ZLP 1-TRB TD fits in free==2; the ZLP variant must not.
    assert harness_output["E_nozlp_free2"].startswith("rc=0 nr_trbs=1")
    assert harness_output["E_full_free2"].startswith(f"rc={-16} ")  # -EBUSY
    assert harness_output["E_ok_free3"].startswith("rc=0 nr_trbs=2")


def test_zlp_td_may_follow_link_trb_without_chain(
    harness_output: dict[str, str],
) -> None:
    f = harness_output["F_zlp_after_link"]
    assert "rc=0 nr_trbs=2" in f
    assert "t0=len:1024,ioc:0,chain:0,cyc:1,type:1,seg:0" in f
    assert "t1=len:0,ioc:1,chain:0,cyc:1,type:1,seg:1" in f
    assert "link0_chain=0" in f


def test_slot_trb_arrays_reserve_zlp_slot() -> None:
    h = DBGNET_H.read_text(encoding="utf-8")
    assert "#define DBC_NET_MAX_TRBS_PER_TD\t\t(DBC_NET_MAX_SEG_PER_TD * 2U + 1U)" in h
    assert "union xhci_trb *trbs[DBC_NET_MAX_TRBS_PER_TD];" in h
    assert "struct xhci_segment *segs[DBC_NET_MAX_TRBS_PER_TD];" in h
    c = DBGNET_C.read_text(encoding="utf-8")
    assert "worst_trbs = (skb_shinfo(skb)->nr_frags + 2U) * 2U + 1U;" in c


def test_host_tx_urbs_request_zero_packet() -> None:
    src = HOST_C.read_text(encoding="utf-8")
    tx = _extract_c_func(src, "dbc_submit_tx_locked")
    assert "URB_NO_TRANSFER_DMA_MAP | URB_ZERO_PACKET" in tx
    rx = _extract_c_func(src, "usb_dbc_submit_rx_slot")
    assert "URB_ZERO_PACKET" not in rx  # ZERO_PACKET is OUT-only


# --------------------------------------------------------------------------
# P2 #12: SG TD never straddles the Link TRB
# --------------------------------------------------------------------------


def test_trbs_before_link_and_sg_fallback(harness_output: dict[str, str]) -> None:
    assert harness_output["before_link_enq250"] == "5"
    assert harness_output["before_link_enq0"] == "255"
    c = DBGNET_C.read_text(encoding="utf-8")
    enq = _extract_c_func(c, "dbc_net_tx_enqueue_skb")
    assert "sg_trbs > 1U && sg_trbs > dbc_net_trbs_before_link(ring_out)" in enq
    fb = enq.split("sg_trbs > dbc_net_trbs_before_link(ring_out)", 1)[1].split(
        "if (use_copy)", 1
    )[0]
    assert "dbc_net_unmap_tx_slot(p, slot);" in fb
    assert "skb_pull(skb, hdr_sz);" in fb and "use_copy = true;" in fb
    # copy path runs after the SG attempt so the fallback reaches it
    assert enq.index("if (!use_copy) {") < enq.index("if (use_copy) {")


# --------------------------------------------------------------------------
# P1 #4 + P2 #14: poll timer (RX starvation retry, TX-only backoff)
# --------------------------------------------------------------------------


def test_starved_rx_ring_schedules_refill_with_backoff(
    harness_output: dict[str, str],
) -> None:
    # HRTIMER_NORESTART=0; NAPI scheduled every tick; poll interval backs off 100->500->1000
    assert harness_output["rxlow0"] == "ret=0 napi=1 poll_us=100"
    assert harness_output["rxlow1"] == "ret=0 napi=2 poll_us=500"
    assert harness_output["rxlow2"] == "ret=0 napi=3 poll_us=1000"
    assert harness_output["rxlow3"] == "ret=0 napi=4 poll_us=1000"


def test_healthy_rx_ring_idle_does_not_schedule_napi(
    harness_output: dict[str, str],
) -> None:
    # Negative control for the starvation trigger (incl. u16 wrap of prod/cons)
    assert harness_output["idle"] == "ret=1 napi=0 poll_us=100"
    assert harness_output["wrap"] == "ret=1 napi=0"


def test_tx_only_polling_is_bounded_then_backs_off(
    harness_output: dict[str, str],
) -> None:
    assert harness_output["txonly"] == "min_polls=50 napi=0 final_poll_us=1000"
    assert harness_output["event"] == "ret=0 napi=1 poll_us=20 idle=0"


# --------------------------------------------------------------------------
# P2 #8: arm_timer shortens an armed long timer, never touches a running one
# --------------------------------------------------------------------------


def test_arm_timer_shortens_but_never_restarts_running_callback(
    harness_output: dict[str, str],
) -> None:
    # armed 1 ms backoff + fresh 20 us request -> pulled in
    assert harness_output["arm_queued_long"] == "starts=1 last=20000"
    # already due sooner -> left alone
    assert harness_output["arm_queued_short"] == "starts=0"
    # running callback re-decides itself -> never restarted from outside
    assert harness_output["arm_running"] == "starts=0"
    # idle timer -> started, delay clamped to DBC_NET_POLL_MAX_US
    assert harness_output["arm_idle"] == "starts=1 last=1000000"


# --------------------------------------------------------------------------
# P2 #13: target accepts only the latched framing
# --------------------------------------------------------------------------


def test_parse_hdr_accepts_only_latched_wire_mode(
    harness_output: dict[str, str],
) -> None:
    assert harness_output["parse_v3mode"] == "v3=1 len=20 v4=0"
    assert harness_output["parse_v4mode"] == "v4=1 hl=14 v3=0"


# --------------------------------------------------------------------------
# P1 #1: v4 fails closed on both ends
# --------------------------------------------------------------------------


def test_host_proto_v4_is_explicit_opt_in_v3_default() -> None:
    """P1 #1 closed by Phase 2B (14B header + csum parity): v4 is accepted only
    when asked for; v3 stays the default and anything else is still refused."""
    src = HOST_C.read_text(encoding="utf-8")
    assert 'static char *proto_mode = "v3";' in src
    probe = _extract_c_func(src, "usb_dbc_probe")
    v4 = _block(probe, 'strcmp(proto_mode, "v4") == 0) {', "} else {")
    assert "use_v4 = true;" in v4 and "return" not in v4
    tail = probe.split('strcmp(proto_mode, "v4") == 0) {', 1)[1].split("} else {", 1)[1]
    assert "return -EINVAL;" in tail.split("}", 1)[0]
    assert probe.index('strcmp(proto_mode, "v4")') < probe.index("alloc_netdev(")


def test_target_wire_mode_v3_default_validated_and_gated_at_probe() -> None:
    # tx-classify: writable (0644) only through a validator (0/1, plus 2 = v5 since
    # v5), latched at probe and on ifup (dbc_net_open); v3 stays default.
    c = DBGNET_C.read_text(encoding="utf-8")
    assert (
        "module_param_cb(wire_mode, &dbc_net_wire_mode_ops, &dbc_net_wire_mode_param, 0644);"
        in c
    )
    assert "dbc_net_wire_mode_param = DBC_NET_WIRE_V3;" in c
    setter = _extract_c_func(c, "dbc_net_wire_mode_set")
    assert (
        "mode != DBC_NET_WIRE_V3 && mode != DBC_NET_WIRE_V4 &&\n\t    mode != DBC_NET_WIRE_V5"
        in setter
    )
    assert "return -EINVAL;" in setter
    probe = _extract_c_func(c, "xhci_dbc_net_probe")
    gate = probe.index(
        "if (wire_mode != DBC_NET_WIRE_V3 && wire_mode != DBC_NET_WIRE_V4 &&\n"
        "\t    wire_mode != DBC_NET_WIRE_V5) {"
    )
    assert probe.index("wire_mode = READ_ONCE(dbc_net_wire_mode_param);") < gate
    assert gate < probe.index("alloc_etherdev(")
    assert "return -EINVAL;" in probe[gate : probe.index("alloc_etherdev(")]


# --------------------------------------------------------------------------
# P1 #5: MPTCP zero-window probes stay schedulable
# --------------------------------------------------------------------------


@pytest.mark.skipif(
    not BLEST_C.is_file(),
    reason="mptcp_usbc_blest.c moved to companion repo mcboyle/boylenet-multipath",
)
def test_blest_does_not_skip_zero_window_subflows() -> None:
    src = BLEST_C.read_text(encoding="utf-8")
    usable = _extract_c_func(src, "usbc_blest_subflow_usable")
    code = "\n".join(
        ln for ln in usable.splitlines() if not ln.strip().startswith(("/*", "*"))
    )
    assert "snd_wnd" not in code
    # positive control: the extractor sees the remaining real filters
    assert "__mptcp_subflow_active(sf)" in code and "READ_ONCE(sf->stale)" in code


# --------------------------------------------------------------------------
# P1 #6: DCID.DCERSTMax sizing + DESI-bearing ERDP writes (src + patches)
# --------------------------------------------------------------------------


def test_patch_0001_sizes_event_ring_from_dcid_dcerstmax() -> None:
    post = "\n".join(
        _patch_result_lines(
            PATCH_1.read_text(encoding="utf-8"), "drivers/usb/host/xhci-dbgcap.c"
        )
    )
    assert "erst_max = (readl(&dbc->regs->capability) >> 16) & 0x1fU;" in post
    assert "evt_segs = 1U << min_t(unsigned int, erst_max, 4U);" in post
    assert "HCS_ERST_MAX" not in post


def _erdp_writes(lines: list[str]) -> list[str]:
    out = []
    for i, ln in enumerate(lines):
        if "lo_hi_writeq(" in ln and (
            "erdp" in ln or "erdp" in (lines[i + 1] if i + 1 < len(lines) else "")
        ):
            out.append(
                ln.strip() + " " + (lines[i + 1].strip() if "erdp" not in ln else "")
            )
    return out


def test_erdp_writes_carry_desi_never_ehb() -> None:
    c_lines = DBGNET_C.read_text(encoding="utf-8").splitlines()
    p1 = _patch_result_lines(
        PATCH_1.read_text(encoding="utf-8"), "drivers/usb/host/xhci-dbgcap.c"
    )
    p2 = _patch_result_lines(
        PATCH_2.read_text(encoding="utf-8"), "drivers/usb/host/xhci-dbgcap.c"
    )
    for label, lines in (("xhci-dbgnet.c", c_lines), ("0001", p1), ("0002", p2)):
        writes = _erdp_writes(lines)
        assert writes, f"{label}: positive control found no ERDP writes"
        for w in writes:
            assert "ERST_EHB" not in w, f"{label}: {w}"
            if "lo_hi_writeq(0," in w:
                continue  # controller reset clears ERDP
            if "erstba" in w:
                continue
            assert "ERST_DESI_MASK" in w or w.startswith(
                "lo_hi_writeq(deq, &dbc->regs->erdp)"
            ), f"{label}: {w}"
    dbgnet_writes = _erdp_writes(c_lines)
    assert len([w for w in dbgnet_writes if "deq_seg->num & ERST_DESI_MASK" in w]) == 2
    assert any("deq_seg->num & ERST_DESI_MASK" in w for w in _erdp_writes(p2))
    assert any("deq_seg->num & ERST_DESI_MASK" in w for w in _erdp_writes(p1))


# --------------------------------------------------------------------------
# P2 #7 / #13 + P3 source invariants
# --------------------------------------------------------------------------


def test_copybreak_small_frames_recycle_page() -> None:
    c = DBGNET_C.read_text(encoding="utf-8")
    deliver = _extract_c_func(c, "dbc_net_deliver_frame")
    cb = _block(
        deliver,
        "if (!prog && pkt_len <= DBC_NET_RX_COPYBREAK) {",
        "eth_start = pkt_ptr - ETH_HLEN;",
    )
    assert "napi_alloc_skb(&p->napi, frame_len)" in cb
    assert cb.index("memcpy(") < cb.index("page_pool_recycle_direct(p->rx_pool, page);")
    assert "goto deliver;" in cb
    assert "#define DBC_NET_RX_COPYBREAK\t\t1024U" in DBGNET_H.read_text(
        encoding="utf-8"
    )


def test_rx_resync_on_errors_target_and_host() -> None:
    c = DBGNET_C.read_text(encoding="utf-8")
    rx_evt = _extract_c_func(c, "dbc_net_complete_rx_event")
    err = _block(rx_evt, "if (scan == match_pos && xfer_err) {", "}")
    assert "p->rx_resync = true;" in err
    assert "dbc_net_rx_resync(p);" in _extract_c_func(c, "dbc_net_process_rx_buffer")
    napi = _extract_c_func(c, "dbc_net_napi_poll")
    assert napi.index("dbc_net_rx_resync(p);") < napi.index(
        "dbc_net_drain_carry_stream("
    )
    assert "p->rx_resync = false;" in _extract_c_func(c, "dbc_net_drain_slots_locked")

    h = HOST_C.read_text(encoding="utf-8")
    poll = _extract_c_func(h, "usb_dbc_napi_poll")
    assert poll.index("usb_dbc_rx_resync(priv);") < poll.index(
        "if (!priv->is_v4 && !priv->is_v5 && priv->rx_carry_len > 0)"
    )
    # p0-integrity: the v4 per-TD parser also resyncs before touching the carry
    v4 = _extract_c_func(h, "usb_dbc_rx_v4_xfer")
    assert v4.index("usb_dbc_rx_resync(priv);") < v4.index("priv->rx_carry_len")
    assert "priv->rx_resync = true;" in _block(
        poll, "atomic64_inc(&priv->rx_errors);", "if (status == -EPIPE)"
    )
    assert "usb_dbc_rx_resync(priv);" in _extract_c_func(h, "usb_dbc_process_rx_bytes")
    comp = _extract_c_func(h, "usb_dbc_rx_complete")
    kill = _block(
        comp,
        "if (urb->status == -ENOENT || urb->status == -ECONNRESET) {",
        "if (READ_ONCE(priv->rx_halted))",
    )
    assert (
        "urb->actual_length > 0" in kill
        and "rx_done_list" in kill
        and "napi_schedule" in kill
    )


def test_target_rx_resync_clears_carry_only_when_flagged(
    harness_output: dict[str, str],
) -> None:
    assert harness_output["resync_unflagged"] == "carry=77 flag=0"
    assert harness_output["resync_flagged"] == "carry=0 flag=0"


HOST_RESYNC_MAIN = r"""
#include <stdio.h>
#include <stdbool.h>
#include <stddef.h>
#define likely(x) (x)
#define atomic64_inc(p) ((*(p))++)
struct usb_dbc_net { bool is_v4; bool is_v5; bool rx_resync; size_t rx_carry_len; long rx_frame_errors; bool rx_v4_desync; bool rx_v4_await_zlp; bool rx_v5_desync; };
%s
int main(void)
{
	struct usb_dbc_net priv = { .is_v4 = true, .rx_resync = false, .rx_carry_len = 33, .rx_frame_errors = 0,
				    .rx_v4_desync = false, .rx_v4_await_zlp = true };
	usb_dbc_rx_resync(&priv);
	printf("unflagged carry=%%zu flag=%%d err=%%ld v4=%%d%%d\n", priv.rx_carry_len, priv.rx_resync, priv.rx_frame_errors,
	       priv.rx_v4_desync, priv.rx_v4_await_zlp);
	priv.rx_resync = true;
	usb_dbc_rx_resync(&priv);
	printf("flagged carry=%%zu flag=%%d err=%%ld v4=%%d%%d\n", priv.rx_carry_len, priv.rx_resync, priv.rx_frame_errors,
	       priv.rx_v4_desync, priv.rx_v4_await_zlp);
	priv.rx_resync = true;
	usb_dbc_rx_resync(&priv);
	printf("flagged_empty carry=%%zu flag=%%d err=%%ld\n", priv.rx_carry_len, priv.rx_resync, priv.rx_frame_errors);
	priv.is_v4 = false; priv.rx_v4_desync = false; priv.rx_resync = true;
	usb_dbc_rx_resync(&priv);
	printf("flagged_v3 v4=%%d%%d v5=%%d\n", priv.rx_v4_desync, priv.rx_v4_await_zlp, priv.rx_v5_desync);
	priv.is_v5 = true; priv.rx_resync = true; priv.rx_carry_len = 9;
	usb_dbc_rx_resync(&priv);
	printf("flagged_v5 carry=%%zu v4=%%d%%d v5=%%d\n", priv.rx_carry_len, priv.rx_v4_desync, priv.rx_v4_await_zlp,
	       priv.rx_v5_desync);
	return 0;
}
"""


def test_host_rx_resync_clears_carry_only_when_flagged(tmp_path: Path) -> None:
    if not GCC:
        pytest.skip("no C compiler available for the userspace driver harness")
    fn = _extract_c_func(HOST_C.read_text(encoding="utf-8"), "usb_dbc_rx_resync")
    c = tmp_path / "host_resync.c"
    c.write_text(HOST_RESYNC_MAIN % fn, encoding="utf-8")
    exe = tmp_path / "host_resync"
    build = subprocess.run(
        [GCC, "-std=gnu11", "-Wall", "-Werror", str(c), "-o", str(exe)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert build.returncode == 0, build.stderr
    out = subprocess.run(
        [str(exe)], capture_output=True, text=True, check=True, timeout=30
    ).stdout.splitlines()
    assert out == [
        "unflagged carry=33 flag=0 err=0 v4=01",
        # p0-integrity: a URB error latches v4 desync (the next URB may be the
        # damaged TD's tail) and drops a record held for its ZLP
        "flagged carry=0 flag=0 err=1 v4=10",
        "flagged_empty carry=0 flag=0 err=1",
        # v3 keeps its stream resync: no v4/v5 TD state
        "flagged_v3 v4=00 v5=0",
        # v5-r2: v5 latches the same TD-boundary desync as v4
        "flagged_v5 carry=0 v4=00 v5=1",
    ]


def test_xdp_ctl_refuses_non_utf8_type_file(tmp_path: Path) -> None:
    mod = _load_xdp_ctl()
    (tmp_path / "dbc0").mkdir()
    (tmp_path / "dbc0" / "type").write_bytes(b"\xff\xfe1\n")
    with patch.object(mod, "SYSFS_NET", tmp_path):
        with pytest.raises(mod.ControlError, match="cannot read"):
            mod.require_ether_transit_iface("dbc0")


def test_p3_context_fixes() -> None:
    c = DBGNET_C.read_text(encoding="utf-8")
    stop = _extract_c_func(c, "dbc_net_stop")
    assert re.search(
        r"local_bh_disable\(\);\s*napi_schedule\(&p->napi\);\s*local_bh_enable\(\);",
        stop,
    )
    drain = _extract_c_func(c, "dbc_net_drain_slots_locked")
    assert "page_pool_put_full_page(p->rx_pool, rslot->page, false);" in drain
    assert "page_pool_recycle_direct" not in drain
    assert "lockdep_rtnl_is_held()" in _extract_c_func(c, "dbc_net_setup_xdp")
    assert "lockdep_is_held(&p->ndev->lock)" not in c
    h = HOST_C.read_text(encoding="utf-8")
    halt = _extract_c_func(h, "usb_dbc_rx_halt_work")
    assert re.search(
        r"local_bh_disable\(\);\s*napi_schedule\(&priv->napi\);\s*local_bh_enable\(\);",
        halt,
    )


# --------------------------------------------------------------------------
# P1 #3: XDP transit ctl (ARPHRD_ETHER gate, attach-before-map, rollback)
# --------------------------------------------------------------------------


def _fake_sysfs(root: Path, types: dict[str, str]) -> None:
    for i, (iface, t) in enumerate(types.items(), start=1):
        d = root / iface
        d.mkdir(parents=True)
        (d / "type").write_text(f"{t}\n", encoding="utf-8")
        (d / "ifindex").write_text(f"{70 + i}\n", encoding="utf-8")


def test_xdp_ctl_requires_arphrd_ether(tmp_path: Path) -> None:
    mod = _load_xdp_ctl()
    _fake_sysfs(tmp_path, {"dbc0": "1", "dbc1": "65534"})
    with patch.object(mod, "SYSFS_NET", tmp_path):
        mod.require_ether_transit_iface("dbc0")
        with pytest.raises(
            mod.ControlError,
            match=r"dbc1: ARPHRD 65534 port is not an XDP-capable usb_dbc_net",
        ):
            mod.resolve_ifindexes(["dbc0", "dbc1"])
        # dry-run still refuses a present-but-wrong port, tolerates an absent one
        with pytest.raises(mod.ControlError, match="ARPHRD 65534"):
            mod.resolve_ifindexes(["dbc0", "dbc1"], dry_run=True)
        assert mod.resolve_ifindexes(["dbc0", "dbcX"], dry_run=True) == {
            "dbc0": 71,
            "dbcX": 102,
        }
        with pytest.raises(mod.ControlError, match="cannot read"):
            mod.resolve_ifindexes(["dbc0", "dbcX"])


def test_xdp_ctl_arphrd_gate_on_live_sysfs() -> None:
    """Positive control against the real kernel: loopback (772) is refused, an Ethernet port passes."""
    mod = _load_xdp_ctl()
    live = Path("/sys/class/net")
    if not (live / "lo" / "type").exists():
        pytest.skip("no /sys/class/net/lo on this host")
    with pytest.raises(mod.ControlError, match="ARPHRD 772"):
        mod.require_ether_transit_iface("lo")
    ether = [
        p.name
        for p in sorted(live.iterdir())
        if (p / "type").exists()
        and (p / "type").read_text(encoding="utf-8").strip() == "1"
    ]
    if ether:
        mod.require_ether_transit_iface(ether[0])


def _attach_args(mod, *extra: str):
    return mod.build_parser().parse_args(["--attach", "--ifaces", "dbc0,dbc1", *extra])


def _run_attach(mod, tmp_path: Path, fail_on):
    calls: list[list[str]] = []
    bpftool = tmp_path / "bpftool"
    bpftool.write_text("#!/bin/sh\n", encoding="utf-8")
    bpftool.chmod(0o755)

    def fake_run(argv, *, dry_run=False, planned=None, check=True):
        calls.append(list(argv))
        if fail_on(argv):
            if check:
                raise mod.ControlError(f"command failed: {' '.join(argv)}")
            return subprocess.CompletedProcess(argv, 1, "", "boom")
        if argv[1:4] == ["-j", "map", "dump"]:
            return subprocess.CompletedProcess(argv, 0, "[]", "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    with (
        patch.object(mod, "SYSFS_NET", tmp_path / "net"),
        patch.object(mod.shutil, "which", return_value=str(bpftool)),
        patch.object(mod, "_run", side_effect=fake_run),
        patch.object(mod, "discover_local_ipv4s", return_value=["127.0.0.1"]),
        patch.object(mod, "ensure_bpf_object", return_value=tmp_path / "x.o"),
    ):
        args = _attach_args(mod, "--pin-dir", str(tmp_path / "pin"))
        try:
            res = mod.cmd_attach(args)
            err = None
        except mod.ControlError as exc:
            res, err = None, str(exc)
    return calls, res, err


def _kind(argv: list[str]) -> str:
    if argv[1:3] == ["net", "attach"]:
        return f"attach:{argv[-1]}"
    if argv[1:3] == ["net", "detach"]:
        return f"detach:{argv[-1]}"
    if argv[1:3] == ["map", "update"]:
        return "map-update"
    return argv[1] if len(argv) > 1 else argv[0]


def test_xdp_ctl_attaches_all_ports_before_populating_maps(tmp_path: Path) -> None:
    mod = _load_xdp_ctl()
    _fake_sysfs(tmp_path / "net", {"dbc0": "1", "dbc1": "1"})
    calls, res, err = _run_attach(mod, tmp_path, lambda argv: False)
    assert err is None and res is not None
    kinds = [_kind(c) for c in calls]
    first_map = kinds.index("map-update")
    assert (
        kinds.index("attach:dbc0") < first_map
        and kinds.index("attach:dbc1") < first_map
    )
    assert not any(k.startswith("detach:") for k in kinds)


def test_xdp_ctl_rolls_back_partial_attach(tmp_path: Path) -> None:
    mod = _load_xdp_ctl()
    _fake_sysfs(tmp_path / "net", {"dbc0": "1", "dbc1": "1"})
    calls, res, err = _run_attach(
        mod,
        tmp_path,
        lambda argv: argv[1:3] == ["net", "attach"] and argv[-1] == "dbc1",
    )
    assert res is None and err is not None
    assert "rolled back XDP attach on: dbc0" in err
    kinds = [_kind(c) for c in calls]
    assert "detach:dbc0" in kinds and "detach:dbc1" not in kinds
    assert "map-update" not in kinds  # DEVMAP never populated with a half-wired port


def test_xdp_ctl_rolls_back_all_ports_when_map_population_fails(tmp_path: Path) -> None:
    mod = _load_xdp_ctl()
    _fake_sysfs(tmp_path / "net", {"dbc0": "1", "dbc1": "1"})
    calls, res, err = _run_attach(
        mod, tmp_path, lambda argv: argv[1:3] == ["map", "update"]
    )
    assert res is None and err is not None
    assert "rolled back XDP attach on: dbc1,dbc0" in err
    kinds = [_kind(c) for c in calls]
    assert kinds.index("detach:dbc1") < kinds.index("detach:dbc0")


_XDP_PIN_NAMES = (
    "xdp_usbc_ring_transit",
    "tx_port",
    "allowed_egress",
    "local_ips",
    "xdp_transit_stats",
)


def _pinning_attach(mod, tmp_path: Path, fail_on):
    """Run cmd_attach with a fake bpftool whose `prog load ... pinmaps` pins
    files like bpffs does (EEXIST when the program pin already exists)."""
    calls: list[list[str]] = []
    bpftool = tmp_path / "bpftool"
    bpftool.write_text("#!/bin/sh\n", encoding="utf-8")
    bpftool.chmod(0o755)
    pin_dir = tmp_path / "pin"

    def fake_run(argv, *, dry_run=False, planned=None, check=True):
        calls.append(list(argv))
        if argv[1:3] == ["prog", "load"]:
            prog_pin = Path(argv[4])
            if prog_pin.exists():
                raise mod.ControlError(
                    f"command failed (rc=255): {' '.join(argv)}\n"
                    f"stderr: Error: failed to pin program: File exists (EEXIST)"
                )
            prog_pin.write_text("prog", encoding="utf-8")
            map_dir = Path(argv[argv.index("pinmaps") + 1])
            for name in _XDP_PIN_NAMES[1:]:
                (map_dir / name).write_text("map", encoding="utf-8")
            return subprocess.CompletedProcess(argv, 0, "", "")
        if fail_on(argv):
            if check:
                raise mod.ControlError(f"command failed: {' '.join(argv)}")
            return subprocess.CompletedProcess(argv, 1, "", "boom")
        if argv[1:4] == ["-j", "map", "dump"]:
            return subprocess.CompletedProcess(argv, 0, "[]", "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    with (
        patch.object(mod, "SYSFS_NET", tmp_path / "net"),
        patch.object(mod.shutil, "which", return_value=str(bpftool)),
        patch.object(mod, "_run", side_effect=fake_run),
        patch.object(mod, "discover_local_ipv4s", return_value=["127.0.0.1"]),
        patch.object(mod, "ensure_bpf_object", return_value=tmp_path / "x.o"),
    ):
        args = _attach_args(mod, "--pin-dir", str(pin_dir))
        try:
            res = mod.cmd_attach(args)
            err = None
        except mod.ControlError as exc:
            res, err = None, str(exc)
    return calls, res, err


def test_xdp_ctl_partial_attach_rollback_unpins_then_retry_succeeds(
    tmp_path: Path,
) -> None:
    """Codex R1: port-2 attach failure must also unpin prog+maps so a retry
    does not hit EEXIST on the program pin."""
    mod = _load_xdp_ctl()
    _fake_sysfs(tmp_path / "net", {"dbc0": "1", "dbc1": "1"})
    pin_dir = tmp_path / "pin"

    calls, res, err = _pinning_attach(
        mod,
        tmp_path,
        lambda argv: argv[1:3] == ["net", "attach"] and argv[-1] == "dbc1",
    )
    assert res is None and err is not None
    assert "rolled back XDP attach on: dbc0" in err
    kinds = [_kind(c) for c in calls]
    assert "detach:dbc0" in kinds and "detach:dbc1" not in kinds
    assert "map-update" not in kinds
    # every pin this attach created is gone (and the dir it created)
    assert not pin_dir.exists() or sorted(p.name for p in pin_dir.iterdir()) == []

    calls, res, err = _pinning_attach(mod, tmp_path, lambda argv: False)
    assert err is None, err
    assert res is not None and res["action"] == "attach"
    assert "EEXIST" not in str(res)
    kinds = [_kind(c) for c in calls]
    assert "attach:dbc0" in kinds and "attach:dbc1" in kinds
    assert not any(k.startswith("detach:") for k in kinds)
    assert sorted(p.name for p in pin_dir.iterdir()) == sorted(_XDP_PIN_NAMES)


def test_xdp_ctl_rollback_keeps_preexisting_pins(tmp_path: Path) -> None:
    """Rollback removes only pins it created; an unrelated pre-existing pin and
    the pre-existing pin dir survive, and a failed unlink does not stop the rest."""
    mod = _load_xdp_ctl()
    _fake_sysfs(tmp_path / "net", {"dbc0": "1", "dbc1": "1"})
    pin_dir = tmp_path / "pin"
    pin_dir.mkdir()
    (pin_dir / "unrelated_map").write_text("keep", encoding="utf-8")

    real_unlink = Path.unlink

    def flaky_unlink(self, *a, **kw):
        if self.name == "tx_port":
            raise PermissionError(13, "Permission denied", str(self))
        return real_unlink(self, *a, **kw)

    with patch.object(Path, "unlink", flaky_unlink):
        _, res, err = _pinning_attach(
            mod,
            tmp_path,
            lambda argv: argv[1:3] == ["net", "attach"] and argv[-1] == "dbc1",
        )
    assert res is None and err is not None
    assert "tx_port(err=13)" in err
    left = sorted(p.name for p in pin_dir.iterdir())
    assert left == ["tx_port", "unrelated_map"]


def test_xdp_ctl_refuses_host_side_port_before_any_bpftool_call(tmp_path: Path) -> None:
    mod = _load_xdp_ctl()
    _fake_sysfs(tmp_path / "net", {"dbc0": "1", "dbc1": "65534"})
    calls, res, err = _run_attach(mod, tmp_path, lambda argv: False)
    assert res is None and err is not None and "ARPHRD 65534" in err
    assert calls == []


def test_xdp_ctl_dry_run_rollback_plan_is_rendered(tmp_path: Path) -> None:
    mod = _load_xdp_ctl()
    out = subprocess.run(
        [
            "python3",
            str(XDP_CTL_PY),
            "--attach",
            "--dry-run",
            "--json",
            "--ifaces",
            "dbcA,dbcB",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert out.returncode == 0, out.stderr
    cmds = json.loads(out.stdout)["commands"]
    attach_idx = [i for i, c in enumerate(cmds) if " net attach " in c]
    map_idx = [i for i, c in enumerate(cmds) if " map update " in c]
    assert attach_idx and map_idx and max(attach_idx) < min(map_idx)
    del mod, tmp_path
