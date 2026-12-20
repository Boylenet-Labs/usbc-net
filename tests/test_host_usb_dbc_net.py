# SPDX-License-Identifier: GPL-2.0-only
"""Track boylenet6 host-side usb_dbc_net.c optimization & safety tests.

Compiles and executes real C extracted from driver/host/usb_dbc_net.c
(plus a real Kbuild compile of usb_dbc_net.ko in scratch storage) covering:
  1. tx_sf_seq monotonicity, u16 wraparound, and usb_submit_urb() failure safety
     on both linear (dbc_submit_tx_locked) and SG (usb_dbc_v5_xmit_sg) TX paths,
     including Rule 7 negative control for rx_v5_seq_gaps.
  2. Module parameter defaults and strict fail-closed -EINVAL validation helpers
     (rx_pool_size, rx_urb_batch, tx_coalesce_bytes) wired in usb_dbc_probe().
  3. Opt-in rx_urb_batch refill batching, anti-starvation floor, budget exit,
     -EPIPE parking, and coalesced delayed_work retry in usb_dbc_napi_poll().
  4. Opt-in tx_coalesce_bytes early flush in v5 TX, v4 TX, and XDP flush paths,
     plus single READ_ONCE(coalesce_us) sampling.
  5. rx_pool / ring teardown stale-state hygiene and ethtool -S 24-counter parity.
  6. Real Kbuild compilation of usb_dbc_net.ko (-Wall -Wextra -Werror, W=1) with
     zero warnings/errors and no absolute symlinks.
"""

from __future__ import annotations

import importlib
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

fx: Any = importlib.import_module("_usbc_harness")

REPO_ROOT = Path(__file__).resolve().parents[1]
HOST_DIR = REPO_ROOT / "driver" / "host"
HOST_C = HOST_DIR / "usb_dbc_net.c"

_STRUCT_NAMES = (
    "dbc_net_v4_hdr",
    "dbc_net_v5_sf_hdr",
    "dbc_net_v5_sub_hdr",
    "dbc_rx_meta",
    "dbc_urb_slot",
    "dbc_tx_spsc",
    "usb_dbc_net",
)

_CRC_SHIM = r"""
static u32 g_crc_t[256];
static u32 crc32c(u32 crc, const void *p, size_t len)
{
	const u8 *b = p;
	if (!g_crc_t[1]) {
		for (u32 i = 0; i < 256; i++) {
			u32 c = i;
			for (int k = 0; k < 8; k++)
				c = (c >> 1) ^ ((c & 1U) ? 0x82F63B78U : 0U);
			g_crc_t[i] = c;
		}
	}
	while (len--)
		crc = g_crc_t[(crc ^ *b++) & 0xffU] ^ (crc >> 8);
	return crc;
}
static inline int sysfs_streq(const char *a, const char *b)
{
	return a && b && !strcmp(a, b);
}
#define EBADMSG 74
#define EILSEQ 84
#define EPROTO 71
struct tcphdr { u8 b[20]; };
"""


def _hsrc() -> str:
    return HOST_C.read_text(encoding="utf-8")


def _cc(tmp_path: Path, name: str, code: str, *flags: str) -> Path:
    cc = shutil.which("gcc") or shutil.which("cc")
    if not cc:
        pytest.skip("C compiler unavailable")
    src = tmp_path / f"{name}.c"
    exe = tmp_path / name
    src.write_text(code, encoding="utf-8")
    r = subprocess.run(
        [cc, "-O2", "-Wall", "-Wextra", "-Werror", *flags, str(src), "-o", str(exe)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 0, f"compile failed ({name}):\n{r.stderr}\n{r.stdout}"
    return exe


def _run(exe: Path) -> str:
    r = subprocess.run([str(exe)], capture_output=True, text=True, check=False, timeout=30)
    assert r.returncode == 0, f"runtime failed ({exe.name}): rc={r.returncode}\n{r.stderr}\n{r.stdout}"
    return r.stdout


def _extract_structs(src: str) -> str:
    return "\n".join(fx._extract_struct(src, n) for n in _STRUCT_NAMES)


def _param_defaults_and_bounds_source(src: str) -> str:
    return (
        fx.HOST_SHIM
        + fx._host_defines(src)
        + "".join(
            fx._extract_c_func(src, fn)
            for fn in (
                "dbc_rx_pool_size_valid",
                "dbc_rx_urb_batch_valid",
                "dbc_tx_coalesce_bytes_valid",
            )
        )
        + r"""
int main(void)
{
	/* rx_pool_size bounds */
	printf("POOL_0_32 %d\n", dbc_rx_pool_size_valid(0, 32));
	printf("POOL_31_32 %d\n", dbc_rx_pool_size_valid(31, 32));
	printf("POOL_32_32 %d\n", dbc_rx_pool_size_valid(32, 32));
	printf("POOL_1024_32 %d\n", dbc_rx_pool_size_valid(1024, 32));
	printf("POOL_1025_32 %d\n", dbc_rx_pool_size_valid(1025, 32));
	printf("POOL_1_64 %d\n", dbc_rx_pool_size_valid(1, 64));
	printf("POOL_64_64 %d\n", dbc_rx_pool_size_valid(64, 64));

	/* rx_urb_batch bounds */
	printf("BATCH_0_32 %d\n", dbc_rx_urb_batch_valid(0, 32));
	printf("BATCH_1_32 %d\n", dbc_rx_urb_batch_valid(1, 32));
	printf("BATCH_8_32 %d\n", dbc_rx_urb_batch_valid(8, 32));
	printf("BATCH_32_32 %d\n", dbc_rx_urb_batch_valid(32, 32));
	printf("BATCH_33_32 %d\n", dbc_rx_urb_batch_valid(33, 32));
	printf("BATCH_33_64 %d\n", dbc_rx_urb_batch_valid(33, 64));
	printf("BATCH_5_4 %d\n", dbc_rx_urb_batch_valid(5, 4));
	printf("BATCH_4_4 %d\n", dbc_rx_urb_batch_valid(4, 4));
	printf("BATCH_1_1 %d\n", dbc_rx_urb_batch_valid(1, 1));
	printf("BATCH_2_1 %d\n", dbc_rx_urb_batch_valid(2, 1));

	/* tx_coalesce_bytes bounds */
	printf("COAL_0 %d\n", dbc_tx_coalesce_bytes_valid(0));
	printf("COAL_1 %d\n", dbc_tx_coalesce_bytes_valid(1));
	printf("COAL_1023 %d\n", dbc_tx_coalesce_bytes_valid(1023));
	printf("COAL_1024 %d\n", dbc_tx_coalesce_bytes_valid(1024));
	printf("COAL_16384 %d\n", dbc_tx_coalesce_bytes_valid(16384));
	printf("COAL_65536 %d\n", dbc_tx_coalesce_bytes_valid(65536));
	printf("COAL_65537 %d\n", dbc_tx_coalesce_bytes_valid(65537));
	return 0;
}
"""
    )


def test_boylenet6_module_params_defaults_and_probe_einval(tmp_path: Path) -> None:
    h = _hsrc()
    # boylenet5 defaults remain unchanged for 100% backward compatibility
    assert 'static char *proto_mode = "v3";' in h
    assert 'static char *v5_crc_mode = "full";' in h
    assert "static bool tx_spsc;" in h
    assert "static bool tx_sg;" in h
    assert "static unsigned int max_superframe_bytes = DBC_V5_TX_SF_MAX;" in h
    assert "static unsigned int rx_pool_size;" in h
    assert "static unsigned int coalesce_us = DBC_DEFAULT_COALESCE_US;" in h

    # New opt-in boylenet6 tuning params default to 0 (exact boylenet5 behavior)
    assert "#define DBC_MAX_RX_URB_BATCH\t(DBC_MAX_URBS / 2U)" in h
    assert "#define DBC_MIN_TX_COALESCE_BYTES\tDBC_MAX_PACKET" in h
    assert "static unsigned int rx_urb_batch;" in h
    assert "module_param(rx_urb_batch, uint, 0444);" in h
    assert "static unsigned int tx_coalesce_bytes;" in h
    assert "module_param(tx_coalesce_bytes, uint, 0444);" in h

    # Fail-closed -EINVAL validation wired in usb_dbc_probe() BEFORE alloc_netdev()
    probe = fx._extract_c_func(h, "usb_dbc_probe")
    alloc_pos = probe.index("alloc_netdev(")
    for helper in (
        "dbc_rx_pool_size_valid(rx_pool_size, eff_rx_urbs)",
        "dbc_rx_urb_batch_valid(rx_urb_batch, eff_rx_urbs)",
        "dbc_tx_coalesce_bytes_valid(tx_coalesce_bytes)",
    ):
        assert helper in probe, f"missing probe validation: {helper}"
        pos = probe.index(helper)
        assert pos < alloc_pos, f"{helper} must run before alloc_netdev()"
        block = probe[pos : probe.index("}", pos)]
        assert "return -EINVAL;" in block, f"{helper} must fail closed with -EINVAL"

    # Execute compiled C bounds tests
    exe = _cc(
        tmp_path,
        "b6_param_bounds",
        _param_defaults_and_bounds_source(h),
        "-Wno-unused-variable",
        "-Wno-unused-function",
    )
    out = dict(line.split() for line in _run(exe).splitlines())
    expected = {
        "POOL_0_32": "1",
        "POOL_31_32": "0",
        "POOL_32_32": "1",
        "POOL_1024_32": "1",
        "POOL_1025_32": "0",
        "POOL_1_64": "0",
        "POOL_64_64": "1",
        "BATCH_0_32": "1",
        "BATCH_1_32": "1",
        "BATCH_8_32": "1",
        "BATCH_32_32": "1",
        "BATCH_33_32": "0",
        "BATCH_33_64": "0",
        "BATCH_5_4": "0",
        "BATCH_4_4": "1",
        "BATCH_1_1": "1",
        "BATCH_2_1": "0",
        "COAL_0": "1",
        "COAL_1": "0",
        "COAL_1023": "0",
        "COAL_1024": "1",
        "COAL_16384": "1",
        "COAL_65536": "1",
        "COAL_65537": "0",
    }
    assert out == expected


def test_tx_sf_seq_no_false_gap_on_submit_error_linear_and_sg(tmp_path: Path) -> None:
    """usb_submit_urb() failures must NEVER advance tx_sf_seq (host linear + SG)."""
    h = _hsrc()
    shim = (
        fx.HOST_SHIM.replace(
            "static void usb_dbc_tx_complete(struct urb *urb) { (void)urb; }\n", ""
        )
        .replace(
            "struct scatterlist { int x; };",
            "struct scatterlist { const u8 *p; u32 len; int end; };",
        )
        .replace(
            "struct skb_shared_info { u8 b[320]; };",
            "struct skb_shared_info { unsigned int nr_frags; unsigned short gso_size; unsigned int gso_type; unsigned short gso_segs; };",
        )
        .replace(
            "int frag; struct net_device *dev; };",
            "int frag; struct net_device *dev; struct skb_shared_info sh; int fl; unsigned int data_len; };",
        )
        .replace(
            '\tprintf("%s.urb%d zlp=%d ", cur, g_submits++, !!(u->transfer_flags & URB_ZERO_PACKET));\n'
            '\tphex(u->transfer_buffer, (size_t)u->transfer_buffer_length); printf("\\n");',
            "\t(void)u; g_submits++;",
        )
    )
    extra = r"""
#define MAX_SKB_FRAGS 17U
#define SKB_GSO_TCPV4 (1U << 0)
#define SKB_GSO_TCPV6 (1U << 4)
#define SKB_GSO_DODGY (1U << 1)
#define SKB_GSO_TCP_ECN (1U << 2)
#define smp_mb() __atomic_thread_fence(__ATOMIC_SEQ_CST)
#define smp_load_acquire(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define smp_store_release(p, v) __atomic_store_n((p), (v), __ATOMIC_RELEASE)
struct netdev_queue { int stopped; };
static struct netdev_queue g_txq;
static inline struct netdev_queue *netdev_get_tx_queue(struct net_device *d, int i) { (void)d; (void)i; return &g_txq; }
static inline bool netif_xmit_stopped(const struct netdev_queue *q) { return q->stopped; }
static inline void netif_wake_queue(struct net_device *d) { (void)d; g_txq.stopped = 0; }
static inline void netif_stop_queue(struct net_device *d) { (void)d; g_txq.stopped = 1; }
static inline bool schedule_work(struct work_struct *w) { (void)w; return true; }
static inline void dev_consume_skb_any(struct sk_buff *s) { free(s->head); free(s); }
static inline void dev_kfree_skb_any(struct sk_buff *s) { free(s->head); free(s); }
static u32 skb_crc32c(const struct sk_buff *s, int off, int len, u32 crc) { return crc32c(crc, s->data + off, (size_t)len); }
static inline bool skb_has_frag_list(const struct sk_buff *s) { return s->fl; }
#define skb_shinfo(s) (&(s)->sh)
static inline void sg_init_table(struct scatterlist *sg, unsigned int n) { memset(sg, 0, n * sizeof(*sg)); sg[n - 1].end = 1; }
static inline void sg_set_buf(struct scatterlist *sg, const void *b, unsigned int l) { sg->p = b; sg->len = l; }
static int skb_to_sgvec(struct sk_buff *s, struct scatterlist *sg, int off, int len)
{
	(void)off;
	sg[0].p = s->data; sg[0].len = (u32)len; sg[0].end = 1;
	return 1;
}
static inline unsigned int usb_rcvbulkpipe(struct usb_device *u, u8 ep) { (void)u; return ep; }
static void usb_dbc_rx_xdp(struct usb_dbc_net *priv, struct bpf_prog *prog,
			   const u8 *pkt, u32 plen, __be16 proto)
{ (void)priv; (void)prog; (void)pkt; (void)plen; (void)proto; }
"""
    funcs = "".join(
        fx._extract_c_func(h, fn)
        for fn in (
            "dbc_v5_crc_finish",
            "dbc_v5_put_sf_hdr",
            "dbc_v5_hdr_crc",
            "dbc_v5_crc_mode_of",
            "dbc_v5_put_sub_hdr",
            "dbc_v5_gso_ok",
            "dbc_v5_ip_len_ok",
            "dbc_v5_sub_ok",
            "dbc_v5_sf_check",
            "dbc_tx_spsc_push",
            "dbc_tx_spsc_pop",
            "dbc_tx_spsc_empty",
            "usb_dbc_tx_reap_locked",
            "usb_dbc_tx_spsc_recheck_locked",
            "usb_dbc_tx_sg_done",
            "dbc_submit_tx_locked",
            "usb_dbc_tx_reap",
            "usb_dbc_tx_complete",
            "usb_dbc_tx_commit_locked",
            "usb_dbc_v5_tx_cap",
            "usb_dbc_v5_tx_reserve_locked",
            "usb_dbc_v5_tx_commit_locked",
            "usb_dbc_v5_xmit_sg",
            "usb_dbc_v5_rx_set_gso",
            "usb_dbc_rx_deliver_skb",
            "usb_dbc_deliver_l3",
            "usb_dbc_v5_deliver_sf",
        )
    )
    main = r"""
static struct usb_dbc_net TX, RX;
static struct net_device ND;
static struct dbc_urb_slot SL[4];
static struct urb URB[4];
static u8 BUF[4][65536];
static bool usb_dbc_v5_rx_zc(struct usb_dbc_net *priv, struct dbc_urb_slot *slot,
			     u32 l3_off, u32 plen, const struct dbc_rx_meta *m)
{ (void)priv; (void)slot; (void)l3_off; (void)plen; (void)m; return false; }

static void make_udp4(u8 *dst, u32 tot)
{
	memset(dst, 0x33, tot);
	dst[0] = 0x45; dst[2] = (u8)(tot >> 8); dst[3] = (u8)(tot & 0xff); dst[9] = 17;
}
static struct sk_buff *mk_skb(u32 len)
{
	struct sk_buff *s = calloc(1, sizeof(*s));
	s->head = calloc(1, len); s->data = s->head; s->len = len;
	make_udp4(s->head, len);
	return s;
}
static void stage_linear(u32 len)
{
	u8 pkt[256];
	make_udp4(pkt, len);
	u8 *sub = usb_dbc_v5_tx_reserve_locked(&TX, len);
	if (!sub) { fprintf(stderr, "reserve failed\n"); exit(99); }
	memcpy(sub + DBC_V5_SUB_HDR_LEN, pkt, len);
	usb_dbc_v5_tx_commit_locked(&TX, sub, len, 0, 0, 0, 0, 0);
}
static int rx_accept(const u8 *sf, u32 len)
{
	int rc = dbc_v5_sf_check(sf, len, DBC_NET_V5_CRC_FULL);
	if (rc != (int)len) return rc;
	usb_dbc_v5_deliver_sf(&RX, sf, NULL);
	return rc;
}
static u16 sf_seq_of(const u8 *sf) { return ((u16)sf[6] << 8) | sf[7]; }

int main(void)
{
	g_priv = &TX; TX.netdev = &ND; RX.netdev = &ND; g_napi_dev = &ND;
	ND.carrier = 1; TX.is_v5 = true; TX.urb_buf_size = 65536; TX.v5_tx_sf_max = 65536;
	RX.is_v5 = true; RX.napi_enabled = true;
	INIT_LIST_HEAD(&TX.tx_free_list);
	for (int i = 0; i < 4; i++) {
		SL[i].priv = &TX; SL[i].urb = &URB[i]; URB[i].context = &SL[i];
		SL[i].buf = BUF[i]; SL[i].buf_size = 65536;
		SL[i].sg = calloc(DBC_TX_SG_ENTS, sizeof(struct scatterlist));
		SL[i].sg_table.sgl = SL[i].sg; SL[i].sg_table.orig_nents = DBC_TX_SG_ENTS;
		SL[i].sg_hdr = calloc(1, DBC_V5_HDRS_LEN);
		INIT_LIST_HEAD(&SL[i].list); list_add_tail(&SL[i].list, &TX.tx_free_list);
	}
	TX.tx_sf_seq = 0xfffe;

	/* Linear submit #1 succeeds -> seq 0xfffe */
	stage_linear(64);
	struct dbc_urb_slot *st = TX.tx_staging; size_t slen = TX.tx_staging_len;
	TX.tx_staging = NULL; TX.tx_staging_len = 0;
	g_submit_rc = 0;
	int r = dbc_submit_tx_locked(&TX, st, slen);
	int rxrc = rx_accept(st->buf, (u32)slen);
	printf("LIN_OK1 r=%d seq=%u next=%u rx=%d\n", r, sf_seq_of(st->buf), TX.tx_sf_seq, rxrc);
	URB[0].status = 0; usb_dbc_tx_complete(&URB[0]);

	/* Linear submit fails with -ENOMEM -> tx_sf_seq MUST stay 0xffff */
	stage_linear(64);
	st = TX.tx_staging; slen = TX.tx_staging_len;
	TX.tx_staging = NULL; TX.tx_staging_len = 0;
	g_submit_rc = -ENOMEM;
	r = dbc_submit_tx_locked(&TX, st, slen);
	printf("LIN_FAIL r=%d next=%u dropped=%lld\n", r, TX.tx_sf_seq, TX.tx_dropped.counter);

	/* Linear submit #2 succeeds -> seq 0xffff, wraps tx_sf_seq -> 0 */
	stage_linear(64);
	st = TX.tx_staging; slen = TX.tx_staging_len;
	TX.tx_staging = NULL; TX.tx_staging_len = 0;
	g_submit_rc = 0;
	r = dbc_submit_tx_locked(&TX, st, slen);
	rxrc = rx_accept(st->buf, (u32)slen);
	printf("LIN_OK2 r=%d seq=%u next=%u rx=%d\n", r, sf_seq_of(st->buf), TX.tx_sf_seq, rxrc);
	URB[2].status = 0; usb_dbc_tx_complete(&URB[2]);

	/* SG submit fails with -ENOMEM -> tx_sf_seq MUST stay 0 */
	struct sk_buff *sk_fail = mk_skb(64);
	g_submit_rc = -ENOMEM;
	r = usb_dbc_v5_xmit_sg(&TX, sk_fail, 0, 0, 0, 0, 0);
	free(sk_fail->head); free(sk_fail);
	printf("SG_FAIL r=%d next=%u\n", r, TX.tx_sf_seq);

	/* SG submit fails with -ESHUTDOWN -> tx_sf_seq MUST stay 0 (reset dead/carrier after) */
	struct sk_buff *sk_shut = mk_skb(64);
	g_submit_rc = -ESHUTDOWN;
	r = usb_dbc_v5_xmit_sg(&TX, sk_shut, 0, 0, 0, 0, 0);
	free(sk_shut->head); free(sk_shut);
	printf("SG_SHUT r=%d next=%u\n", r, TX.tx_sf_seq);
	TX.dead = false; ND.carrier = 1;

	/* SG submit succeeds -> seq 0, next 1, RX sees 0 gaps across wraparound + failures */
	struct sk_buff *sk_ok = mk_skb(64);
	g_submit_rc = 0;
	r = usb_dbc_v5_xmit_sg(&TX, sk_ok, 0, 0, 0, 0, 0);
	u8 sf_sg[DBC_V5_HDRS_LEN + 64];
	memcpy(sf_sg, SL[1].sg_hdr, DBC_V5_HDRS_LEN);
	memcpy(sf_sg + DBC_V5_HDRS_LEN, sk_ok->data, 64);
	rxrc = rx_accept(sf_sg, sizeof(sf_sg));
	printf("SG_OK r=%d seq=%u next=%u rx=%d gaps=%lld\n",
	       r, sf_seq_of(sf_sg), TX.tx_sf_seq, rxrc,
	       RX.rx_v5_seq_gaps.counter);
	URB[1].status = 0; usb_dbc_tx_complete(&URB[1]);

	/* Rule 7 negative control: skip seq 1 and deliver seq 2 -> gaps MUST become 1 */
	u8 sf_gap[DBC_V5_HDRS_LEN + 64];
	make_udp4(sf_gap + DBC_V5_HDRS_LEN, 64);
	dbc_v5_put_sub_hdr(sf_gap + DBC_V5_SF_HDR_LEN, 64, 0, 0, 0, 0, 0);
	u32 bc = crc32c(~0U, sf_gap + DBC_V5_SF_HDR_LEN, sizeof(sf_gap) - DBC_V5_SF_HDR_LEN);
	dbc_v5_put_sf_hdr(sf_gap, 1, sizeof(sf_gap), 2, bc, DBC_NET_V5_CRC_FULL);
	rxrc = rx_accept(sf_gap, sizeof(sf_gap));
	printf("NEG_CTRL rx=%d gaps=%lld\n", rxrc, RX.rx_v5_seq_gaps.counter);
	return 0;
}
"""
    text = (
        shim
        + _CRC_SHIM
        + fx._host_defines(h)
        + "struct usb_dbc_net;\n"
        + _extract_structs(h)
        + extra
        + "static void usb_dbc_tx_complete(struct urb *urb);\n"
        + "static bool usb_dbc_v5_rx_zc(struct usb_dbc_net *priv, struct dbc_urb_slot *slot, u32 l3_off, u32 plen, const struct dbc_rx_meta *m);\n"
        + funcs
        + main
    )
    exe = _cc(
        tmp_path,
        "b6_seq_fix",
        text,
        "-Wno-unused-variable",
        "-Wno-unused-but-set-variable",
        "-Wno-unused-function",
        "-Wno-sign-compare",
    )
    out = _run(exe)
    assert "LIN_OK1 r=0 seq=65534 next=65535 rx=92" in out, out
    assert "LIN_FAIL r=-12 next=65535 dropped=1" in out, out
    assert "LIN_OK2 r=0 seq=65535 next=0 rx=92" in out, out
    assert "SG_FAIL r=-12 next=0" in out, out
    assert "SG_SHUT r=-108 next=0" in out, out
    assert "SG_OK r=0 seq=0 next=1 rx=92 gaps=0" in out, out
    assert "NEG_CTRL rx=92 gaps=1" in out, out


def test_rx_urb_batch_refill_antistarvation_and_epipe(tmp_path: Path) -> None:
    """usb_dbc_napi_poll() batches RX refills per rx_urb_batch with anti-starvation."""
    h = _hsrc()
    shim = fx.HOST_SHIM.replace(
        "struct urb { int status;", "struct urb { u32 actual_length; int status;"
    )
    extra = r"""
typedef unsigned int gfp_t;
#define rcu_read_lock() do { } while (0)
#define rcu_read_unlock() do { } while (0)
static int g_events_len, g_submit_fail_rc, g_sched_retry, g_parked;
static char g_events[256];
static inline void napi_schedule(struct napi_struct *n) { (void)n; }
static inline bool napi_complete_done(struct napi_struct *n, int w) { (void)n; (void)w; return true; }
static inline void xdp_do_flush(void) { }
static inline void schedule_work(struct work_struct *w) { (void)w; }
static inline void schedule_delayed_work(struct delayed_work *w, unsigned long j) { (void)w; (void)j; g_sched_retry++; }
static inline unsigned long msecs_to_jiffies(unsigned int m) { return m; }
static void ev(char ch) { if (g_events_len < (int)sizeof(g_events) - 1) { g_events[g_events_len++] = ch; g_events[g_events_len] = 0; } }
static int usb_dbc_submit_rx_slot(struct usb_dbc_net *priv, struct dbc_urb_slot *slot, gfp_t f)
{
	(void)priv; (void)slot; (void)f;
	if (g_submit_fail_rc) return g_submit_fail_rc;
	ev('S');
	return 0;
}
static void usb_dbc_park_rx_slot(struct usb_dbc_net *priv, struct dbc_urb_slot *slot)
{
	(void)priv; (void)slot;
	g_parked++;
	ev('K');
}
static void usb_dbc_v5_rx_xfer(struct usb_dbc_net *priv, struct dbc_urb_slot *slot, u32 actual, bool xfer_end, int *work_done)
{ (void)priv; (void)slot; (void)actual; (void)xfer_end; ev('P'); (*work_done)++; }
static void usb_dbc_rx_v4_xfer(struct usb_dbc_net *priv, const u8 *data, size_t len, bool xfer_end, int *work_done)
{ (void)priv; (void)data; (void)len; (void)xfer_end; ev('P'); (*work_done)++; }
static void usb_dbc_process_rx_bytes(struct usb_dbc_net *priv, const u8 *data, size_t len, int *work_done, int budget)
{ (void)priv; (void)data; (void)len; (void)budget; ev('P'); (*work_done)++; }
static void usb_dbc_rx_resync(struct usb_dbc_net *priv) { priv->rx_resync = false; }
static size_t usb_dbc_parse_span(struct usb_dbc_net *priv, const u8 *buf, size_t len, int *work_done, int budget)
{ (void)priv; (void)buf; (void)len; (void)work_done; (void)budget; return 0; }
"""
    main = r"""
#define MAX_SL 32
static struct usb_dbc_net PR;
static struct net_device ND;
static struct dbc_urb_slot SL[MAX_SL];
static struct urb RU[MAX_SL];
static u8 RB[MAX_SL][64];

static void setup_n(unsigned int rx_cnt, unsigned int batch, unsigned int n_done, int epipe_idx)
{
	memset(&PR, 0, sizeof(PR));
	g_events_len = 0; g_events[0] = 0; g_submit_fail_rc = 0; g_sched_retry = 0; g_parked = 0;
	PR.netdev = &ND; PR.is_v5 = true; PR.rx_urb_count = rx_cnt; PR.rx_urb_batch = batch;
	INIT_LIST_HEAD(&PR.rx_done_list); INIT_LIST_HEAD(&PR.rx_parked_list);
	for (unsigned int i = 0; i < n_done; i++) {
		SL[i].priv = &PR; SL[i].urb = &RU[i]; SL[i].buf = RB[i]; SL[i].buf_size = 64;
		INIT_LIST_HEAD(&SL[i].list);
		RU[i].status = ((int)i == epipe_idx) ? -EPIPE : 0;
		RU[i].actual_length = 32; RU[i].transfer_buffer_length = 64;
		list_add_tail(&SL[i].list, &PR.rx_done_list);
	}
}
int main(void)
{
	/* 1. Default rx_urb_batch=0 -> interleaved P S P S (exact boylenet5) */
	setup_n(32, 0, 5, -1);
	int w = usb_dbc_napi_poll(&PR.napi, 64);
	printf("DEF w=%d ev=%s\n", w, g_events);

	/* 2. rx_urb_batch=4, 10 done -> PPPPSSSS PPPPSSSS PPSS */
	setup_n(32, 4, 10, -1);
	w = usb_dbc_napi_poll(&PR.napi, 64);
	printf("B4 w=%d ev=%s\n", w, g_events);

	/* 3. Anti-starvation: rx_urb_batch=24, rx_urb_count=32 (half=16), 20 done */
	setup_n(32, 24, 20, -1);
	w = usb_dbc_napi_poll(&PR.napi, 64);
	printf("AS w=%d ev=%s\n", w, g_events);

	/* 4. Budget hit: budget=3, batch=8, 5 done -> 3 parsed + 3 flushed, 2 left */
	setup_n(32, 8, 5, -1);
	w = usb_dbc_napi_poll(&PR.napi, 3);
	printf("BUD w=%d ev=%s rem=%d\n", w, g_events, !list_empty(&PR.rx_done_list));

	/* 5. -EPIPE mid-batch: 3 good buffered then slot 3 halts -> all 3 parked (KKK), 0 submitted */
	setup_n(32, 8, 5, 3);
	w = usb_dbc_napi_poll(&PR.napi, 64);
	printf("EP w=%d ev=%s parked=%d halted=%d\n", w, g_events, g_parked, PR.rx_halted);

	/* 6. Transient -ENOMEM on batch of 4 -> 4 rx_errors, 4 parked, 1 retry scheduled */
	setup_n(32, 4, 4, -1);
	g_submit_fail_rc = -ENOMEM;
	w = usb_dbc_napi_poll(&PR.napi, 64);
	printf("ERR w=%d ev=%s errs=%lld parked=%d sched=%d\n",
	       w, g_events, PR.rx_errors.counter, g_parked, g_sched_retry);
	return 0;
}
"""
    text = (
        shim
        + fx._host_defines(h)
        + "struct usb_dbc_net;\n"
        + _extract_structs(h)
        + extra
        + fx._extract_c_func(h, "usb_dbc_napi_poll")
        + main
    )
    exe = _cc(tmp_path, "b6_rx_batch", text, "-Wno-unused-variable", "-Wno-unused-function")
    out = dict(line.split(" ", 1) for line in _run(exe).splitlines())
    assert out["DEF"] == "w=5 ev=PSPSPSPSPS"
    assert out["B4"] == "w=10 ev=PPPPSSSSPPPPSSSSPPSS"
    assert out["AS"] == "w=20 ev=" + ("P" * 16) + ("S" * 16) + "PPPPSSSS"
    assert out["BUD"] == "w=3 ev=PPPSSS rem=1"
    assert out["EP"] == "w=4 ev=PPPKKKPK parked=4 halted=1"
    assert out["ERR"] == "w=4 ev=PPPPKKKK errs=4 parked=4 sched=1"


def test_tx_coalesce_bytes_v5_v4_and_xdp_flush(tmp_path: Path) -> None:
    """Opt-in tx_coalesce_bytes flushes early while default 0 matches boylenet5."""
    h = _hsrc()
    shim = fx.HOST_SHIM.replace(
        '\tprintf("%s.urb%d zlp=%d ", cur, g_submits++, !!(u->transfer_flags & URB_ZERO_PACKET));\n'
        '\tphex(u->transfer_buffer, (size_t)u->transfer_buffer_length); printf("\\n");',
        "\t(void)u; g_submits++;",
    )
    extra = r"""
#define MAX_SKB_FRAGS 17U
#define SKB_GSO_TCPV4 (1U << 0)
#define SKB_GSO_TCPV6 (1U << 4)
#define SKB_GSO_DODGY (1U << 1)
#define SKB_GSO_TCP_ECN (1U << 2)
typedef int netdev_tx_t;
#define NETDEV_TX_OK 0
#define NETDEV_TX_BUSY 1
static int g_xmit_more;
#define smp_mb() __atomic_thread_fence(__ATOMIC_SEQ_CST)
#define smp_load_acquire(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define smp_store_release(p, v) __atomic_store_n((p), (v), __ATOMIC_RELEASE)
struct netdev_queue { int stopped; };
static struct netdev_queue g_txq;
static inline struct netdev_queue *netdev_get_tx_queue(struct net_device *d, int i) { (void)d; (void)i; return &g_txq; }
static inline bool netif_xmit_stopped(const struct netdev_queue *q) { return q->stopped; }
static inline void netif_wake_queue(struct net_device *d) { (void)d; g_txq.stopped = 0; }
static inline void netif_stop_queue(struct net_device *d) { (void)d; g_txq.stopped = 1; }
static inline void dev_kfree_skb_any(struct sk_buff *s) { free(s->head); free(s); }
static inline void consume_skb(struct sk_buff *s) { dev_kfree_skb_any(s); }
static inline bool skb_is_gso(const struct sk_buff *s) { (void)s; return false; }
static inline bool skb_is_nonlinear(const struct sk_buff *s) { (void)s; return false; }
static inline int skb_checksum_start_offset(const struct sk_buff *s) { (void)s; return 20; }
static inline int skb_csum_hwoffload_help(struct sk_buff *s, u64 f) { (void)s; (void)f; return 0; }
static inline int skb_copy_bits(const struct sk_buff *s, int off, void *to, int len)
{ memcpy(to, s->data + off, (size_t)len); return 0; }
static inline bool netdev_xmit_more(void) { return g_xmit_more != 0; }
static inline int dbc_v5_gso_wire(const struct sk_buff *s, u8 *f, u8 *gt, u16 *gs)
{ (void)s; (void)f; (void)gt; (void)gs; return -EPROTONOSUPPORT; }
static int usb_dbc_v5_xmit_sg(struct usb_dbc_net *priv, struct sk_buff *skb, u8 f, u8 gt, u16 gs, u16 cs, u16 co)
{ (void)priv; (void)skb; (void)f; (void)gt; (void)gs; (void)cs; (void)co; return -EAGAIN; }
"""
    funcs = "".join(
        fx._extract_c_func(h, fn)
        for fn in (
            "dbc_hdr_len",
            "dbc_write_hdr",
            "dbc_v5_crc_finish",
            "dbc_v5_put_sf_hdr",
            "dbc_v5_hdr_crc",
            "dbc_v5_put_sub_hdr",
            "dbc_tx_spsc_push",
            "dbc_tx_spsc_pop",
            "dbc_tx_spsc_empty",
            "usb_dbc_tx_reap_locked",
            "usb_dbc_tx_spsc_recheck_locked",
            "dbc_submit_tx_locked",
            "usb_dbc_tx_reserve_locked",
            "usb_dbc_tx_commit_locked",
            "usb_dbc_v5_tx_cap",
            "usb_dbc_v5_tx_reserve_locked",
            "usb_dbc_v5_tx_commit_locked",
            "usb_dbc_v5_tx_unreserve_locked",
            "usb_dbc_xdp_flush_locked",
            "usb_dbc_v5_start_xmit",
            "usb_dbc_start_xmit",
        )
    )
    main = r"""
static struct usb_dbc_net PR;
static struct net_device ND;
static struct dbc_urb_slot SL[4];
static struct urb URB[4];
static u8 BUF[4][65536];

static struct sk_buff *mk_skb(u32 len)
{
	struct sk_buff *s = calloc(1, sizeof(*s));
	s->head = calloc(1, len); s->data = s->head; s->len = len;
	s->head[0] = 0x45; s->head[2] = (u8)(len >> 8); s->head[3] = (u8)(len & 0xff); s->head[9] = 17;
	return s;
}
static void reset(bool is_v4, bool is_v5, unsigned int coal_b, unsigned int sf_max)
{
	memset(&PR, 0, sizeof(PR)); memset(&ND, 0, sizeof(ND));
	g_priv = &PR; PR.netdev = &ND; ND.carrier = 1; ND.max_mtu = 63460;
	PR.is_v4 = is_v4; PR.is_v5 = is_v5; PR.urb_buf_size = 65536;
	PR.v5_tx_sf_max = sf_max; PR.tx_coalesce_bytes = coal_b;
	PR.tx_in_flight = 2; g_xmit_more = 1; coalesce_us = 25; g_submits = 0;
	INIT_LIST_HEAD(&PR.tx_free_list);
	for (int i = 0; i < 4; i++) {
		SL[i].priv = &PR; SL[i].urb = &URB[i]; SL[i].buf = BUF[i]; SL[i].buf_size = 65536;
		INIT_LIST_HEAD(&SL[i].list); list_add_tail(&SL[i].list, &PR.tx_free_list);
	}
}
int main(void)
{
	/* 1. v5 default (0): 2 x 2000 B stay staged */
	reset(false, true, 0, 63488);
	usb_dbc_start_xmit(mk_skb(2000), &ND);
	usb_dbc_start_xmit(mk_skb(2000), &ND);
	printf("V5_DEF subs=%d staged=%zu\n", g_submits, PR.tx_staging_len);

	/* 2. v5 tx_coalesce_bytes=4096: 1st stays staged, 2nd (4040 B)? wait 16+2*(12+2000)=4040 < 4096, 3rd hits 6052 >= 4096 */
	reset(false, true, 4096, 63488);
	usb_dbc_start_xmit(mk_skb(2000), &ND);
	int s1 = g_submits;
	usb_dbc_start_xmit(mk_skb(2000), &ND);
	int s2 = g_submits;
	usb_dbc_start_xmit(mk_skb(2000), &ND);
	printf("V5_4K s1=%d s2=%d s3=%d staged=%zu\n", s1, s2, g_submits, PR.tx_staging_len);

	/* 3. v5 tx_coalesce_bytes=65536 with sf_max=63488 -> capped to 63488 */
	reset(false, true, 65536, 63488);
	usb_dbc_start_xmit(mk_skb(63460), &ND);
	printf("V5_CAP subs=%d\n", g_submits);

	/* 4. v4 tx_coalesce_bytes=4096: 1st 2100 staged, 2nd 2100 (4228 >= 4096) flushes */
	reset(true, false, 4096, 0);
	usb_dbc_start_xmit(mk_skb(2100), &ND);
	s1 = g_submits;
	usb_dbc_start_xmit(mk_skb(2100), &ND);
	printf("V4_4K s1=%d s2=%d\n", s1, g_submits);

	/* 5. XDP flush honors tx_coalesce_bytes for v5 */
	reset(false, true, 2048, 63488);
	PR.tx_staging = &SL[0]; list_del_init(&SL[0].list);
	SL[0].tx_pkt_count = 1; SL[0].tx_pkt_bytes = 2000; PR.tx_staging_len = 2028;
	usb_dbc_xdp_flush_locked(&PR, false);
	s1 = g_submits;
	PR.tx_staging = &SL[1]; list_del_init(&SL[1].list);
	SL[1].tx_pkt_count = 1; SL[1].tx_pkt_bytes = 2040; PR.tx_staging_len = 2068;
	usb_dbc_xdp_flush_locked(&PR, false);
	printf("XDP_2K s1=%d s2=%d\n", s1, g_submits);
	return 0;
}
"""
    text = (
        shim
        + _CRC_SHIM
        + fx._host_defines(h)
        + "struct usb_dbc_net;\n"
        + _extract_structs(h)
        + extra
        + funcs
        + main
    )
    exe = _cc(
        tmp_path,
        "b6_tx_coal",
        text,
        "-Wno-unused-variable",
        "-Wno-unused-function",
        "-Wno-sign-compare",
    )
    out = _run(exe)
    assert "V5_DEF subs=0 staged=4040" in out, out
    assert "V5_4K s1=0 s2=0 s3=1 staged=0" in out, out
    assert "V5_CAP subs=1" in out, out
    assert "V4_4K s1=0 s2=1" in out, out
    assert "XDP_2K s1=0 s2=1" in out, out

    # Confirm single READ_ONCE(coalesce_us) sampling (no TOCTOU double-read)
    for fn in ("usb_dbc_v5_start_xmit", "usb_dbc_start_xmit"):
        body = fx._extract_c_func(h, fn)
        assert "READ_ONCE(coalesce_us)" in body, fn


def test_rx_pool_teardown_hygiene_and_ethtool_parity() -> None:
    """rx_dma_dev/rx_pp_truesize cleared cleanly; ethtool -S stays pinned at 24 indices."""
    h = _hsrc()
    pc = fx._extract_c_func(h, "usb_dbc_v5_rx_pool_create")
    fr = fx._extract_c_func(h, "usb_dbc_free_rings")
    assert "priv->rx_dma_dev = NULL;" in pc
    assert "priv->rx_pp_truesize = 0;" in pc
    assert "priv->rx_dma_dev = NULL;" in fr
    assert "priv->rx_pp_truesize = 0;" in fr
    assert "if (slot->page && priv->rx_pool)" in fr
    assert "slot->dma = 0;" in fr

    # Verify ethtool -S stays pinned at exact 24 counters (0..23)
    hb = h.split("static const char usb_dbc_stats[][ETH_GSTRING_LEN] = {", 1)[1].split("};", 1)[0]
    names = re.findall(r'"(\w+)"', hb)
    assert len(names) == 24
    assert names[16] == "rx_v5_seq_gaps"
    assert names[22] == "tx_spsc_handoffs"
    assert names[23] == "tx_sg_superframes"
    gs = fx._extract_c_func(h, "usb_dbc_get_stats")
    assert "data[24]" not in gs


_BENIGN_UBUNTU_INCLUDE_WARN_RE = re.compile(
    r"^cc1: warning: /usr/src/linux-headers-[^/\s]+/ubuntu/include: "
    r"No such file or directory \[-Wmissing-include-dirs\]$"
)


def _filter_kbuild_warnings(output: str) -> list[str]:
    return [
        ln
        for ln in output.splitlines()
        if "warning:" in ln.lower()
        and "compiler differs" not in ln.lower()
        and "warning: pahole version differs" not in ln.lower()
        and not _BENIGN_UBUNTU_INCLUDE_WARN_RE.match(ln.strip())
    ]


def test_filter_kbuild_warnings_rule7() -> None:
    """Rule 7: filter only the exact external ubuntu/include warning, never driver warnings."""
    sample = "\n".join(
        [
            "cc1: warning: /usr/src/linux-headers-7.0.0-48-boylenet-dbcnet/ubuntu/include: "
            "No such file or directory [-Wmissing-include-dirs]",
            "warning: the compiler differs from the one used to build the kernel",
            "warning: pahole version differs from the one used to build the kernel",
            "usb_dbc_net.c:123:4: warning: unused variable 'x' [-Wunused-variable]",
            "cc1: warning: /usr/src/linux-headers-7.0.0-48-boylenet-dbcnet/arch/x86/include: "
            "No such file or directory [-Wmissing-include-dirs]",
            "cc1: warning: /tmp/other/ubuntu/include: "
            "No such file or directory [-Wmissing-include-dirs]",
            "cc1: warning: /usr/src/linux-headers-7.0.0-48-boylenet-dbcnet/ubuntu/include: "
            "No such file or directory [-Wmissing-include-dirs] extra",
        ]
    )
    assert _filter_kbuild_warnings(sample) == [
        "usb_dbc_net.c:123:4: warning: unused variable 'x' [-Wunused-variable]",
        "cc1: warning: /usr/src/linux-headers-7.0.0-48-boylenet-dbcnet/arch/x86/include: "
        "No such file or directory [-Wmissing-include-dirs]",
        "cc1: warning: /tmp/other/ubuntu/include: "
        "No such file or directory [-Wmissing-include-dirs]",
        "cc1: warning: /usr/src/linux-headers-7.0.0-48-boylenet-dbcnet/ubuntu/include: "
        "No such file or directory [-Wmissing-include-dirs] extra",
    ]


def test_kbuild_usb_dbc_net_ko_zero_warnings(tmp_path: Path) -> None:
    kdir = Path(f"/lib/modules/{os.uname().release}/build")
    if not kdir.is_dir() or not shutil.which("make"):
        pytest.skip("kernel headers or make unavailable")
    bdir = tmp_path / "kbuild"
    bdir.mkdir()
    for name in ("usb_dbc_net.c", "Kbuild", "Makefile"):
        shutil.copy2(HOST_DIR / name, bdir / name)
    r = subprocess.run(
        [
            "make",
            "-C",
            str(kdir),
            f"M={bdir}",
            "W=1",
            "KCFLAGS=-Wno-error=missing-include-dirs",
            "modules",
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=180,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    assert (bdir / "usb_dbc_net.ko").is_file()
    warn_lines = _filter_kbuild_warnings(r.stdout + r.stderr)
    assert warn_lines == [], "unexpected Kbuild warnings:\n" + "\n".join(warn_lines)
