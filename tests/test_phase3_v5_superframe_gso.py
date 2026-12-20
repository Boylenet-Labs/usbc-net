# SPDX-License-Identifier: GPL-2.0-only
"""v5: Phase 3 v5 USB-C superframe aggregation + TSO + page_pool RX.

Every C harness here compiles the REAL functions out of
driver/target/xhci-dbgnet.c (target, wire_mode=2) and
driver/host/usb_dbc_net.c (host, proto_mode=v5) with
userspace shims, and checks them against an independent Python reference
codec written from the wire spec in xhci-dbgnet.h:

  * codec: target and host superframe validators agree with the reference on
    a fixed corpus (valid / boundary / truncated / CRC-resealed rule
    violations / unsealed corruption) and a seeded fuzz corpus; the header
    writers (CRC32C included) are byte-identical to the reference encoder
  * integrity (v5-r2): the whole-superframe CRC32C drops any 1-bit or
    1 KiB corruption (non-GSO and GSO, both RX paths), a 1 KiB truncated
    transfer is never spliced onto the next one (the R1 lens repro), URB/TRB
    errors discard through the next proven transfer end, an exact-URB
    superframe waits for its ZLP, seq gaps are counted
  * RX: the target's real dbc_net_v5_rx_xfer() zero-copy fast path and
    multi-TRB transfers; the host's real usb_dbc_v5_rx_xfer() page_pool
    zero-copy frag path, copy fallbacks and page ownership accounting
  * TX: the target's aggregation flush rules (xmit_more, 64 subframes, 64 KiB,
    ring full, discard, BQL), the host's staging + submit-time header
  * loops: host encoder -> target decoder and target encoder -> host decoder
  * features: v3/v4/v5 fix_features matrix, wanted_features latching,
    features_check
  * tooling: wire parity, mesh-up, DKMS deploy gates, patch 0002 apply-check,
    kbuild W=1 of both modules against the 7.0.0-48 headers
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

REPO_ROOT = Path(__file__).resolve().parents[1]
PHASE2_DIR = REPO_ROOT / "driver" / "target"
DBGNET_C = PHASE2_DIR / "xhci-dbgnet.c"
DBGNET_H = PHASE2_DIR / "xhci-dbgnet.h"
SYNC_TOOL = PHASE2_DIR / "scripts" / "sync-dbgnet-patch.py"
PARITY = REPO_ROOT / "scripts" / "check-wire-parity.sh"
HOST_DIR = REPO_ROOT / "driver" / "host"
HOST_C = HOST_DIR / "usb_dbc_net.c"
DKMS_SH = REPO_ROOT / "scripts" / "install-two-node.sh"
GCC = fx.GCC

EBADMSG = 74
EILSEQ = 84
EPROTO = 71
V5_VERSION = 2
# p4a v5_crc_mode: wire version byte -> mode (0 full, 1 hdr, 2 off)
V5_CRC_MODES = {2: 0, 3: 1, 4: 2}
SF = struct.Struct(">HBBHHII")  # magic ver hdr_len nr seq total crc32c
SUB = struct.Struct(">IBBHHH")  # len flags gso_type gso_size csum_start csum_off
F_CSUM, F_GSO, F_ECN = 0x1, 0x2, 0x4
GSO_V4, GSO_V6 = 1, 2
MAX_SF = 65536
MAX_SUBS = 64
MTU_MAX = 65500


# --------------------------------------------------------------------------
# Independent Python reference (from the xhci-dbgnet.h wire comment)
# --------------------------------------------------------------------------


def _crc32c_table() -> list[int]:
    t = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ (0x82F63B78 if c & 1 else 0)
        t.append(c)
    return t


CRC32C_T = _crc32c_table()
M32 = 0xFFFFFFFF


def crc32c_raw(crc: int, data: bytes) -> int:
    """Kernel crc32c() semantics: CRC-32C update, no pre/post inversion."""
    t = CRC32C_T
    for b in data:
        crc = t[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc


def hdr_crc(hdr16: bytes, body_crc: int) -> int:
    """Stored sf_hdr.crc32c: body CRC first, then the header with crc zeroed."""
    return ~crc32c_raw(body_crc, hdr16[:12] + bytes(4)) & M32


def sf_crc(hdr16: bytes, body: bytes) -> int:
    return hdr_crc(hdr16, crc32c_raw(M32, body))


def sf_hdr(
    nr: int,
    total: int,
    seq: int = 0,
    body: bytes = b"",
    *,
    magic: int = 0x5544,
    ver: int = V5_VERSION,
    hlen: int = 16,
) -> bytes:
    raw = SF.pack(magic, ver, hlen, nr, seq, total, 0)
    return raw[:12] + struct.pack(">I", sf_crc(raw, body))


def reseal(b: bytes) -> bytes:
    """Recompute crc32c over b's own total_len span (structure untouched)."""
    total = struct.unpack_from(">I", b, 8)[0]
    body = b[16:total] if total <= len(b) else b[16:]
    return b[:12] + struct.pack(">I", sf_crc(b[:16], body)) + b[16:]


class Sub:
    def __init__(
        self,
        l3: bytes,
        flags: int = 0,
        gso_type: int = 0,
        gso_size: int = 0,
        cs: int = 0,
        co: int = 0,
    ):
        self.l3, self.flags, self.gso_type, self.gso_size = (
            l3,
            flags,
            gso_type,
            gso_size,
        )
        self.cs, self.co = cs, co

    def hdr(self) -> bytes:
        return SUB.pack(
            len(self.l3), self.flags, self.gso_type, self.gso_size, self.cs, self.co
        )

    def key(self) -> tuple:
        return (
            len(self.l3),
            self.flags,
            self.gso_type,
            self.gso_size,
            self.cs,
            self.co,
            self.l3.hex(),
        )


def encode(subs: list[Sub], seq: int = 0) -> bytes:
    body = bytearray()
    off = 16
    for s in subs:
        pad = (-off) % 4
        body += b"\0" * pad
        off += pad
        body += s.hdr() + s.l3
        off += 12 + len(s.l3)
    return sf_hdr(len(subs), off, seq, bytes(body)) + bytes(body)


def ref_ip_len_ok(l3: bytes, gso: bool) -> bool:
    plen = len(l3)
    if l3[0] >> 4 == 4:
        ihl = (l3[0] & 0xF) * 4
        tot = struct.unpack_from(">H", l3, 2)[0]
        if ihl < 20 or tot < ihl:
            return False
    else:
        tot = struct.unpack_from(">H", l3, 4)[0]
        if tot == 0:
            return not gso and plen == 40
        tot += 40
    return tot == plen if gso else tot <= plen


def ref_gso_ok(l3: bytes, flags: int, gt: int, gs: int, cs: int, co: int) -> bool:
    plen = len(l3)
    if not flags & F_CSUM or gs < 88 or co != 16 or plen < 20:
        return False
    if gt == GSO_V4:
        if l3[0] >> 4 != 4 or l3[9] != 6:
            return False
        l4 = (l3[0] & 0xF) * 4
        if l4 < 20:
            return False
    elif gt == GSO_V6:
        if plen < 40 or l3[0] >> 4 != 6 or l3[6] != 6:
            return False
        l4 = 40
    else:
        return False
    if cs != l4 or l4 + 20 > plen:
        return False
    th = (l3[l4 + 12] >> 4) * 4
    return th >= 20 and l4 + th < plen


def ref_sub_ok(flags: int, gt: int, gs: int, cs: int, co: int, l3: bytes) -> bool:
    plen = len(l3)
    if flags & ~0x7 or plen < 20:
        return False
    v = l3[0] >> 4
    if v == 6 and plen < 40:
        return False
    if v not in (4, 6):
        return False
    if not ref_ip_len_ok(l3, bool(flags & F_GSO)):
        return False
    if flags & F_GSO:
        if plen > MAX_SF - 28 or not ref_gso_ok(l3, flags, gt, gs, cs, co):
            return False
        return True
    if flags & F_ECN or gt or gs or plen > MTU_MAX:
        return False
    # p0-integrity: F_NEEDS_CSUM only ever rides with F_GSO
    return not flags & F_CSUM and cs == 0 and co == 0


def ref_hdr_crc(b: bytes, total: int, nr: int) -> int | None:
    """p4a HDR mode body CRC: each subframe's pad + 12 B header, in order."""
    c, off = M32, 16
    for _ in range(nr):
        end = ((off + 3) & ~3) + 12
        if end > total:
            return None
        c = crc32c_raw(c, b[off:end])
        plen = struct.unpack_from(">I", b, end - 12)[0]
        if plen > total - end:
            return None
        off = end + plen
    return c


def ref_check(b: bytes, accept: int = 0) -> int:
    """accept: the receiver's own v5_crc_mode (0 full, 1 hdr, 2 off)."""
    if len(b) < 16:
        return 0
    magic, ver, hlen, nr, _seq, total, crc = SF.unpack_from(b)
    mode = V5_CRC_MODES.get(ver)
    if magic != 0x5544 or mode is None or hlen != 16:
        return -EBADMSG
    if nr == 0 or nr > MAX_SUBS or total < 48 or total > MAX_SF:
        return -EBADMSG
    if total > len(b):
        return 0
    if mode > accept:
        return -EPROTO
    if mode == 0:
        if crc != sf_crc(b[:16], b[16:total]):
            return -EILSEQ
    elif mode == 1:
        hc = ref_hdr_crc(b, total, nr)
        if hc is None:
            return -EBADMSG
        if crc != hdr_crc(b[:16], hc):
            return -EILSEQ
    elif crc:
        return -EBADMSG
    off = 16
    for _ in range(nr):
        end = (off + 3) & ~3
        if end > total or any(b[off:end]):
            return -EBADMSG
        off = end
        if off + 12 > total:
            return -EBADMSG
        plen, fl, gt, gs, cs, co = SUB.unpack_from(b, off)
        off += 12
        if (
            plen > total - off
            or not ref_sub_ok(fl, gt, gs, cs, co, b[off : off + plen])
            or (mode and fl)
        ):
            return -EBADMSG
        off += plen
    return total if off == total else -EBADMSG


# ---- packet builders (only the fields the rules read are meaningful) ------


def ip4(proto: int, l4: bytes, ihl: int = 5, fill: int = 0xA5) -> bytes:
    opts = bytes([fill]) * ((ihl - 5) * 4)
    hdr = bytes([0x40 | ihl, 0, 0, 0, 0, 1, 0, 0, 64, proto, 0, 0]) + bytes(8) + opts
    tot = len(hdr) + len(l4)
    hdr = hdr[:2] + struct.pack(">H", tot & 0xFFFF) + hdr[4:]
    return hdr + l4


def ip6(nh: int, l4: bytes) -> bytes:
    return (
        bytes([0x60, 0, 0, 0])
        + struct.pack(">H", len(l4))
        + bytes([nh, 64])
        + bytes(32)
        + l4
    )


def tcp(payload: bytes, doff: int = 5) -> bytes:
    return (
        bytes(12)
        + bytes([doff << 4, 0x18])
        + bytes(6)
        + bytes((doff - 5) * 4)
        + payload
    )


def udp(payload: bytes) -> bytes:
    return struct.pack(">HHHH", 1, 2, 8 + len(payload), 0) + payload


def filler(n: int, seed: float) -> bytes:
    """Deterministic payload that never contains 0x55 (no stray magic)."""
    r = random.Random(seed)
    return bytes(r.choice(range(0x60, 0xF0)) for _ in range(n))


def s_udp4(n: int, seed: float = 1) -> Sub:
    return Sub(ip4(17, udp(filler(n, seed))))


def s_tcp6(n: int, seed: float = 2) -> Sub:
    """Non-GSO subframes never carry F_NEEDS_CSUM (finished L4 checksum)."""
    return Sub(ip6(6, tcp(filler(n, seed))))


def s_gso4(
    n: int,
    mss: int = 1448,
    ihl: int = 5,
    doff: int = 5,
    ecn: bool = False,
    seed: int = 3,
) -> Sub:
    l3 = ip4(6, tcp(filler(n, seed), doff), ihl)
    return Sub(l3, F_CSUM | F_GSO | (F_ECN if ecn else 0), GSO_V4, mss, ihl * 4, 16)


def s_gso6(n: int, mss: int = 1428, seed: int = 4) -> Sub:
    return Sub(ip6(6, tcp(filler(n, seed))), F_CSUM | F_GSO, GSO_V6, mss, 40, 16)


# --------------------------------------------------------------------------
# C harnesses (real driver functions + userspace shims)
# --------------------------------------------------------------------------

T_EXTRA = r"""
struct tcphdr { u8 b[20]; };
typedef u64 netdev_features_t;
#define NETIF_F_SG (1ULL << 0)
#define NETIF_F_HW_CSUM (1ULL << 3)
#define NETIF_F_HIGHDMA (1ULL << 5)
#define NETIF_F_GRO (1ULL << 14)
#define NETIF_F_TSO (1ULL << 16)
#define NETIF_F_GSO_ROBUST (1ULL << 17)
#define NETIF_F_TSO_ECN (1ULL << 18)
#define NETIF_F_TSO_MANGLEID (1ULL << 19)
#define NETIF_F_TSO6 (1ULL << 20)
#define NETIF_F_GSO_UDP_L4 (1ULL << 21)
#define NETIF_F_GSO_MASK (0xffULL << 16)
#define SKB_GSO_TCPV4 (1U << 0)
#define SKB_GSO_DODGY (1U << 1)
#define SKB_GSO_TCP_ECN (1U << 2)
#define SKB_GSO_TCP_FIXEDID (1U << 3)
#define SKB_GSO_TCPV6 (1U << 4)
#define SKB_GSO_UDP_L4 (1U << 16)
/* kernel crc32c(): CRC-32C (Castagnoli, reflected 0x82F63B78), no inversion */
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
"""

T_SHIM = r"""
struct page { u8 mem[1 << 17]; };
struct skb_shared_info { unsigned int gso_type; unsigned short gso_size, gso_segs; };
struct sk_buff { u8 *data; u32 len; int nh, th; struct skb_shared_info shinfo; };
#define skb_shinfo(s) (&(s)->shinfo)
static inline bool skb_is_gso(const struct sk_buff *s) { return s->shinfo.gso_size != 0; }
static inline int skb_network_offset(const struct sk_buff *s) { return s->nh; }
static inline int skb_transport_offset(const struct sk_buff *s) { return s->th; }
struct netdev_queue { int x; };
static int g_xoff;
static inline struct netdev_queue *netdev_get_tx_queue(struct net_device *n, int i)
{ static struct netdev_queue q; (void)n; (void)i; return &q; }
static inline bool netif_xmit_stopped(const struct netdev_queue *q) { (void)q; return g_xoff; }
static inline netdev_features_t vlan_features_check(struct sk_buff *s, netdev_features_t f) { (void)s; return f; }
static int skb_copy_bits(const struct sk_buff *s, int off, void *to, int len)
{ if ((u32)(off + len) > s->len) return -EFAULT; memcpy(to, s->data + off, (size_t)len); return 0; }
static inline u16 get_unaligned_be16(const void *p) { const u8 *b = p; return (u16)(b[0] << 8 | b[1]); }
static inline u32 get_unaligned_be32(const void *p) { const u8 *b = p; return (u32)b[0] << 24 | (u32)b[1] << 16 | (u32)b[2] << 8 | b[3]; }
static u32 skb_crc32c(const struct sk_buff *s, int off, int len, u32 crc)
{ return crc32c(crc, s->data + off, (size_t)len); }
static int g_consumed, g_stops, g_doorbells, g_ring_full, g_recycled, g_zc, g_updates;
static long long g_sent, g_done;
static unsigned int g_trbs_free = 1000;
static struct xhci_dbc_net P;
static inline void dev_consume_skb_any(struct sk_buff *s) { (void)s; g_consumed++; }
static inline void *netdev_priv(struct net_device *n) { (void)n; return &P; }
static inline void netif_stop_queue(struct net_device *n) { (void)n; g_stops++; }
static inline void netdev_sent_queue(struct net_device *n, unsigned int b) { (void)n; g_sent += b; }
static inline void netdev_completed_queue(struct net_device *n, unsigned int p, unsigned int b) { (void)n; (void)p; g_done += b; }
#define spin_lock_irqsave(l, f) do { (void)(l); (f) = 0; } while (0)
#define spin_unlock_irqrestore(l, f) do { (void)(l); (void)(f); } while (0)
#define u64_stats_update_begin(s) ((void)(s))
#define u64_stats_update_end(s) ((void)(s))
#define writel(v, a) ((void)(v), (void)(a), g_doorbells++)
#define dbc_net_arm_timer(p, us) ((void)(p), (void)(us))
#define netdev_info(...) do { } while (0)
static inline void *page_address(struct page *pg) { return pg->mem; }
static inline void page_pool_recycle_direct(struct page_pool *pp, struct page *pg) { (void)pp; (void)pg; g_recycled++; }
static unsigned int dbc_net_num_trbs_free(const struct xhci_ring *r) { (void)r; return g_trbs_free; }
static int dbc_net_emit_trb_chain(struct xhci_ring *r, struct dbc_net_tx_slot *s)
{
	(void)r;
	if (g_ring_full) return -EBUSY;
	printf("TD ");
	phex(s->dma[0] == s->coherent_dma ? s->coherent_buf : (void *)(uintptr_t)s->dma[0], s->len[0]);
	printf("\n");
	s->nr_trbs = 1;
	return 0;
}
static int dbc_net_deliver_frame(struct xhci_dbc_net *p, struct page *page, u8 *pkt, u32 len,
				 const struct dbc_net_v4_hdr *m, bool *xr)
{
	(void)p; (void)xr;
	printf("F zc=%d len=%u flags=%u gt=%u gs=%u cs=%u co=%u ", page != NULL, len,
	       m ? m->flags : 0, m ? m->reserved : 0, m ? be16_to_cpu(m->gso_size) : 0,
	       m ? be16_to_cpu(m->csum_start) : 0, m ? be16_to_cpu(m->csum_offset) : 0);
	phex(pkt, len); printf("\n");
	if (page) g_zc++;
	return 1;
}
static void netdev_update_features(struct net_device *n);
static unsigned int dbc_net_wire_mode_param = DBC_NET_WIRE_V3;
static unsigned int dbc_net_v5_crc_mode_param = DBC_NET_V5_CRC_FULL;
"""

T_FUNCS = (
    "dbc_net_v5_crc_finish",
    "dbc_net_v5_put_sf_hdr",
    "dbc_net_v5_hdr_crc",
    "dbc_net_v5_crc_mode_of",
    "dbc_net_v5_put_sub_hdr",
    "dbc_net_v5_gso_ok",
    "dbc_net_v5_ip_len_ok",
    "dbc_net_v5_sub_ok",
    "dbc_net_v5_sf_check",
    "dbc_net_v5_sub_meta",
    "dbc_net_wire_hdr_len",
    "dbc_net_fill_wire_hdr",
    "dbc_net_clear_tx_slot_meta",
    "dbc_net_fill_tx_hdr",
    "dbc_net_v5_skb_body_crc",
    "dbc_net_v5_gso_wire",
    "dbc_net_v5_gso_skb_ok",
    "dbc_net_v5_tx_flush_locked",
    "dbc_net_v5_tx_discard_locked",
    "dbc_net_v5_tx_agg_reserve_locked",
    "dbc_net_v5_tx_agg_commit_locked",
    "dbc_net_v5_tx_agg_skb",
    "dbc_net_features_check",
    "dbc_net_is_frame_magic",
    "dbc_net_parse_hdr",
    "dbc_net_rx_resync",
    "dbc_net_v5_deliver_sf",
    "dbc_net_v5_rx_xfer",
    "dbc_net_drain_carry_stream",
    "dbc_net_process_rx_buffer",
    "dbc_net_latch_wire_mode",
    "dbc_net_fix_features",
)

COMMON_MAIN = r"""
static char line[1 << 20];
static u8 hbuf[1 << 18];
/* p4a: "accept <m>" = the checker's v5_crc_mode, "mode <m>" = the header writer's */
static unsigned int g_accept, g_put_mode;
static int codec(char tag)
{
	while (fgets(line, sizeof(line), stdin)) {
		unsigned int a, b, c, d, e, f; int off = 0;
		if (sscanf(line, "accept %u", &a) == 1) {
			g_accept = a;
		} else if (sscanf(line, "mode %u", &a) == 1) {
			g_put_mode = a;
		} else if (line[0] == 'h' && line[1] == ' ') {
			/* "h <nr> <hex>": the HDR-mode body CRC of a whole superframe */
			u32 hc = 0; unsigned int nr = 0; int o2 = 0;
			if (sscanf(line + 2, "%u %n", &nr, &o2) == 1) {
				size_t n = unhex(line + 2 + o2, hbuf);
				int r = V5_HDR_CRC(hbuf, (u32)n, (u16)nr, &hc);
				printf("%c %d %u\n", tag, r, hc);
			}
		} else if (line[0] == 'c' && line[1] == ' ') {
			size_t n = unhex(line + 2, hbuf);
			printf("%c %d\n", tag, V5_CHECK(hbuf, (u32)n));
		} else if (sscanf(line, "sf %u %u %u %u", &a, &b, &c, &d) == 4) {
			V5_PUT_SF(hbuf, (u16)a, b, (u16)c, d); phex(hbuf, 16); printf("\n");
		} else if (sscanf(line, "sub %u %u %u %u %u %u %n", &a, &b, &c, &d, &e, &f, &off) == 6) {
			V5_PUT_SUB(hbuf, a, (u8)b, (u8)c, (u16)d, (u16)e, (u16)f); phex(hbuf, 12); printf("\n");
		} else if (line[0] == 'x' && line[1] == ' ') {
			size_t n = unhex(line + 2, hbuf); printf("%u\n", crc32c(~0U, hbuf, n));
		}
	}
	return 0;
}
"""

T_MAIN = (
    r"""
#define V5_CHECK(b, n) dbc_net_v5_sf_check(b, n, (u8)g_accept)
#define V5_PUT_SF(d, nr, t, s, c) dbc_net_v5_put_sf_hdr(d, nr, t, s, c, (u8)g_put_mode)
#define V5_HDR_CRC dbc_net_v5_hdr_crc
#define V5_PUT_SUB dbc_net_v5_put_sub_hdr
"""
    + COMMON_MAIN
    + r"""
static struct page PAGES[64];
/*
 * "b <hex>": one successful RX TRB completion of n bytes on a TRB of `trb`
 * bytes (v5: dbc_net_complete_rx_event() -> dbc_net_v5_rx_xfer(), n < trb
 * ends the transfer; "b " alone is the ZLP). "err": an errored TRB (the
 * complete_rx_event() xfer_err path sets rx_resync). "t <len>": TRB size.
 */
static int rx(unsigned int mode, int budget)
{
	struct dbc_net_rx_slot slot = { 0 };
	int npage = 0;
	bool xr = false;
	u32 trb = 64512;

	P.wire_mode = (u8)mode;
	P.rx_carry_buf = calloc(1, DBC_NET_CARRY_CAP);
	P.rx_pool = (struct page_pool *)1;
	while (fgets(line, sizeof(line), stdin)) {
		int work = 0;
		unsigned int v;
		if (line[0] == 'b' && line[1] == ' ') {
			struct page *pg = &PAGES[npage++ % 64];
			size_t n = unhex(line + 2, pg->mem + DBC_NET_RX_HEADROOM);
			slot.page = pg;
			slot.buf_len = trb;
			if (mode == DBC_NET_WIRE_V5)
				dbc_net_v5_rx_xfer(&P, &slot, (u32)n, (u32)n < trb, &work, &xr);
			else
				dbc_net_process_rx_buffer(&P, &slot, (u32)n, budget, &work, &xr);
			printf("W %d page_left=%d\n", work, slot.page != NULL);
		} else if (sscanf(line, "t %u", &v) == 1) {
			trb = v;
		} else if (!strncmp(line, "drain", 5)) {
			dbc_net_drain_carry_stream(&P, budget, &work, &xr);
			printf("W %d\n", work);
		} else if (!strncmp(line, "resync", 6) || !strncmp(line, "err", 3)) {
			P.rx_resync = true;
		}
	}
	printf("C carry=%u sf=%llu sub=%llu sferr=%llu rxerr=%llu recycled=%d zc=%d crc=%llu gaps=%llu trunc=%llu\n",
	       P.rx_carry_len, (unsigned long long)P.rx_superframes, (unsigned long long)P.rx_subframes,
	       (unsigned long long)P.rx_superframe_errors, (unsigned long long)P.rx_errors, g_recycled, g_zc,
	       (unsigned long long)P.rx_v5_crc_err, (unsigned long long)P.rx_v5_seq_gaps,
	       (unsigned long long)P.rx_v5_short_trunc_drops);
	return 0;
}

static struct xhci_dbc DBC; static struct xhci_ring RING; static struct dbc_regs REGS;
static long long ND_MEM[16]; static struct net_device *ND = (struct net_device *)ND_MEM;
static int tx(void)
{
	static u8 frame[1 << 17];
	P.wire_mode = DBC_NET_WIRE_V5; P.dbc = &DBC; DBC.ring_out = &RING; DBC.regs = &REGS; P.ndev = ND;
	P.carrier_up = true; P.tx_count = 256;
	P.tx_slots = calloc(P.tx_count, sizeof(*P.tx_slots));
	for (int i = 0; i < P.tx_count; i++) {
		P.tx_slots[i].coherent_buf = calloc(1, DBC_NET_TX_STAGING_SIZE);
		P.tx_slots[i].coherent_dma = (dma_addr_t)(uintptr_t)P.tx_slots[i].coherent_buf;
	}
	while (fgets(line, sizeof(line), stdin)) {
		unsigned int xm, fl, cs, co, gt, gs; int off = 0;
		if (sscanf(line, "agg %u %u %u %u %n", &xm, &fl, &cs, &co, &off) == 4) {
			struct sk_buff skb = { .data = frame };
			memset(frame, 0, ETH_HLEN);
			size_t n = unhex(line + off, frame + ETH_HLEN);
			skb.len = (u32)(ETH_HLEN + n);
			printf("R %d\n", dbc_net_v5_tx_agg_skb(&P, &skb, (u32)n, (u8)fl, (u16)cs, (u16)co, xm != 0));
		} else if (sscanf(line, "single %u %u %u %u %u %n", &fl, &gt, &gs, &cs, &co, &off) == 5) {
			/* dbc_net_tx_enqueue_skb(): body CRC from the skb, then the TD headers */
			static u8 sk[1 << 17];
			struct sk_buff skb = { .data = sk };
			memset(sk, 0, ETH_HLEN);
			size_t n = unhex(line + off, sk + ETH_HLEN);
			skb.len = (u32)(ETH_HLEN + n);
			u32 crc = dbc_net_v5_skb_body_crc(&skb, (u32)n, (u8)fl, (u16)cs, (u16)co, (u8)gt, (u16)gs, DBC_NET_V5_CRC_FULL);
			memcpy(frame + DBC_NET_V5_HDRS_LEN, sk + ETH_HLEN, n);
			dbc_net_fill_tx_hdr(&P, frame, (u32)n, (u8)fl, (u16)cs, (u16)co, (u8)gt, (u16)gs, crc);
			printf("TD "); phex(frame, DBC_NET_V5_HDRS_LEN + n); printf("\n");
		} else if (sscanf(line, "gsowire %u %u %u", &fl, &gt, &gs) == 3) {
			struct sk_buff skb = { .shinfo = { .gso_type = gt, .gso_size = (unsigned short)gs } };
			u8 f = (u8)fl, t = 0; u16 sz = 0;
			int rc = dbc_net_v5_gso_wire(&skb, &f, &t, &sz);
			printf("G %d %u %u %u\n", rc, f, t, sz);
		} else if (sscanf(line, "xoff %u", &xm) == 1) {
			g_xoff = (int)xm;
		} else if (sscanf(line, "full %u", &xm) == 1) {
			g_ring_full = (int)xm;
		} else if (sscanf(line, "inflight %u", &xm) == 1) {
			P.tx_inflight = (u16)xm;
		} else if (sscanf(line, "errheld %u", &xm) == 1) {
			P.tx_err_held = xm;
		} else if (!strncmp(line, "napi", 4)) {
			printf("N %d\n", dbc_net_v5_tx_flush_locked(&P));
		} else if (!strncmp(line, "discard", 7)) {
			dbc_net_v5_tx_discard_locked(&P);
		} else if (!strncmp(line, "stat", 4)) {
			printf("S open=%d open_len=%u nr_sub=%u nr_pkts=%u inflight=%u prod=%u sent=%lld done=%lld stops=%d "
			       "doorbells=%d sfs=%llu subs=%llu consumed=%d dropped=%llu seq=%u\n",
			       P.tx_open != NULL, P.tx_open_len, P.tx_open ? P.tx_open->nr_sub : 0,
			       P.tx_open ? P.tx_open->nr_pkts : 0, P.tx_inflight, P.tx_prod, g_sent, g_done, g_stops,
			       g_doorbells, (unsigned long long)P.tx_superframes, (unsigned long long)P.tx_subframes,
			       g_consumed, (unsigned long long)P.tx_dropped, P.tx_sf_seq);
		}
	}
	return 0;
}

/* register_netdevice() + __netdev_update_features() wanted-features model */
static netdev_features_t F_FEAT, F_HW, F_WANTED;
static void netdev_update_features(struct net_device *n)
{
	F_FEAT = dbc_net_fix_features(n, (F_FEAT & ~F_HW) | F_WANTED);
	g_updates++;
}
#define TSO_ALL (NETIF_F_TSO | NETIF_F_TSO6 | NETIF_F_TSO_ECN | NETIF_F_TSO_MANGLEID | NETIF_F_GSO_ROBUST)
static void pf(const char *tag)
{
	printf("%s mode=%u csum=%d tso=%d tso6=%d robust=%d sg=%d\n", tag, P.wire_mode, !!(F_FEAT & NETIF_F_HW_CSUM),
	       (F_FEAT & TSO_ALL) == TSO_ALL, !!(F_FEAT & NETIF_F_TSO6), !!(F_FEAT & NETIF_F_GSO_ROBUST),
	       !!(F_FEAT & NETIF_F_SG));
}
static void latch(unsigned int m, const char *tag)
{
	dbc_net_wire_mode_param = m; P.napi_enabled = false; dbc_net_latch_wire_mode(&P); pf(tag);
}
static int feat(void)
{
	struct net_device *n = ND;
	struct sk_buff skb = { 0 };
	unsigned int mode, gt, gs, len, th;
	/* the REAL probe feature lines are pasted below by the test */
	@@PROBE@@
	F_HW = F_FEAT; F_WANTED = F_FEAT & F_HW;
	P.ndev = n; P.wire_mode = DBC_NET_WIRE_V3; netdev_update_features(n); pf("boot3");
	latch(2, "v5"); latch(0, "v3"); latch(1, "v4"); latch(2, "v5b");
	F_WANTED &= ~NETIF_F_TSO; latch(0, "v3k"); latch(2, "v5k");  /* ethtool -K tso off persists */
	F_WANTED |= NETIF_F_TSO; latch(2, "v5same");
	P.napi_enabled = true; dbc_net_wire_mode_param = 0; dbc_net_latch_wire_mode(&P); pf("running");
	while (fgets(line, sizeof(line), stdin)) {
		if (sscanf(line, "fc %u %u %u %u %u", &mode, &gt, &gs, &len, &th) == 5) {
			P.wire_mode = (u8)mode;
			skb.len = len; skb.shinfo.gso_type = gt; skb.shinfo.gso_size = (unsigned short)gs;
			skb.nh = ETH_HLEN; skb.th = ETH_HLEN + (int)th;
			netdev_features_t f = dbc_net_features_check(&skb, n, NETIF_F_SG | NETIF_F_HW_CSUM | TSO_ALL);
			printf("FC gso=%d csum=%d\n", (f & TSO_ALL) == TSO_ALL, !!(f & NETIF_F_HW_CSUM));
		}
	}
	return 0;
}
int main(int argc, char **argv)
{
	if (argc < 2) return 2;
	if (!strcmp(argv[1], "codec")) return codec('T');
	if (!strcmp(argv[1], "rx")) return rx((unsigned int)atoi(argv[2]), atoi(argv[3]));
	if (!strcmp(argv[1], "tx")) return tx();
	if (!strcmp(argv[1], "feat")) return feat();
	return 2;
}
"""
)

H_EXTRA = r"""
struct tcphdr { u8 b[20]; };
struct device;
#define U32_MAX 0xffffffffU
#define SKB_GSO_TCPV4 (1U << 0)
#define SKB_GSO_DODGY (1U << 1)
#define SKB_GSO_TCP_ECN (1U << 2)
#define SKB_GSO_TCP_FIXEDID (1U << 3)
#define SKB_GSO_TCPV6 (1U << 4)
#define DMA_FROM_DEVICE 2
#ifndef max_t
#define max_t(t, a, b) ((t)(a) > (t)(b) ? (t)(a) : (t)(b))
#endif
#define rcu_access_pointer(p) (p)
#define skb_shinfo(s) (&(s)->shinfo)
typedef u64 netdev_features_t;
#define NETIF_F_HW_CSUM (1ULL << 3)
#define NETIF_F_TSO (1ULL << 16)
#define NETIF_F_GSO_ROBUST (1ULL << 17)
#define NETIF_F_TSO_ECN (1ULL << 18)
#define NETIF_F_TSO_MANGLEID (1ULL << 19)
#define NETIF_F_TSO6 (1ULL << 20)
#define NETIF_F_GSO_MASK (0xffULL << 16)
/* kernel crc32c(): CRC-32C (Castagnoli, reflected 0x82F63B78), no inversion */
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
static inline bool skb_is_gso(const struct sk_buff *s) { return s->shinfo.gso_size != 0; }
static inline int skb_network_offset(const struct sk_buff *s) { return s->nh; }
static inline int skb_transport_offset(const struct sk_buff *s) { return s->th; }
static inline netdev_features_t vlan_features_check(struct sk_buff *s, netdev_features_t f) { (void)s; return f; }
struct page { u8 mem[1 << 16]; };
struct page_pool { int x; };
/* page ownership model: every page is allocated, attached to an skb, recycled or held by the slot */
static struct page PAGES[16]; static int g_next_page = 1, g_pp_fail, g_pp_recycled, g_sync_cpu, g_sync_dev;
static int g_pp_alloc, g_frag;
static inline struct page *page_pool_dev_alloc_pages(struct page_pool *pp)
{ (void)pp; if (g_pp_fail || g_next_page >= 16) return NULL; g_pp_alloc++; return &PAGES[g_next_page++]; }
static inline void page_pool_recycle_direct(struct page_pool *pp, struct page *pg) { (void)pp; (void)pg; g_pp_recycled++; }
static inline void *page_address(struct page *pg) { return pg->mem; }
static inline dma_addr_t page_pool_get_dma_addr(struct page *pg) { return (dma_addr_t)(uintptr_t)pg->mem; }
static inline void page_pool_dma_sync_for_cpu(struct page_pool *pp, struct page *pg, u32 o, u32 l)
{ (void)pp; (void)pg; (void)o; (void)l; g_sync_cpu++; }
static inline void dma_sync_single_for_device(struct device *d, dma_addr_t a, size_t l, int dir)
{ (void)d; (void)a; (void)l; (void)dir; g_sync_dev++; }
static inline void skb_mark_for_recycle(struct sk_buff *s) { (void)s; }
static void skb_add_rx_frag(struct sk_buff *s, int i, struct page *pg, int off, int size, unsigned int ts)
{
	u8 *nh = calloc(1, 64 + s->len + (size_t)size);
	memcpy(nh + 64, s->data, s->len);
	memcpy(nh + 64 + s->len, pg->mem + off, (size_t)size);
	free(s->head); s->head = nh; s->data = nh + 64; s->len += (u32)size;
	g_frag++;
	printf("%s.zcfrag i=%d page=%d off=%d len=%d truesize=%u\n", cur, i, (int)(pg - PAGES), off, size, ts);
}
"""

H_FUNCS = (
    "dbc_hdr_len",
    "dbc_v5_crc_finish",
    "dbc_v5_put_sf_hdr",
    "dbc_v5_hdr_crc",
    "dbc_v5_crc_mode_of",
    "dbc_v5_put_sub_hdr",
    "dbc_v5_gso_ok",
    "dbc_v5_ip_len_ok",
    "dbc_v5_sub_ok",
    "dbc_v5_sf_check",
    "dbc_v5_gso_skb_ok",
    "usb_dbc_v5_rx_set_gso",
    "usb_dbc_rx_deliver_skb",
    "dbc_submit_tx_locked",
    "usb_dbc_v5_rx_zc",
    "usb_dbc_v5_deliver_sf",
    "usb_dbc_rx_resync",
    "usb_dbc_v5_rx_xfer",
    "usb_dbc_tx_commit_locked",
    "usb_dbc_v5_tx_cap",
    "usb_dbc_v5_tx_reserve_locked",
    "usb_dbc_v5_tx_commit_locked",
    "usb_dbc_v5_tx_unreserve_locked",
    "usb_dbc_features_check",
)

H_PRE = r"""
static void usb_dbc_deliver_l3(struct usb_dbc_net *priv, const u8 *pkt, u32 plen,
			       const struct dbc_rx_meta *m)
{
	(void)priv;
	printf("%s.copy len=%u flags=%u gt=%u gs=%u cs=%u co=%u ", cur, plen, m->flags, m->gso_type,
	       m->gso_size, m->csum_start, m->csum_offset);
	phex(pkt, plen); printf("\n");
}
"""

H_MAIN = (
    r"""
#define V5_CHECK(b, n) dbc_v5_sf_check(b, n, (u8)g_accept)
#define V5_PUT_SF(d, nr, t, s, c) dbc_v5_put_sf_hdr(d, nr, t, s, c, (u8)g_put_mode)
#define V5_HDR_CRC dbc_v5_hdr_crc
#define V5_PUT_SUB dbc_v5_put_sub_hdr
"""
    + COMMON_MAIN
    + r"""
static struct usb_dbc_net PR;
static struct net_device ND;
static struct page_pool POOL;
static u8 CBUF[1 << 16];
/*
 * "u <pp> <hex>": one status == 0 IN URB of n bytes into a buffer of `bufsz`
 * (usb_dbc_napi_poll(): xfer_end = actual < transfer_buffer_length; "u <pp>"
 * alone is the ZLP). "err": an errored URB (napi_poll sets rx_resync).
 * "z <n>": URB buffer size. "zc <plen> <gt> <cs> <co> <hex>": call
 * usb_dbc_v5_rx_zc() directly. "teardown": usb_dbc_free_rings() puts the
 * slot page back to the pool.
 */
static int rx(int budget)
{
	struct dbc_urb_slot slot = { 0 };
	unsigned int bufsz = 65536;
	(void)budget;
	g_priv = &PR; PR.netdev = &ND; PR.is_v5 = true; PR.napi_enabled = true; ND.max_mtu = 63460; PR.urb_buf_size = 65536;
	PR.rx_carry_cap = 65536 * 2 + 64; PR.rx_carry = calloc(1, PR.rx_carry_cap); PR.rx_pp_truesize = 65536;
	cur = "h";
	while (fgets(line, sizeof(line), stdin)) {
		unsigned int pp, plen, gt, cs, co; int off = 0, work = 0;
		if (sscanf(line, "zc %u %u %u %u %n", &plen, &gt, &cs, &co, &off) == 4) {
			struct dbc_rx_meta m = { .flags = gt ? 3 : 0, .gso_type = (u8)gt, .gso_size = gt ? 1448 : 0,
						 .csum_start = (u16)cs, .csum_offset = (u16)co };
			PR.rx_pool = &POOL;
			if (!slot.page) { slot.page = &PAGES[0]; slot.buf = PAGES[0].mem; g_pp_alloc++; }
			struct page *before = slot.page;
			unhex(line + off, slot.buf);
			int r = usb_dbc_v5_rx_zc(&PR, &slot, 0, plen, &m);
			printf("Z %d swapped=%d\n", r, slot.page != before);
		} else if (sscanf(line, "u %u %n", &pp, &off) == 1) {
			if (pp) {
				PR.rx_pool = &POOL;
				if (!slot.page) { slot.page = &PAGES[0]; slot.buf = PAGES[0].mem; g_pp_alloc++; }
			} else {
				PR.rx_pool = NULL; slot.page = NULL; slot.buf = CBUF;
			}
			struct page *before = slot.page;
			size_t n = unhex(line + off, slot.buf);
			slot.buf_size = bufsz;
			usb_dbc_v5_rx_xfer(&PR, &slot, (u32)n, (u32)n < bufsz, &work);
			printf("W %d swapped=%d bufok=%d\n", work, slot.page != before,
			       slot.page ? slot.buf == (void *)slot.page->mem : 1);
		} else if (sscanf(line, "z %u", &pp) == 1) {
			bufsz = pp;
		} else if (!strncmp(line, "err", 3)) {
			PR.rx_resync = true;
		} else if (sscanf(line, "ppfail %u", &pp) == 1) {
			g_pp_fail = (int)pp;
		} else if (sscanf(line, "skbfail %u", &pp) == 1) {
			g_skb_fail = (int)pp;
		} else if (!strncmp(line, "teardown", 8)) {
			if (slot.page) { page_pool_recycle_direct(&POOL, slot.page); slot.page = NULL; }
		}
	}
	printf("C carry=%zu sf=%lld sub=%lld sferr=%lld frameerr=%lld pkts=%lld recycled=%d synccpu=%d syncdev=%d "
	       "crc=%lld gaps=%lld trunc=%lld\n",
	       PR.rx_carry_len, PR.rx_superframes.counter, PR.rx_subframes.counter, PR.rx_superframe_errors.counter,
	       PR.rx_frame_errors.counter, PR.rx_packets.counter, g_pp_recycled, g_sync_cpu, g_sync_dev,
	       PR.rx_v5_crc_err.counter, PR.rx_v5_seq_gaps.counter, PR.rx_v5_short_trunc_drops.counter);
	printf("PP alloc=%d frag=%d recycled=%d held=%d\n", g_pp_alloc, g_frag, g_pp_recycled, slot.page != NULL);
	return 0;
}
static int tx(unsigned int urb)
{
	static struct dbc_urb_slot S[8]; static struct urb U[8]; static u8 B[8][1 << 16];
	g_priv = &PR; PR.netdev = &ND; PR.is_v5 = true; PR.urb_buf_size = urb; ND.carrier = 1;
	INIT_LIST_HEAD(&PR.tx_free_list);
	for (int i = 0; i < 8; i++) {
		INIT_LIST_HEAD(&S[i].list); S[i].urb = &U[i]; S[i].buf = B[i]; S[i].buf_size = urb; S[i].priv = &PR;
		list_add_tail(&S[i].list, &PR.tx_free_list);
	}
	cur = "tx";
	while (fgets(line, sizeof(line), stdin)) {
		unsigned int fl, gt, gs, cs, co; int off = 0;
		if (sscanf(line, "p %u %u %u %u %u %n", &fl, &gt, &gs, &cs, &co, &off) == 5) {
			static u8 pkt[1 << 17];
			size_t n = unhex(line + off, pkt);
			u8 *sub = usb_dbc_v5_tx_reserve_locked(&PR, (u32)n);
			if (!sub) { printf("R nospc\n"); continue; }
			memcpy(sub + DBC_V5_SUB_HDR_LEN, pkt, n);
			usb_dbc_v5_tx_commit_locked(&PR, sub, (u32)n, (u8)fl, (u8)gt, (u16)gs, (u16)cs, (u16)co);
		} else if (!strncmp(line, "flush", 5) && PR.tx_staging) {
			struct dbc_urb_slot *s = PR.tx_staging; size_t len = PR.tx_staging_len;
			PR.tx_staging = NULL; PR.tx_staging_len = 0;
			dbc_submit_tx_locked(&PR, s, len);
		} else if (!strncmp(line, "unres", 5)) {
			(void)usb_dbc_v5_tx_reserve_locked(&PR, 100);
			usb_dbc_v5_tx_unreserve_locked(&PR);
			printf("U staging=%d\n", PR.tx_staging != NULL);
		}
	}
	printf("S sfs=%lld subs=%lld bql=%lld seq=%u\n", PR.tx_superframes.counter, PR.tx_subframes.counter,
	       g_bql_sent, PR.tx_sf_seq);
	return 0;
}
#define TSO_ALL (NETIF_F_TSO | NETIF_F_TSO6 | NETIF_F_TSO_ECN | NETIF_F_TSO_MANGLEID | NETIF_F_GSO_ROBUST)
static int feat(void)
{
	struct sk_buff skb = { 0 };
	unsigned int mode, gt, gs, len, th;
	g_priv = &PR; PR.urb_buf_size = 65536;  /* usb_dbc_v5_tx_cap() = 63488 */
	while (fgets(line, sizeof(line), stdin)) {
		if (sscanf(line, "fc %u %u %u %u %u", &mode, &gt, &gs, &len, &th) == 5) {
			PR.is_v5 = mode == 2; PR.is_v4 = mode == 1;
			skb.len = len; skb.shinfo.gso_type = gt; skb.shinfo.gso_size = (unsigned short)gs;
			skb.nh = 0; skb.th = (int)th;
			netdev_features_t f = usb_dbc_features_check(&skb, &ND, NETIF_F_HW_CSUM | TSO_ALL);
			printf("FC gso=%d csum=%d\n", (f & TSO_ALL) == TSO_ALL, !!(f & NETIF_F_HW_CSUM));
		}
	}
	return 0;
}
int main(int argc, char **argv)
{
	if (argc < 2) return 2;
	if (!strcmp(argv[1], "feat")) return feat();
	if (!strcmp(argv[1], "codec")) return codec('H');
	if (!strcmp(argv[1], "rx")) return rx(atoi(argv[2]));
	if (!strcmp(argv[1], "tx")) return tx((unsigned int)atoi(argv[2]));
	return 2;
}
"""
)


def _probe_feature_lines() -> str:
    probe = fx._extract_c_func(
        DBGNET_C.read_text(encoding="utf-8"), "xhci_dbc_net_probe"
    )
    start = probe.index("ndev->features = ")
    end = probe.index("xdp_set_features_flag(", start)
    txt = probe[start:end].rstrip()
    return (
        txt.replace("ndev->features", "F_FEAT").replace("ndev->hw_features", "F_HW")
        + "\n"
    )


@pytest.fixture(scope="module")
def bins(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    if not GCC:
        pytest.skip("no C compiler available for the userspace driver harness")
    work = tmp_path_factory.mktemp("phase3_v5")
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
    (work / "tshim.h").write_text(fx.TARGET_SHIM + T_EXTRA, encoding="utf-8")
    shutil.copy2(DBGNET_H, work / "xhci-dbgnet.h")
    tsrc = DBGNET_C.read_text(encoding="utf-8")
    tdefs = fx._host_defines(tsrc).splitlines()
    tdefs = (
        "\n".join(
            ln for ln in tdefs if "DBC_NET_V5_SKB_GSO_OK" in ln or ln.startswith("\t")
        )
        + "\n"
    )
    assert "SKB_GSO_DODGY)" in tdefs
    tfuncs = tdefs + "\n".join(fx._extract_c_func(tsrc, n) for n in T_FUNCS)
    tmain = T_MAIN.replace("@@PROBE@@", _probe_feature_lines())
    tgt = fx._cc(
        work,
        "tgt5",
        '#include "xhci-dbgnet.h"\nstatic void cpu_relax(void) { }\n'
        + T_SHIM
        + tfuncs
        + tmain,
        "-DXHCI_DBGNET_STANDALONE",
        "-Wno-unused-variable",
        f"-I{inc}",
        f"-I{work}",
        "-include",
        str(work / "tshim.h"),
    )

    hsrc = HOST_C.read_text(encoding="utf-8")
    shim = (
        fx.HOST_SHIM.replace(
            "struct skb_shared_info { u8 b[320]; };",
            "struct skb_shared_info { unsigned int gso_type; unsigned short gso_size, gso_segs; };",
        )
        .replace(
            "int frag; struct net_device *dev; };",
            "int frag; struct net_device *dev; int nh, th; struct skb_shared_info shinfo; };",
        )
        .replace(
            "static void skb_free(struct sk_buff *s) { if (s->frag) free(s->head); else free(s->head); free(s); }",
            "static void skb_free(struct sk_buff *s) {\n"
            '\tif (s->shinfo.gso_size) printf("%s.gso type=%u size=%u segs=%u\\n", cur, s->shinfo.gso_type,'
            " s->shinfo.gso_size, s->shinfo.gso_segs);\n"
            "\tfree(s->head); free(s); }",
        )
    )
    shim = shim.replace(
        "static inline struct sk_buff *napi_alloc_skb(struct napi_struct *n, unsigned int len)\n{ (void)n; ",
        "static int g_skb_fail;\n"
        "static inline struct sk_buff *napi_alloc_skb(struct napi_struct *n, unsigned int len)\n"
        "{ (void)n; if (g_skb_fail) return NULL; ",
    )
    assert "gso_type; unsigned short gso_size" in shim and ".gso type=" in shim
    assert "if (g_skb_fail) return NULL;" in shim
    hstructs = "\n".join(
        fx._extract_struct(hsrc, n)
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
    hfuncs = "\n".join(fx._extract_c_func(hsrc, n) for n in H_FUNCS)
    host = fx._cc(
        work,
        "host5",
        shim
        + H_EXTRA
        + fx._host_defines(hsrc)
        + "struct usb_dbc_net;\n"
        + hstructs
        + H_PRE
        + hfuncs
        + H_MAIN,
        "-Wno-unused-variable",
        "-Wno-unused-const-variable",
    )
    return {"tgt": tgt, "host": host}


def _run(exe: Path, *args: str, stdin: str = "") -> list[str]:
    r = subprocess.run(
        [str(exe), *args],
        input=stdin,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    assert r.returncode == 0, r.stderr
    return r.stdout.splitlines()


def _checks(bins: dict[str, Path], cases: list[bytes]) -> tuple[list[int], list[int]]:
    stdin = "".join(f"c {c.hex()}\n" for c in cases)
    t = [int(x.split()[1]) for x in _run(bins["tgt"], "codec", stdin=stdin)]
    h = [int(x.split()[1]) for x in _run(bins["host"], "codec", stdin=stdin)]
    return t, h


# --------------------------------------------------------------------------
# 1. Wire ABI: one definition on both ends
# --------------------------------------------------------------------------


def test_v5_struct_layout_and_constants_identical_on_both_ends() -> None:
    h = HOST_C.read_text(encoding="utf-8")
    t = DBGNET_H.read_text(encoding="utf-8")
    for name in ("dbc_net_v5_sf_hdr", "dbc_net_v5_sub_hdr"):
        assert fx._struct_body(h, name) == fx._struct_body(t, name), name
    assert SF.size == 16 and SUB.size == 12
    shared = re.findall(
        r"^#define (DBC_NET_V5_[A-Z0-9_]+)\s+(.+)$", h, flags=re.MULTILINE
    )
    assert len(shared) >= 15
    tdefs = dict(
        re.findall(
            r"^#define (DBC_NET_V5_[A-Z0-9_()x]+)\s+(.+)$", t, flags=re.MULTILINE
        )
    )
    for name, val in shared:
        if name in ("DBC_NET_V5_GSO_FEATURES", "DBC_NET_V5_MAX_L3"):
            continue  # multi-line / expressed via each side's header length macro
        key = name if name in tdefs else name + "(x)"
        assert key in tdefs, name
        assert re.sub(r"\s+", "", tdefs[key]) == re.sub(r"\s+", "", val), name
    for src in (h, DBGNET_C.read_text(encoding="utf-8")):
        assert "BUILD_BUG_ON(offsetof(struct dbc_net_v5_sf_hdr, seq) != 6);" in src
        assert "BUILD_BUG_ON(offsetof(struct dbc_net_v5_sf_hdr, crc32c) != 12);" in src
        assert "#include <linux/crc32c.h>" in src
        assert (
            "BUILD_BUG_ON(offsetof(struct dbc_net_v5_sub_hdr, csum_offset) != 10);"
            in src
        )
    # v4 is untouched: still 14 bytes, still the same struct on both ends
    assert fx._struct_body(h, "dbc_net_v4_hdr") == fx._struct_body(t, "dbc_net_v4_hdr")
    assert 'MODULE_INFO(dbc_v5_sf_hdr_len, "16");' in h
    assert 'MODULE_INFO(dbc_v4_hdr_len, "14");' in h


def test_v3_v4_encoders_and_parsers_byte_identical_to_base() -> None:
    """Backward compatibility: every v3/v4 wire function is unchanged text."""
    git = shutil.which("git")
    base = (
        subprocess.run(
            [git or "git", "-C", str(REPO_ROOT), "merge-base", "HEAD", "origin/main"],
            capture_output=True,
            text=True,
            check=False,
        )
        if git
        else None
    )
    if not base or base.returncode != 0:
        pytest.skip("origin/main not available in this checkout")
    rev = base.stdout.strip()

    def show(path: Path) -> str:
        rel = path.relative_to(REPO_ROOT).as_posix()
        r = subprocess.run(
            [git, "-C", str(REPO_ROOT), "show", f"{rev}:{rel}"],
            capture_output=True,
            text=True,
            check=False,
        )
        if r.returncode:
            pytest.skip(f"{rel} not at base")
        return r.stdout

    # p0-integrity v3/v4 integrity code must survive the v5 rebase verbatim
    for path, names in (
        (
            DBGNET_C,
            (
                "dbc_net_fill_wire_hdr",
                "dbc_net_v4_hdr_check",
                # p4a changed dbc_net_emit_trb_chain() on purpose (it emits
                # the packet-aligned plan); its p0-integrity invariants are pinned by
                # test_usbc_phase4_p4a_tso_sg_spsc.py::test_emit_trb_chain_keeps_p0_integrity_invariants
                "dbc_net_unmap_tx_slot",
            ),
        ),
        (
            HOST_C,
            (
                "dbc_write_hdr",
                "dbc_v4_hdr_check",
                "dbc_v4_ip_len_ok",
                "dbc_xdp_frame_l3",
                "usb_dbc_tx_reserve_locked",
                "usb_dbc_rx_xdp",
                "usb_dbc_rx_v4_deliver",
                "usb_dbc_rx_v4_xfer",
            ),
        ),
    ):
        old, new = show(path), path.read_text(encoding="utf-8")
        for n in names:
            assert fx._extract_c_func(new, n) == fx._extract_c_func(old, n), n


# --------------------------------------------------------------------------
# 2. Codec: target == host == Python reference
# --------------------------------------------------------------------------


def _valid_corpus() -> list[tuple[str, list[Sub]]]:
    return [
        ("udp4", [s_udp4(100)]),
        ("udp4_57", [s_udp4(57)]),
        ("tcp6", [s_tcp6(1000)]),
        # an Ethernet-padded runt (XDP forward): IP length < subframe, trimmed by IP
        ("udp4_eth_padded", [Sub(ip4(17, udp(b"")) + bytes(6))]),
        ("ip6_bare_header", [Sub(ip6(59, b""))]),
        ("pad0..3", [s_udp4(n, seed=n) for n in (100, 101, 102, 103)]),
        (
            "mixed7",
            [
                s_udp4(64),
                s_tcp6(1),
                s_udp4(3),
                s_tcp6(500),
                s_udp4(1400),
                s_tcp6(77),
                s_udp4(9),
            ],
        ),
        ("acks64", [s_tcp6(0, seed=i) for i in range(64)]),
        ("gso4", [s_gso4(30000)]),
        ("gso4_opts", [s_gso4(20000, ihl=7, doff=8)]),
        ("gso4_ecn", [s_gso4(9000, ecn=True)]),
        ("gso6", [s_gso6(40000)]),
        ("gso_max_total", [s_gso4(MAX_SF - 28 - 40)]),
        ("mtu_max_nongso", [Sub(ip4(17, udp(filler(MTU_MAX - 28, 9))))]),
        ("gso_then_small", [s_gso4(3000), s_udp4(10)]),
    ]


def test_valid_corpus_three_way(bins: dict[str, Path]) -> None:
    cases = [encode(subs, seq=i) for i, (_n, subs) in enumerate(_valid_corpus())]
    t, h = _checks(bins, cases)
    for (name, _s), c, tv, hv in zip(_valid_corpus(), cases, t, h):
        assert ref_check(c) == len(c), name
        assert tv == hv == len(c), (name, tv, hv)
    assert len(cases[-3]) == MAX_SF  # gso_max_total is exactly one 64 KiB TRB


def test_crc32c_reference_and_harness_agree_with_the_standard_check() -> None:
    # CRC-32C check value (RFC 3720 / iSCSI): "123456789" -> 0xE3069283
    assert ~crc32c_raw(M32, b"123456789") & M32 == 0xE3069283
    assert ~crc32c_raw(M32, bytes(32)) & M32 == 0x8A9136AA  # RFC 3720 B.4


def test_crc32c_shim_matches_reference(bins: dict[str, Path]) -> None:
    data = [b"123456789", bytes(32), filler(70000, 9)[:65536], b"\x55\x44"]
    stdin = "".join(f"x {d.hex()}\n" for d in data)
    for exe in (bins["tgt"], bins["host"]):
        assert [int(x) for x in _run(exe, "codec", stdin=stdin)] == [
            crc32c_raw(M32, d) for d in data
        ]


def test_header_writers_byte_identical_to_reference(bins: dict[str, Path]) -> None:
    rows = [
        (1, 48, 0, 0),
        (64, 65536, 65535, 0xFFFFFFFF),
        (7, 1234, 42, 0x12345678),
        (3, 300, 0x5544, 0xDEADBEEF),
    ]
    subs = [(20, 0, 0, 0, 0, 0), (65508, 7, 2, 1428, 40, 16), (100, 1, 0, 0, 20, 6)]
    stdin = "".join(f"sf {a} {b} {c} {d}\n" for a, b, c, d in rows) + "".join(
        "sub {} {} {} {} {} {}\n".format(*s) for s in subs
    )
    want = []
    for nr, total, seq, bcrc in rows:
        raw = SF.pack(0x5544, V5_VERSION, 16, nr, seq, total, 0)
        want.append((raw[:12] + struct.pack(">I", hdr_crc(raw, bcrc))).hex())
    for exe in (bins["tgt"], bins["host"]):
        out = _run(exe, "codec", stdin=stdin)
        assert out[: len(rows)] == want
        assert out[len(rows) :] == [SUB.pack(*s).hex() for s in subs]


def test_truncated_superframes_never_deliver(bins: dict[str, Path]) -> None:
    full = encode([s_udp4(30), s_tcp6(5), s_udp4(200)])
    cases = [full[:i] for i in range(len(full))]
    t, h = _checks(bins, cases)
    assert t == h == [0] * len(cases)  # every proper prefix: need more, never a frame
    assert [ref_check(c) for c in cases] == [0] * len(cases)


def test_every_single_byte_corruption_anywhere_is_rejected(bins: dict[str, Path]) -> None:
    """P0 #1: one flipped byte anywhere (header, subheader, pad, payload) drops."""
    good = encode([s_udp4(40), s_gso4(300, mss=88)])
    assert _checks(bins, [good]) == ([len(good)], [len(good)])  # positive control
    cases = []
    for i in range(len(good)):
        for x in (0x01, 0x80, 0xFF):
            b = bytearray(good)
            b[i] ^= x
            cases.append(bytes(b))
    t, h = _checks(bins, cases)
    ref = [ref_check(c) for c in cases]
    assert t == h == ref
    # p4a: a version byte flipped to a weaker CRC mode is -EPROTO
    assert len(good) not in ref and set(ref) <= {0, -EBADMSG, -EILSEQ, -EPROTO}
    # every body byte (sub headers, pad, L3/L4 payload) is caught by the CRC32C
    assert ref[16 * 3 :] == [-EILSEQ] * (3 * (len(good) - 16))


def _resealed_violations() -> list[tuple[str, bytes]]:
    a, b = s_udp4(40), s_tcp6(30)
    good = encode([a, b])
    out: list[tuple[str, bytes]] = []

    def hdr_case(name: str, **kw: int) -> None:
        nr = kw.pop("nr", 2)
        total = kw.pop("total", len(good))
        out.append((name, reseal(sf_hdr(nr, total, **kw) + good[16:])))

    hdr_case("version1_r1_wire", ver=1)
    # p4a: 3 (hdr) and 4 (off) are CRC modes now (-EPROTO under a full
    # receiver: tests/test_usbc_phase4_p4a_tso_sg_spsc.py); 5 is still unknown
    hdr_case("version5", ver=5)
    hdr_case("hdr_len20", hlen=20)
    hdr_case("nr0", nr=0)
    hdr_case("nr65", nr=65)
    hdr_case("nr_over", nr=3)  # claims a third subframe that is not there
    hdr_case("nr_under", nr=1)  # trailing bytes after the last subframe
    out.append(("total_small", reseal(sf_hdr(1, 47) + bytes(31))))
    out.append(("total_65537", reseal(sf_hdr(1, 65537) + bytes(65521))))
    pad = bytearray(encode([s_udp4(41), s_udp4(42)]))  # 16+12+69 -> 3 pad bytes
    assert ref_check(bytes(pad)) > 0
    pad[16 + 12 + 69] = 0xEE
    out.append(("nonzero_pad", reseal(bytes(pad))))
    out.append(
        ("trailing_garbage", reseal(sf_hdr(2, len(good) + 4) + good[16:] + b"\0\0\0\0"))
    )

    def sub_case(name: str, s: Sub) -> None:
        out.append((name, encode([a, s])))

    l4 = ip4(17, udp(filler(30, 5)))
    sub_case("unknown_flag", Sub(l4, 0x8))
    sub_case("ecn_without_gso", Sub(l4, F_ECN))
    sub_case("gso_size_without_gso", Sub(l4, 0, 0, 1448))
    sub_case("gso_type_without_gso", Sub(l4, 0, GSO_V4))
    sub_case("csum_fields_without_flag", Sub(l4, 0, cs=20, co=6))
    # p0-integrity: valid-looking F_NEEDS_CSUM metadata without F_GSO
    sub_case("needs_csum_without_gso", Sub(l4, F_CSUM, cs=20, co=6))
    sub_case(
        "needs_csum_without_gso_tcp6", Sub(ip6(6, tcp(filler(30, 2))), F_CSUM, cs=40, co=16)
    )
    # R2: the IP length must describe the subframe
    l4b = bytearray(l4)
    struct.pack_into(">H", l4b, 2, len(l4) + 1)
    sub_case("ip4_tot_len_over_subframe", Sub(bytes(l4b)))
    struct.pack_into(">H", l4b, 2, 19)
    sub_case("ip4_tot_len_below_ihl", Sub(bytes(l4b)))
    l6 = bytearray(ip6(17, udp(filler(30, 4))))
    struct.pack_into(">H", l6, 4, len(l6) - 39)
    sub_case("ip6_payload_len_over_subframe", Sub(bytes(l6)))
    struct.pack_into(">H", l6, 4, 0)
    sub_case("ip6_jumbogram", Sub(bytes(l6)))
    g4 = s_gso4(3000)
    sub_case("gso4_trailing_byte", Sub(g4.l3 + b"\0", *_meta(g4)))
    g6 = s_gso6(3000)
    sub_case("gso6_trailing_byte", Sub(g6.l3 + b"\0", *_meta(g6)))
    sub_case("csum_start_in_ip_hdr", Sub(l4, F_CSUM, cs=19, co=6))
    sub_case("csum_field_past_end", Sub(l4, F_CSUM, cs=20, co=len(l4) - 21))
    sub_case("ip_version5", Sub(bytes([0x50]) + l4[1:]))
    sub_case("ipv6_short", Sub(bytes([0x60]) + bytes(30)))
    sub_case("l3_19", Sub(bytes([0x45]) + bytes(18)))
    sub_case("ihl4", Sub(bytes([0x44]) + l4[1:], F_CSUM, cs=20, co=6))
    over = encode(
        [Sub(ip4(17, udp(filler(MTU_MAX - 27, 6))))]
    )  # alone: total 65529 fits
    assert len(over) <= MAX_SF and len(over) - 28 == MTU_MAX + 1
    out.append(("nongso_over_mtu", over))
    g = s_gso4(5000)
    sub_case("gso_no_csum", Sub(g.l3, F_GSO, GSO_V4, 1448, 20, 16))
    sub_case(
        "gso_udp",
        Sub(ip4(17, tcp(filler(5000, 7))), F_CSUM | F_GSO, GSO_V4, 1448, 20, 16),
    )
    sub_case(
        "gso_v4_type_on_v6", Sub(s_gso6(5000).l3, F_CSUM | F_GSO, GSO_V4, 1428, 40, 16)
    )
    sub_case("gso_type3", Sub(g.l3, F_CSUM | F_GSO, 3, 1448, 20, 16))
    sub_case("gso_mss87", Sub(g.l3, F_CSUM | F_GSO, GSO_V4, 87, 20, 16))
    sub_case("gso_wrong_csum_start", Sub(g.l3, F_CSUM | F_GSO, GSO_V4, 1448, 24, 16))
    sub_case("gso_wrong_csum_off", Sub(g.l3, F_CSUM | F_GSO, GSO_V4, 1448, 20, 6))
    sub_case(
        "gso_doff4",
        Sub(
            ip4(6, bytes(12) + bytes([0x40]) + bytes(5000)),
            F_CSUM | F_GSO,
            GSO_V4,
            1448,
            20,
            16,
        ),
    )
    sub_case(
        "gso_no_payload", Sub(ip4(6, tcp(b"")), F_CSUM | F_GSO, GSO_V4, 1448, 20, 16)
    )
    sub_case(
        "gso_v6_exthdr",
        Sub(ip6(0, tcp(filler(5000, 8))), F_CSUM | F_GSO, GSO_V6, 1428, 40, 16),
    )
    # a subframe whose len runs past total_len
    bad_len = bytearray(good)
    struct.pack_into(">I", bad_len, 16, 0xFFFF)
    out.append(("sub_len_overrun", reseal(bytes(bad_len))))
    return out


def _meta(s: Sub) -> tuple[int, int, int, int, int]:
    return (s.flags, s.gso_type, s.gso_size, s.cs, s.co)


def test_each_rule_violation_rejected_even_with_a_valid_crc32c(
    bins: dict[str, Path],
) -> None:
    cases = _resealed_violations()
    t, h = _checks(bins, [c for _n, c in cases])
    for (name, c), tv, hv in zip(cases, t, h):
        assert ref_check(c) == -EBADMSG, name
        assert tv == hv == -EBADMSG, (name, tv, hv)
        total = struct.unpack_from(">I", c, 8)[0]
        if total <= len(c):
            assert c == reseal(c), name  # the CRC32C itself is valid


def test_seeded_fuzz_target_host_and_reference_agree(bins: dict[str, Path]) -> None:
    r = random.Random(0x3815)
    makers = [
        lambda: s_udp4(r.randrange(0, 1500), seed=r.random()),
        lambda: s_tcp6(r.randrange(0, 1500), seed=r.random()),
        lambda: s_gso4(
            r.randrange(1, 9000),
            mss=r.choice((88, 536, 1448, 8948)),
            ecn=r.random() < 0.3,
            seed=r.random(),
        ),
        lambda: s_gso6(r.randrange(1, 9000), seed=r.random()),
    ]
    cases: list[bytes] = []
    for _ in range(400):
        subs = [r.choice(makers)() for _ in range(r.randrange(1, 9))]
        sf = encode(subs, seq=r.randrange(65536))
        if len(sf) > MAX_SF:
            continue
        cases.append(sf)
        m = bytearray(sf)
        for _k in range(r.randrange(1, 4)):
            # half of the flips hit the headers; the CRC32C covers every byte
            span = len(m) if r.random() < 0.5 else min(len(m), 64)
            m[r.randrange(span)] ^= 1 << r.randrange(8)
        cases.append(bytes(m))
        cases.append(reseal(bytes(m)))
        cases.append(sf[: r.randrange(len(sf))])
        cases.append(sf + bytes(r.randrange(1, 8)))
    t, h = _checks(bins, cases)
    ref = [ref_check(c) for c in cases]
    assert t == h == ref
    assert sum(v > 0 for v in ref) > 400 and sum(v < 0 for v in ref) > 200 and 0 in ref
    # every unsealed bit flip is rejected, almost all of them by the CRC32C
    flipped = ref[1::5]
    assert all(v <= 0 for v in flipped) and flipped.count(-EILSEQ) > 300


# --------------------------------------------------------------------------
# 3. Target RX: real dbc_net_v5_rx_xfer() (one superframe per transfer)
# --------------------------------------------------------------------------


def _frames(lines: list[str], prefix: str = "F ") -> list[str]:
    return [ln for ln in lines if ln.startswith(prefix)]


def _tframe(s: Sub, zc: int) -> str:
    return (
        f"F zc={zc} len={len(s.l3)} flags={s.flags} gt={s.gso_type} gs={s.gso_size} "
        f"cs={s.cs} co={s.co} {s.l3.hex()}"
    )


def _last(lines: list[str], prefix: str) -> str:
    return [ln for ln in lines if ln.startswith(prefix)][-1]


def _kv(line: str) -> dict[str, int]:
    return {k: int(v) for k, v in (kv.split("=") for kv in line.split()[1:])}


def _b(*xfers: bytes) -> str:
    return "".join(f"b {x.hex()}\n" for x in xfers)


def test_target_rx_fast_path_last_subframe_zero_copy(bins: dict[str, Path]) -> None:
    subs = [s_udp4(64), s_tcp6(1), s_udp4(3), s_tcp6(500)]
    out = _run(bins["tgt"], "rx", "2", "64", stdin=_b(encode(subs)))
    assert _frames(out) == [_tframe(s, int(i == 3)) for i, s in enumerate(subs)]
    assert "W 1 page_left=0" in out  # one NAPI unit per superframe, page handed off
    assert _last(out, "C ") == (
        "C carry=0 sf=1 sub=4 sferr=0 rxerr=0 recycled=0 zc=1 crc=0 gaps=0 trunc=0"
    )


def test_target_rx_gso_superframe_metadata_reaches_delivery(
    bins: dict[str, Path],
) -> None:
    g = s_gso4(60000, mss=8948, ecn=True)
    out = _run(bins["tgt"], "rx", "2", "64", stdin=_b(encode([g])))
    assert _frames(out) == [_tframe(g, 1)]


def test_target_rx_superframe_spanning_trbs_is_gathered_to_its_transfer_end(
    bins: dict[str, Path],
) -> None:
    sf = encode([s_gso4(MAX_SF - 28 - 40)])
    assert len(sf) == MAX_SF
    out = _run(bins["tgt"], "rx", "2", "64", stdin="t 63488\n" + _b(sf[:63488], sf[63488:]))
    fr = _frames(out)
    assert len(fr) == 1 and fr[0].startswith("F zc=0 len=65508 flags=3 gt=1 gs=1448")
    assert out.count("W 0 page_left=0") == 1 and out.count("W 1 page_left=0") == 1
    assert _last(out, "C ").startswith("C carry=0 sf=1 sub=1 sferr=0 rxerr=0 recycled=2 zc=0")
    # order-2 pages: four 16 KiB TRBs, then the ZLP that ends an exact multiple
    out = _run(
        bins["tgt"],
        "rx",
        "2",
        "64",
        stdin="t 16384\n" + _b(*[sf[i : i + 16384] for i in range(0, MAX_SF, 16384)]) + "b \n",
    )
    assert len(_frames(out)) == 1 and _kv(_last(out, "C "))["sf"] == 1


def test_target_rx_every_bad_transfer_dropped_whole(bins: dict[str, Path]) -> None:
    a, c = [s_udp4(100), s_udp4(200)], [s_tcp6(300), s_udp4(5)]
    bad = encode([s_udp4(150), Sub(ip4(17, udp(filler(30, 5))), 0x8)])  # CRC-valid, bad sub
    stray = b"\x55\x44" + bytes(30)
    crcbad = bytearray(encode([s_udp4(70)]))
    crcbad[-1] ^= 1
    out = _run(
        bins["tgt"], "rx", "2", "64", stdin=_b(encode(a, 0), stray, bad, bytes(crcbad), encode(c, 3))
    )
    assert _frames(out) == [_tframe(s, int(i == 1)) for i, s in enumerate(a)] + [
        _tframe(s, int(i == 1)) for i, s in enumerate(c)
    ]
    assert _kv(_last(out, "C ")) == {
        "carry": 0, "sf": 2, "sub": 4, "sferr": 2, "rxerr": 3, "recycled": 3,
        "zc": 2, "crc": 1, "gaps": 1, "trunc": 0,  # seq 0 -> 3: the drops show as a gap
    }


def test_target_rx_budget_one_unit_per_superframe(bins: dict[str, Path]) -> None:
    s1, s2, s3 = [s_udp4(10)] * 3, [s_tcp6(10)], [s_udp4(11), s_udp4(12)]
    out = _run(
        bins["tgt"], "rx", "2", "1", stdin=_b(encode(s1, 0), encode(s2, 1), encode(s3, 2))
    )
    assert _frames(out) == [_tframe(s, int(i in (2, 3, 5))) for i, s in enumerate(s1 + s2 + s3)]
    assert [ln for ln in out if ln.startswith("W ")] == ["W 1 page_left=0"] * 3


def test_target_rx_modes_never_parse_each_others_frames(bins: dict[str, Path]) -> None:
    sf = encode([s_udp4(10)])
    v4 = (
        bytes.fromhex("5543")
        + struct.pack(">I", 48)
        + bytes(8)
        + ip4(17, udp(filler(20, 1)))
    )
    out5 = _run(bins["tgt"], "rx", "2", "64", stdin=_b(v4))
    out4 = _run(bins["tgt"], "rx", "1", "64", stdin=_b(sf))
    assert not _frames(out5) and not _frames(out4)
    pos = _run(bins["tgt"], "rx", "1", "64", stdin=_b(v4))
    assert len(_frames(pos)) == 1  # positive control: the v4 frame parses in v4 mode


# --------------------------------------------------------------------------
# 4. Host RX: real usb_dbc_v5_rx_xfer() with page_pool zero-copy
# --------------------------------------------------------------------------


def _hcopy(s: Sub) -> str:
    return (
        f"h.copy len={len(s.l3)} flags={s.flags} gt={s.gso_type} gs={s.gso_size} "
        f"cs={s.cs} co={s.co} {s.l3.hex()}"
    )


def _u(pp: int, *urbs: bytes) -> str:
    return "".join(f"u {pp} {x.hex()}\n" for x in urbs)


def _hdelivered(out: list[str]) -> list[str]:
    return [ln for ln in out if ln.startswith(("h.copy", "h.rx"))]


def test_host_rx_coherent_urb_copies_every_subframe(bins: dict[str, Path]) -> None:
    subs = [s_udp4(9000), s_tcp6(10)]
    out = _run(bins["host"], "rx", "64", stdin=_u(0, encode(subs)))
    assert [ln for ln in out if ln.startswith("h.copy")] == [_hcopy(s) for s in subs]
    assert "W 1 swapped=0 bufok=1" in out
    assert _last(out, "C ").startswith(
        "C carry=0 sf=1 sub=2 sferr=0 frameerr=0 pkts=0 recycled=0 synccpu=0"
    )


def test_host_rx_page_pool_last_large_subframe_zero_copy(bins: dict[str, Path]) -> None:
    small, big = s_udp4(100), s_gso6(30000)
    sf = encode([small, big])
    out = _run(bins["host"], "rx", "64", stdin=_u(1, sf))
    assert [ln for ln in out if ln.startswith("h.copy")] == [_hcopy(small)]
    l3_off = len(sf) - len(big.l3)
    assert (
        f"h.zcfrag i=0 page=0 off={l3_off + 128} len={len(big.l3) - 128} truesize=65536"
        in out
    )
    rx = [ln for ln in out if ln.startswith("h.rx")]
    assert len(rx) == 1 and rx[0].endswith(big.l3.hex())
    assert "summed=3 cs=40 co=16" in rx[0]  # CHECKSUM_PARTIAL rebuilt on the frag skb
    assert "h.gso type=18 size=1428 segs=0" in out  # TCPV6 | DODGY
    assert "W 1 swapped=1 bufok=1" in out  # URB re-armed on a fresh pool page
    assert " pkts=1 recycled=0 synccpu=1 syncdev=1 " in _last(out, "C ")


def test_host_rx_non_gso_zero_copy_is_checksum_none(bins: dict[str, Path]) -> None:
    big = s_udp4(20000)
    out = _run(bins["host"], "rx", "64", stdin=_u(1, encode([big])))
    rx = [ln for ln in out if ln.startswith("h.rx")]
    assert len(rx) == 1 and " summed=0 cs=-1 " in rx[0] and rx[0].endswith(big.l3.hex())
    assert not [ln for ln in out if ".gso " in ln]


def test_host_rx_zero_copy_fallbacks_keep_the_page(bins: dict[str, Path]) -> None:
    small_last = encode([s_udp4(9000), s_udp4(100)])
    big = encode([s_udp4(20000)])
    out = _run(
        bins["host"],
        "rx",
        "64",
        stdin=_u(1, small_last) + "ppfail 1\n" + _u(1, big),
    )
    assert len([ln for ln in out if ln.startswith("h.copy")]) == 3
    assert not [ln for ln in out if ".zcfrag" in ln]
    assert out.count("W 1 swapped=0 bufok=1") == 2


def test_host_rx_multi_urb_transfer_and_exact_urb_superframe(bins: dict[str, Path]) -> None:
    a = [s_udp4(20000), s_tcp6(19000)]
    sf = encode(a)
    urbs = [sf[i : i + 16384] for i in range(0, len(sf), 16384)]
    assert len(urbs[-1]) < 16384
    out = _run(bins["host"], "rx", "64", stdin="z 16384\n" + _u(0, *urbs))
    assert _hdelivered(out) == [_hcopy(s) for s in a]
    assert [ln.split()[1] for ln in out if ln.startswith("W ")] == ["0", "0", "1"]
    # a superframe exactly one URB long waits for its TD's ZLP ...
    full = encode([s_gso4(MAX_SF - 28 - 40)])
    out = _run(bins["host"], "rx", "64", stdin=_u(0, full) + "u 0 \n")
    assert len(_hdelivered(out)) == 1 and _kv(_last(out, "C "))["sf"] == 1
    assert [ln.split()[1] for ln in out if ln.startswith("W ")] == ["0", "1"]
    # ... and a lost ZLP (the next TD runs on) drops both, never splices
    out = _run(bins["host"], "rx", "64", stdin=_u(0, full, encode([s_udp4(7)])))
    st = _kv(_last(out, "C "))
    assert not _hdelivered(out) and st["sf"] == 0 and st["sferr"] == 1


# --------------------------------------------------------------------------
# 4b. v5-r2: CRC32C, truncation splice, URB-error resync, seq, pages
# --------------------------------------------------------------------------


def _sf16412(gso: bool, seed: int) -> tuple[bytes, Sub]:
    """The lens repro superframe: 16 + 12 + 16384 L3 bytes."""
    s = s_gso4(16384 - 40, mss=1448, seed=seed) if gso else Sub(
        ip6(6, tcp(filler(16384 - 60, seed)))
    )
    sf = encode([s], seq=seed)
    assert len(sf) == 16412 and len(s.l3) == 16384
    return sf, s


@pytest.mark.parametrize("gso", [False, True], ids=["tcp6", "gso4"])
def test_crc32c_drops_1bit_and_1kib_payload_corruption_on_both_ends(
    bins: dict[str, Path], gso: bool
) -> None:
    sf, s = _sf16412(gso, 3)
    bit = bytearray(sf)
    bit[9000] ^= 0x04
    kib = bytearray(sf)
    kib[5000:6024] = filler(1024, 77)
    # positive control: the intact superframe is delivered by both ends
    t = _run(bins["tgt"], "rx", "2", "64", stdin=_b(sf))
    assert len(_frames(t)) == 1
    h = _run(bins["host"], "rx", "64", stdin=_u(0, sf))
    assert len(_hdelivered(h)) == 1
    t = _run(bins["tgt"], "rx", "2", "64", stdin=_b(bytes(bit), bytes(kib)))
    assert not _frames(t)
    assert _kv(_last(t, "C ")) == {
        "carry": 0, "sf": 0, "sub": 0, "sferr": 0, "rxerr": 2, "recycled": 2,
        "zc": 0, "crc": 2, "gaps": 0, "trunc": 0,
    }
    for pp in (0, 1):
        h = _run(bins["host"], "rx", "64", stdin=_u(pp, bytes(bit), bytes(kib)))
        st = _kv(_last(h, "C "))
        assert not _hdelivered(h) and st["crc"] == 2 and st["sf"] == st["pkts"] == 0
        assert not [ln for ln in h if ".zcfrag" in ln]


@pytest.mark.parametrize("gso", [False, True], ids=["tcp6", "gso4"])
def test_1kib_short_transfer_never_splices_next_superframe(
    bins: dict[str, Path], gso: bool
) -> None:
    """R1 lens repro: A loses 1024 B (15388 B short transfer), then B."""
    a, _sa = _sf16412(gso, 5)
    b, sb = _sf16412(gso, 6)
    t = _run(bins["tgt"], "rx", "2", "64", stdin=_b(a[:15388], b))
    assert _frames(t) == [_tframe(sb, 1)]  # only B, intact, never A[:15388] + B
    st = _kv(_last(t, "C "))
    assert st["trunc"] == 1 and st["sf"] == 1 and st["carry"] == 0
    for pp in (0, 1):
        h = _run(bins["host"], "rx", "64", stdin=_u(pp, a[:15388], b))
        got = _hdelivered(h)
        assert len(got) == 1 and got[0].endswith(sb.l3.hex())
        st = _kv(_last(h, "C "))
        assert st["trunc"] == 1 and st["sf"] == 1 and st["carry"] == 0
    # the spliced byte run the R1 parser delivered is not a valid superframe
    assert _checks(bins, [a[:15388] + b[:1024]]) == ([-EILSEQ], [-EILSEQ])


def test_urb_error_discards_through_the_next_proven_transfer_end(
    bins: dict[str, Path],
) -> None:
    a = encode([s_udp4(20000), s_tcp6(19000)], seq=1)
    b = encode([s_udp4(70)], seq=2)
    c = encode([s_tcp6(80)], seq=3)
    # host: A spans 16 KiB URBs. After an errored URB mid-TD the carry is
    # dropped and every URB up to A's short tail (its proven end) discarded;
    # B and C, whole TDs of their own, are delivered
    urbs = [a[i : i + 16384] for i in range(0, len(a), 16384)]
    out = _run(bins["host"], "rx", "64", stdin="z 16384\n" + _u(0, urbs[0]) + "err\n"
               + _u(0, *urbs[1:]) + _u(0, b, c))
    got = _hdelivered(out)
    assert [g.split()[-1] for g in got] == [
        Sub(ip4(17, udp(filler(70, 1)))).l3.hex(), Sub(ip6(6, tcp(filler(80, 2)))).l3.hex()
    ]
    st = _kv(_last(out, "C "))
    assert st["sf"] == 2 and st["gaps"] == 0 and st["frameerr"] == 1 and st["carry"] == 0
    # an error right at a TD end: the next transfer cannot be trusted to start
    # a TD, so it is dropped too (fail closed, same as v4); C is delivered
    out = _run(bins["host"], "rx", "64", stdin="err\n" + _u(0, b, c))
    assert len(_hdelivered(out)) == 1 and _hdelivered(out)[0].endswith(
        Sub(ip6(6, tcp(filler(80, 2)))).l3.hex()
    )
    # target: same discipline on TRBs
    trbs = [a[i : i + 16384] for i in range(0, len(a), 16384)]
    out = _run(bins["tgt"], "rx", "2", "64", stdin="t 16384\n" + _b(trbs[0]) + "err\n"
               + _b(*trbs[1:]) + _b(b, c))
    assert len(_frames(out)) == 2 and _kv(_last(out, "C "))["sf"] == 2


def test_seq_gaps_are_counted_not_dropped(bins: dict[str, Path]) -> None:
    sfs = [encode([s_udp4(10 + i)], seq=q) for i, q in enumerate((7, 8, 10, 11, 0))]
    t = _run(bins["tgt"], "rx", "2", "64", stdin=_b(*sfs))
    assert len(_frames(t)) == 5 and _kv(_last(t, "C "))["gaps"] == 2
    h = _run(bins["host"], "rx", "64", stdin=_u(0, *sfs))
    assert len(_hdelivered(h)) == 5 and _kv(_last(h, "C "))["gaps"] == 2
    # positive control: consecutive (and 65535 -> 0 wrap) is no gap
    sfs = [encode([s_udp4(10)], seq=q) for q in (65534, 65535, 0, 1)]
    assert _kv(_last(_run(bins["host"], "rx", "64", stdin=_u(0, *sfs)), "C "))["gaps"] == 0


def _pp(out: list[str]) -> dict[str, int]:
    return _kv(_last(out, "PP "))


def test_host_page_pool_ownership_never_leaks(bins: dict[str, Path]) -> None:
    """R1 P1: every pool page is attached to an skb, recycled or held by the URB."""
    cases = [
        encode([s_udp4(8192 - 28)]),  # plen 8192: zero-copy boundary
        encode([s_udp4(8191 - 28)]),  # plen 8191: copy
        encode([s_gso4(40000)]),
        encode([s_udp4(100), s_udp4(30000)]),
        encode([s_udp4(65500 - 28 - 100)]),
    ]
    stdin = _u(1, *cases) + "ppfail 1\n" + _u(1, cases[0]) + "ppfail 0\nskbfail 1\n"
    stdin += _u(1, cases[2]) + "skbfail 0\n"
    # direct calls: TSO metadata whose checksum field reaches the end of the
    # packet (hlen >= plen) must not swap the page out (the R1 leak) ...
    pkt = ip4(6, tcp(filler(8192 - 40, 3)))
    stdin += f"zc 8192 1 8000 200 {pkt.hex()}\n"
    stdin += f"zc 8192 1 20 16 {pkt.hex()}\n"  # ... a sane one does, attached
    stdin += "teardown\n"
    out = _run(bins["host"], "rx", "64", stdin=stdin)
    assert [ln for ln in out if ln.startswith("Z ")] == ["Z 0 swapped=0", "Z 1 swapped=1"]
    pp = _pp(out)
    assert pp["held"] == 0
    assert pp["alloc"] == pp["frag"] + pp["recycled"], pp  # zero leaked pages
    assert pp["frag"] == 5 and pp["recycled"] == 2  # 4 URB swaps + 1 zc; skbfail + teardown
    # positive control: the model counts a page that was never handed back
    out = _run(bins["host"], "rx", "64", stdin=_u(1, cases[0]))
    pp = _pp(out)
    assert pp["held"] == 1 and pp["alloc"] == pp["frag"] + pp["recycled"] + 1


# --------------------------------------------------------------------------
# 5. Target TX aggregation rules (real dbc_net_v5_tx_agg_skb + flush)
# --------------------------------------------------------------------------


def _stat(out: list[str]) -> dict[str, int]:
    return {
        k: int(v) for k, v in (kv.split("=") for kv in _last(out, "S ").split()[1:])
    }


def _tds(out: list[str]) -> list[bytes]:
    return [bytes.fromhex(ln[3:]) for ln in out if ln.startswith("TD ")]


def _decode(sf: bytes) -> list[tuple]:
    assert ref_check(sf) == len(sf)
    nr = SF.unpack_from(sf)[3]
    off, got = 16, []
    for _ in range(nr):
        off = (off + 3) & ~3
        plen, fl, gt, gs, cs, co = SUB.unpack_from(sf, off)
        off += 12
        got.append((plen, fl, gt, gs, cs, co, sf[off : off + plen].hex()))
        off += plen
    return got


def _agg(s: Sub, more: int) -> str:
    return f"agg {more} {s.flags} {s.cs} {s.co} {s.l3.hex()}\n"


def test_target_tx_burst_becomes_one_superframe_td(bins: dict[str, Path]) -> None:
    subs = [s_udp4(10 + i, seed=i) for i in range(10)]
    stdin = "".join(_agg(s, int(i < 9)) for i, s in enumerate(subs)) + "stat\n"
    out = _run(bins["tgt"], "tx", stdin=stdin)
    tds = _tds(out)
    assert len(tds) == 1 and _decode(tds[0]) == [s.key() for s in subs]
    st = _stat(out)
    assert (
        st["doorbells"] == 1
        and st["sfs"] == 1
        and st["subs"] == 10
        and st["consumed"] == 10
    )
    assert (
        st["sent"] == sum(len(s.l3) for s in subs)
        and st["open"] == 0
        and st["inflight"] == 1
        and st["seq"] == 1
    )
    # the whole TD is CRC32C-sealed: one flipped payload byte fails it
    bad = bytearray(tds[0])
    bad[-3] ^= 0x10
    assert ref_check(bytes(bad)) == -EILSEQ


def test_target_tx_closes_at_64_subframes_and_64k(bins: dict[str, Path]) -> None:
    subs = [s_tcp6(0, seed=i) for i in range(70)]
    out = _run(
        bins["tgt"],
        "tx",
        stdin="".join(_agg(s, 1) for s in subs) + "stat\nnapi\nstat\n",
    )
    tds = _tds(out)
    assert [len(_decode(t)) for t in tds] == [64, 6]
    assert [k for td in tds for k in _decode(td)] == [s.key() for s in subs]
    big = [s_udp4(1972, seed=i) for i in range(40)]  # 2000 B L3, 2012 B subframes
    out = _run(bins["tgt"], "tx", stdin="".join(_agg(s, 1) for s in big) + "napi\n")
    sizes = [len(_decode(t)) for t in _tds(out)]
    assert sizes == [32, 8] and all(len(t) <= MAX_SF for t in _tds(out))


def test_target_tx_ring_full_keeps_frames_open_until_napi(
    bins: dict[str, Path],
) -> None:
    a, b = s_udp4(30), s_udp4(31)
    stdin = (
        "full 1\n" + _agg(a, 0) + "stat\n" + _agg(b, 0) + "stat\nfull 0\nnapi\nstat\n"
    )
    out = _run(bins["tgt"], "tx", stdin=stdin)
    stats = [ln for ln in out if ln.startswith("S ")]
    assert "open=1" in stats[0] and "nr_sub=1" in stats[0] and "stops=1" in stats[0]
    assert "nr_sub=2" in stats[1] and "R 0" in out  # still accepted, still in order
    tds = _tds(out)
    assert len(tds) == 1 and _decode(tds[0]) == [a.key(), b.key()]
    assert "open=0" in stats[2] and "inflight=1" in stats[2]
    # p0-integrity: a held errored TD blocks the flush too (and seq is not burnt)
    out = _run(
        bins["tgt"],
        "tx",
        stdin="errheld 1\n" + _agg(a, 0) + "napi\nstat\nerrheld 0\nnapi\nstat\n",
    )
    st = [ln for ln in out if ln.startswith("S ")]
    assert "N -16" in out and "open=1" in st[0] and " seq=0" in st[0]
    assert "N 0" in out and "open=0" in st[1] and " seq=1" in st[1]
    assert [_decode(t) for t in _tds(out)] == [[a.key()]]


def test_target_tx_bql_stop_with_xmit_more_closes_the_superframe(
    bins: dict[str, Path],
) -> None:
    a, b, c = s_udp4(30), s_udp4(31), s_udp4(32)
    out = _run(
        bins["tgt"],
        "tx",
        stdin=_agg(a, 1) + _agg(b, 1) + "stat\nxoff 1\n" + _agg(c, 1) + "stat\n",
    )
    stats = [ln for ln in out if ln.startswith("S ")]
    assert (
        "open=1" in stats[0] and "nr_sub=2" in stats[0]
    )  # positive control: still filling
    tds = _tds(out)
    assert len(tds) == 1 and _decode(tds[0]) == [a.key(), b.key(), c.key()]
    assert "open=0" in stats[1] and "doorbells=1" in stats[1]


def test_target_tx_discard_is_bql_symmetric_and_busy_when_slots_run_out(
    bins: dict[str, Path],
) -> None:
    subs = [s_udp4(40), s_udp4(41), s_udp4(42)]
    out = _run(
        bins["tgt"], "tx", stdin="".join(_agg(s, 1) for s in subs) + "discard\nstat\n"
    )
    st = _stat(out)
    assert st["open"] == 0 and st["sent"] == st["done"] == sum(len(s.l3) for s in subs)
    assert st["dropped"] == 3 and not _tds(out)
    out = _run(
        bins["tgt"], "tx", stdin="inflight 255\n" + _agg(s_udp4(1), 0) + "stat\n"
    )
    assert "R -16" in out and _stat(out)["stops"] == 1 and _stat(out)["consumed"] == 0


def test_target_tx_single_subframe_tso_header_and_gso_mapping(
    bins: dict[str, Path],
) -> None:
    g = s_gso4(40000, mss=1448, ecn=True)
    out = _run(
        bins["tgt"],
        "tx",
        stdin=(
            f"single {g.flags} {g.gso_type} {g.gso_size} {g.cs} {g.co} {g.l3.hex()}\n"
            "gsowire 1 1 1448\ngsowire 1 11 1448\ngsowire 1 5 9000\ngsowire 1 16 1428\n"
            "gsowire 0 1 1448\ngsowire 1 65537 1448\ngsowire 1 1 87\n"
        ),
    )
    assert _decode(_tds(out)[0]) == [g.key()]
    assert [ln for ln in out if ln.startswith("G ")] == [
        "G 0 3 1 1448",  # TCPV4
        "G 0 3 1 1448",  # TCPV4 | DODGY | FIXEDID
        "G 0 7 1 9000",  # TCPV4 | ECN -> F_GSO_ECN
        "G 0 3 2 1428",  # TCPV6
        "G -93 0 0 0",  # no F_NEEDS_CSUM -> never sent as TSO
        "G -93 1 0 0",  # TCPV4 | UDP_L4 -> stack segments it
        "G -93 1 0 0",  # MSS below TCP_MIN_MSS
    ]


# --------------------------------------------------------------------------
# 6. Host TX staging + loops across the two real codecs
# --------------------------------------------------------------------------


def _hp(s: Sub) -> str:
    return f"p {s.flags} {s.gso_type} {s.gso_size} {s.cs} {s.co} {s.l3.hex()}\n"


def _host_urbs(out: list[str]) -> list[bytes]:
    return [bytes.fromhex(ln.split()[-1]) for ln in out if ln.startswith("tx.urb")]


def test_host_tx_to_target_rx_loop(bins: dict[str, Path]) -> None:
    burst = [s_udp4(20 + i, seed=i) for i in range(20)]
    tso = [s_gso4(50000, mss=1448), s_gso6(60000)]
    stdin = (
        "".join(_hp(s) for s in burst)
        + "flush\n"
        + _hp(tso[0])
        + "flush\n"
        + _hp(tso[1])
        + "flush\n"
    )
    hout = _run(bins["host"], "tx", "65536", stdin=stdin)
    urbs = _host_urbs(hout)
    assert len(urbs) == 3 and all(
        len(u) <= 63488 for u in urbs
    )  # one target RX TRB each
    assert [SF.unpack_from(u)[4] for u in urbs] == [0, 1, 2]  # seq
    assert all(ref_check(u) == len(u) for u in urbs)  # CRC32C sealed at submit
    assert (
        _last(hout, "S ")
        == f"S sfs=3 subs=22 bql={sum(len(s.l3) for s in burst + tso)} seq=3"
    )
    assert all(" zlp=1 " in ln for ln in hout if ln.startswith("tx.urb"))
    tout = _run(
        bins["tgt"], "rx", "2", "64", stdin="".join(f"b {u.hex()}\n" for u in urbs)
    )
    exp = [_tframe(s, int(i == len(burst) - 1)) for i, s in enumerate(burst)]
    exp += [_tframe(s, 1) for s in tso]
    assert _frames(tout) == exp
    assert _last(tout, "C ") == (
        "C carry=0 sf=3 sub=22 sferr=0 rxerr=0 recycled=0 zc=3 crc=0 gaps=0 trunc=0"
    )


def test_host_tx_caps_and_unreserve(bins: dict[str, Path]) -> None:
    subs = [s_tcp6(0, seed=i) for i in range(65)]
    out = _run(
        bins["host"],
        "tx",
        "65536",
        stdin="".join(_hp(s) for s in subs) + "flush\nunres\n",
    )
    urbs = _host_urbs(out)
    assert [len(_decode(u)) for u in urbs] == [64, 1]
    assert "U staging=0" in out  # an empty reserved URB goes back to the free list
    out = _run(
        bins["host"],
        "tx",
        "16384",
        stdin="".join(_hp(s_udp4(5000, seed=i)) for i in range(4)) + "flush\n",
    )
    assert [len(_decode(u)) for u in _host_urbs(out)] == [
        3,
        1,
    ]  # urb_size caps superframes
    assert all(len(u) <= 16384 for u in _host_urbs(out))


def test_target_tx_to_host_rx_loop(bins: dict[str, Path]) -> None:
    burst = [s_udp4(30 + i, seed=i) for i in range(12)]
    g = s_gso4(60000, mss=8948)
    stdin = "".join(_agg(s, int(i < 11)) for i, s in enumerate(burst))
    stdin += f"single {g.flags} {g.gso_type} {g.gso_size} {g.cs} {g.co} {g.l3.hex()}\n"
    tds = _tds(_run(bins["tgt"], "tx", stdin=stdin))
    assert len(tds) == 2
    hout = _run(
        bins["host"], "rx", "64", stdin="".join(f"u 1 {t.hex()}\n" for t in tds)
    )
    assert [ln for ln in hout if ln.startswith("h.copy")] == [_hcopy(s) for s in burst]
    rx = [ln for ln in hout if ln.startswith("h.rx")]
    assert (
        len(rx) == 1
        and rx[0].endswith(g.l3.hex())
        and "h.gso type=3 size=8948 segs=0" in hout
    )
    assert _last(hout, "C ").startswith(
        "C carry=0 sf=2 sub=13 sferr=0 frameerr=0 pkts=1 "
    )


# --------------------------------------------------------------------------
# 7. Feature latching: v3/v4 masks unchanged, v5 adds TSO via wanted_features
# --------------------------------------------------------------------------


def test_feature_latch_matrix_and_features_check(bins: dict[str, Path]) -> None:
    out = _run(bins["tgt"], "feat", stdin=FC_CASES)
    assert out[:9] == [
        "boot3 mode=0 csum=0 tso=0 tso6=0 robust=0 sg=1",
        "v5 mode=2 csum=1 tso=1 tso6=1 robust=1 sg=1",
        "v3 mode=0 csum=0 tso=0 tso6=0 robust=0 sg=1",
        "v4 mode=1 csum=0 tso=0 tso6=0 robust=0 sg=1",  # p0-integrity: never in v4
        "v5b mode=2 csum=1 tso=1 tso6=1 robust=1 sg=1",
        "v3k mode=0 csum=0 tso=0 tso6=0 robust=0 sg=1",
        "v5k mode=2 csum=1 tso=0 tso6=1 robust=1 sg=1",  # ethtool -K tso off kept
        "v5same mode=2 csum=1 tso=0 tso6=1 robust=1 sg=1",  # no re-latch, no update
        "running mode=2 csum=1 tso=0 tso6=1 robust=1 sg=1",  # never re-framed while up
    ]
    assert out[9:] == FC_EXPECT


# features_check cases: mode gso_type gso_size skb_len (L2 on the target)
# transport-minus-network offset
FC_CASES = (
    "fc 2 1 1448 60000 20\n"  # v5 TCPv4 TSO that fits one TD: kept
    "fc 2 1 1448 65523 20\n"  # L3 65509 > 65508: software GSO
    "fc 2 1 1448 65522 20\n"  # L3 65508: exactly fits
    "fc 2 65536 1448 9000 20\n"  # UDP_L4: software GSO
    "fc 2 1 64 9000 20\n"  # MSS 64 (< 88, legal for TCP): software GSO, not a drop
    "fc 1 1 1448 9000 20\n"  # v4 never carries TSO
    "fc 0 0 0 1500 20\n"  # non-GSO skb: untouched
    "fc 2 16 1428 60000 40\n"  # TCPv6, TCP right after the fixed header: kept
    "fc 2 16 1428 60000 48\n"  # TCPv6 behind an extension header: software GSO
    "fc 2 2 1448 9000 20\n"  # DODGY alone (no TCP type): software GSO
    "fc 2 1 1448 63460 20\n"  # host cap - HDRS (63488 - 28): kept on both ends
    "fc 2 1 1448 63461 20\n"  # host: one byte over, segmented (R1: silently dropped)
)
FC_EXPECT = [
    "FC gso=1 csum=1",
    "FC gso=0 csum=1",
    "FC gso=1 csum=1",
    "FC gso=0 csum=1",
    "FC gso=0 csum=1",
    "FC gso=0 csum=1",
    "FC gso=1 csum=1",
    "FC gso=1 csum=1",
    "FC gso=0 csum=1",
    "FC gso=0 csum=1",
    "FC gso=1 csum=1",
    "FC gso=1 csum=1",
]


def test_host_features_check_same_tso_admission_rule(bins: dict[str, Path]) -> None:
    out = _run(bins["host"], "feat", stdin=FC_CASES)
    # the host is L3 (no Ethernet header) and its TSO bound is one URB
    # superframe: usb_dbc_v5_tx_cap() - DBC_V5_HDRS_LEN = 63460, the same
    # bound usb_dbc_v5_start_xmit() enforces, so a forwarded 63461..65536-byte
    # GRO skb is segmented by the stack instead of dropped in start_xmit
    want = list(FC_EXPECT)
    want[2] = "FC gso=0 csum=1"  # L3 65522 > 63460
    want[-1] = "FC gso=0 csum=1"  # 63461
    assert out == want


def test_wiring_of_v5_paths_in_both_drivers() -> None:
    c = DBGNET_C.read_text(encoding="utf-8")
    assert ".ndo_features_check\t= dbc_net_features_check," in c
    enq = fx._extract_c_func(c, "dbc_net_tx_enqueue_skb")
    assert enq.index("dbc_net_v5_tx_agg_skb(") < enq.index(
        "spin_lock_irqsave(&p->tx_lock"
    )
    assert enq.index("if (p->tx_open && dbc_net_v5_tx_flush_locked(p)) {") < enq.index(
        "slot = &p->tx_slots[p->tx_prod & (p->tx_count - 1U)];"
    )
    # p0-integrity: non-GSO checksums finished before DMA, TSO keeps
    # its partial csum as F_GSO metadata, body CRC32C computed outside tx_lock
    assert enq.index("skb_csum_hwoffload_help(skb, 0)") < enq.index("dbc_net_v5_tx_agg_skb(")
    assert enq.index("v5_crc = dbc_net_v5_skb_body_crc(") < enq.index(
        "spin_lock_irqsave(&p->tx_lock"
    )
    assert "skb_checksum_help(" not in enq
    fl = fx._extract_c_func(c, "dbc_net_v5_tx_flush_locked")
    assert fl.index("if (p->tx_err_held)") < fl.index("dbc_net_emit_trb_chain(")
    assert fl.index("crc32c(~0U,") < fl.index("dbc_net_emit_trb_chain(")
    rxe = fx._extract_c_func(c, "dbc_net_complete_rx_event")
    assert "dbc_net_v5_rx_xfer(p, slot, actual,\n\t\t\t\t\t   actual < slot->buf_len, work," in rxe
    assert "netif_set_tso_max_size(ndev, DBC_NET_V5_MAX_L3);" in fx._extract_c_func(
        c, "xhci_dbc_net_probe"
    )
    poll = fx._extract_c_func(c, "dbc_net_napi_poll")
    assert poll.index("dbc_net_v5_tx_flush(p);") < poll.index(
        "napi_complete_done(napi, work);"
    )
    tmr = fx._extract_c_func(c, "dbc_net_poll_timer")
    assert "READ_ONCE(p->tx_open) && !READ_ONCE(p->tx_inflight)" in tmr
    stop = fx._extract_c_func(c, "dbc_net_stop")
    assert stop.index("dbc_net_v5_tx_discard_locked(p);") < stop.index(
        "dbc_net_quiesce_locked(p);"
    )
    assert "dbc_net_v5_tx_discard_locked(p);" in fx._extract_c_func(
        c, "dbc_net_drain_slots_locked"
    )
    assert "dbc_net_v5_tx_discard_locked(p);" in fx._extract_c_func(
        c, "dbc_net_latch_wire_mode"
    )
    retire = fx._extract_c_func(c, "dbc_net_retire_tx_slot")
    assert "(*done_pkts) += slot->nr_pkts;" in retire
    deliver = fx._extract_c_func(c, "dbc_net_deliver_frame")
    assert (
        "if (prog && !gso_type &&" in deliver
        and "dbc_net_v5_rx_set_gso(skb, v4_hdr);" in deliver
    )
    h = HOST_C.read_text(encoding="utf-8")
    assert (
        "if (priv->is_v5)\n\t\treturn usb_dbc_v5_start_xmit(skb, dev);"
        in fx._extract_c_func(h, "usb_dbc_start_xmit")
    )
    assert "if (prog && !(m && m->gso_type)) {" in fx._extract_c_func(
        h, "usb_dbc_deliver_l3"
    )
    assert "usb_dbc_deliver_l3(priv, pkt, plen, NULL);" in fx._extract_c_func(
        h, "usb_dbc_deliver_packet"
    )
    fc = fx._extract_c_func(h, "usb_dbc_features_check")
    assert "skb->len > usb_dbc_v5_tx_cap(priv) - DBC_V5_HDRS_LEN" in fc
    sub = fx._extract_c_func(h, "dbc_submit_tx_locked")
    assert sub.index("crc32c(~0U,") < sub.index("usb_submit_urb(")
    assert (
        h.count(".ndo_features_check = usb_dbc_features_check,") == 2
    )  # legacy + XDP ops
    napi = fx._extract_c_func(h, "usb_dbc_napi_poll")
    assert "usb_dbc_v5_rx_xfer(priv, slot, actual, xfer_end," in napi
    assert "if (!priv->is_v4 && !priv->is_v5 && priv->rx_carry_len > 0) {" in napi
    free_r = fx._extract_c_func(h, "usb_dbc_free_rings")
    assert free_r.index("page_pool_put_full_page(") < free_r.index("page_pool_destroy(")
    stop = fx._extract_c_func(h, "usb_dbc_stop")
    assert stop.index("napi_disable(&priv->napi);") < stop.index(
        "usb_dbc_free_rings(priv);"
    )
    probe = fx._extract_c_func(h, "usb_dbc_probe")
    assert "netif_set_tso_max_size(netdev, usb_dbc_v5_tx_cap(priv) - hdr_sz);" in probe
    assert 'strcmp(proto_mode, "v5") == 0' in probe


def test_ethtool_counters_appended_after_existing_indices() -> None:
    c = DBGNET_C.read_text(encoding="utf-8")
    body = c.split("static const char dbc_net_gstrings[][ETH_GSTRING_LEN] = {", 1)[
        1
    ].split("};", 1)[0]
    names = re.findall(r'"(\w+)"', body)
    pre = [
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
    p0 = ["tx_evt_short_residual", "rx_v4_flag_drops"]  # p0-integrity
    v5 = [
        "rx_superframes",
        "rx_subframes",
        "tx_superframes",
        "tx_subframes",
        "rx_page_pool_recycles",
        "rx_superframe_errors",
    ]
    r2 = ["rx_v5_crc_err", "rx_v5_seq_gaps", "rx_v5_short_trunc_drops"]
    # p4a counters are appended after every earlier index
    p4a = [
        "v5_crc_mode",
        "rx_v5_crc_mode_drops",
        "tx_td_bounce_pkts",
        "tx_td_align_copies",
        "tx_td_unaligned",
    ]
    hp4a = [
        "v5_crc_mode",
        "rx_v5_crc_mode_drops",
        "rx_page_pool_slow_allocs",
        "rx_page_pool_ring_full",
        "tx_spsc_handoffs",
        "tx_sg_superframes",
    ]
    # every pre-v5 index (tx-classify + xdp-transit + p0-integrity) unchanged, wire_mode at 4
    assert names == pre + p0 + v5 + r2 + p4a
    stats = fx._extract_c_func(c, "dbc_net_get_ethtool_stats")
    for i, expr in enumerate(
        (
            "p->tx_evt_intermediate",
            "p->tx_evt_stale",
            "p->tx_evt_unmatched",
            "p->ring_full_stops",
            "p->wire_mode",
            "READ_ONCE(p->xdp_pass)",
            "READ_ONCE(p->xdp_drop)",
            "READ_ONCE(p->xdp_redirect)",
            "p->xdp_xmit",
            "p->xdp_xmit_err",
            "p->tx_evt_short_residual",
            "READ_ONCE(p->rx_v4_flag_drops)",
            "READ_ONCE(p->rx_superframes)",
            "READ_ONCE(p->rx_subframes)",
            "p->tx_superframes",
            "p->tx_subframes",
            "dbc_net_rx_pp_recycles(p)",
            "READ_ONCE(p->rx_superframe_errors)",
            "READ_ONCE(p->rx_v5_crc_err)",
            "READ_ONCE(p->rx_v5_seq_gaps)",
            "READ_ONCE(p->rx_v5_short_trunc_drops)",
            "p->v5_crc_mode",
            "READ_ONCE(p->rx_v5_crc_mode_drops)",
            "p->tx_td_bounce_pkts",
            "p->tx_td_align_copies",
            "p->tx_td_unaligned",
        )
    ):
        assert f"data[{i}] = {expr};" in stats, i
    assert "stats.recycle_stats.cached + stats.recycle_stats.ring" in c
    h = HOST_C.read_text(encoding="utf-8")
    hb = h.split("static const char usb_dbc_stats[][ETH_GSTRING_LEN] = {", 1)[1].split(
        "};", 1
    )[0]
    hp0 = ["rx_short_trunc_drops", "rx_v4_flag_drops", "rx_v4_len_mismatch"]
    assert re.findall(r'"(\w+)"', hb) == pre[5:] + hp0 + ["wire_mode"] + v5 + r2 + hp4a
    hs = fx._extract_c_func(h, "usb_dbc_get_stats")
    assert (
        "data[4] = atomic64_read(&priv->xdp_xmit_err);" in hs
        and "data[7] = atomic64_read(&priv->rx_v4_len_mismatch);" in hs
        and "data[8] = priv->is_v5 ? 2U : priv->is_v4 ? 1U : 0U;" in hs
        and "data[15] = (u64)atomic64_read(&priv->rx_v5_crc_err);" in hs
        and "data[17] = (u64)atomic64_read(&priv->rx_v5_short_trunc_drops);" in hs
        and "data[18] = priv->v5_crc_mode;" in hs
        and "data[19] = (u64)atomic64_read(&priv->rx_v5_crc_mode_drops);" in hs
        and "data[20] = slow;" in hs
        and "data[21] = ring_full;" in hs
        and "data[22] = (u64)atomic64_read(&priv->tx_spsc_handoffs);" in hs
        and "data[23] = (u64)atomic64_read(&priv->tx_sg_superframes);" in hs
        and "data[24]" not in hs
    )
    assert h.count(".get_ethtool_stats = usb_dbc_get_stats,") == 1


# Section 8 (fleet-specific rollout scripts) replaced by tests/test_repo_integrity.py.
