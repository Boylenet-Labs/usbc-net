# SPDX-License-Identifier: GPL-2.0-only
"""Shared pure-C userspace harness helpers for xhci-dbgnet and usb_dbc_net tests."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
DBGNET_C = REPO_ROOT / "driver" / "target" / "xhci-dbgnet.c"
DBGNET_H = REPO_ROOT / "driver" / "target" / "xhci-dbgnet.h"
HOST_C = REPO_ROOT / "driver" / "host" / "usb_dbc_net.c"
GCC = shutil.which("gcc") or shutil.which("cc")


def _c_func(src: str, name: str) -> str:
    """Full definition of C function `name` (optional preceding `static ...` line)."""
    pat = re.compile(
        rf"(?m)^(?:static [^\n;{{}}]*\n)?(?:[A-Za-z_][^\n;{{}}]*[\s*])?{re.escape(name)}\([^;{{}}]*\)\s*\{{"
    )
    m = pat.search(src)
    assert m, f"function {name} not found"
    depth = 0
    for i in range(m.end() - 1, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[m.start() : i + 1] + "\n"
    raise AssertionError(f"unbalanced braces in {name}")



def _build_and_run(work: Path, source: str, *, standalone_hdr: bool) -> dict[str, str]:
    if not GCC:
        pytest.skip("no C compiler available for the userspace driver harness")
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
    if standalone_hdr:
        shutil.copy2(DBGNET_H, work / "xhci-dbgnet.h")
    (work / "harness.c").write_text(source, encoding="utf-8")
    exe = work / "harness"
    cmd = [
        GCC,
        "-std=gnu11",
        "-O0",
        "-Wall",
        "-Werror",
        "-Wno-unused-function",
        "-DXHCI_DBGNET_STANDALONE",
        f"-I{inc}",
        f"-I{work}",
        str(work / "harness.c"),
        "-o",
        str(exe),
    ]
    build = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert build.returncode == 0, f"harness build failed:\n{build.stderr}"
    run = subprocess.run(
        [str(exe)], capture_output=True, text=True, check=False, timeout=60
    )
    assert run.returncode == 0, run.stdout + run.stderr
    out: dict[str, str] = {}
    for line in run.stdout.splitlines():
        key, _, rest = line.partition(" ")
        assert key not in out, f"duplicate harness key {key!r}"
        out[key] = rest
    return out



SHIM = r"""
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <arpa/inet.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;
typedef uint32_t __le32; typedef uint64_t __le64; typedef uint16_t __be16; typedef uint32_t __be32;
typedef uint64_t dma_addr_t; typedef int64_t ktime_t; typedef unsigned int gfp_t;
#define __iomem
#define __rcu
#define __packed __attribute__((packed))
#define BIT(n) (1U << (n))
#define MAX_SKB_FRAGS 17U
#define XDP_PACKET_HEADROOM 256U
#define cpu_to_le32(x) ((u32)(x))
#define le32_to_cpu(x) ((u32)(x))
#define cpu_to_le64(x) ((u64)(x))
#define le64_to_cpu(x) ((u64)(x))
#define lower_32_bits(x) ((u32)((x) & 0xffffffffULL))
#define upper_32_bits(x) ((u32)((u64)(x) >> 32))
#define DIV_ROUND_UP(n, d) (((n) + (d) - 1) / (d))
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define min(a, b) ((a) < (b) ? (a) : (b))
#define max(a, b) ((a) > (b) ? (a) : (b))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define likely(x) (x)
#define unlikely(x) (x)
#define wmb() do { } while (0)
#define dma_wmb() do { } while (0)
typedef int spinlock_t;
#define spin_lock_irqsave(l, f) do { (void)(l); (f) = 0; } while (0)
#define spin_unlock_irqrestore(l, f) do { (void)(l); (void)(f); } while (0)
struct list_head { struct list_head *next, *prev; };
#define INIT_LIST_HEAD(l) do { (l)->next = (l); (l)->prev = (l); } while (0)
struct mutex { int x; };
struct delayed_work { int x; };
struct u64_stats_sync { int x; };
struct xdp_rxq_info { int x; };
struct napi_struct { int sched_count; };
struct hrtimer { int x; };
struct device { int x; };
struct net_device { char name[16]; };
struct sk_buff { int x; };
struct xdp_frame { int x; };
struct page; struct bpf_prog; struct page_pool;
"""



TX_HARNESS_PRE = r"""
#include "xhci-dbgnet.h"
#define TRB_SEGMENT_SIZE_BYTES_GUARD (TRBS_PER_SEGMENT * sizeof(union xhci_trb))
#define DMA_TO_DEVICE 1
static int g_warns, g_mod_work, g_unmaps, g_freed;
#define net_warn_ratelimited(...) (g_warns++)
#define netdev_dbg(...) do { } while (0)
#define u64_stats_update_begin(s) do { (void)(s); } while (0)
#define u64_stats_update_end(s) do { (void)(s); } while (0)
#define system_percpu_wq NULL
#define mod_delayed_work(wq, w, d) ((void)(wq), (void)(w), (void)(d), g_mod_work++)
static int g_unmap_pages, g_stops;
static void dma_unmap_single(struct device *d, dma_addr_t a, size_t l, int dir)
{ (void)d; (void)a; (void)l; (void)dir; g_unmaps++; }
static void dma_unmap_page(struct device *d, dma_addr_t a, size_t l, int dir)
{ (void)d; (void)a; (void)l; (void)dir; g_unmaps++; g_unmap_pages++; }
static void netif_stop_queue(struct net_device *n) { (void)n; g_stops++; }
static void xdp_return_frame(struct xdp_frame *f) { (void)f; g_freed++; }
static void napi_consume_skb(struct sk_buff *s, int b) { (void)s; (void)b; g_freed++; }
static void dev_kfree_skb_irq(struct sk_buff *s) { (void)s; g_freed++; }
static void dev_kfree_skb_any(struct sk_buff *s) { (void)s; g_freed++; }
static void netdev_completed_queue(struct net_device *n, unsigned int p, unsigned int b)
{ (void)n; (void)p; (void)b; }
static bool netif_queue_stopped(struct net_device *n) { (void)n; return false; }
static void netif_wake_queue(struct net_device *n) { (void)n; }
"""


def _extract_c_func(src: str, name: str) -> str:
    """Full definition of top-level C function `name` (signature .. closing brace)."""
    pat = re.compile(rf"^[A-Za-z_][\w \t\*]*?\b{re.escape(name)}\(", flags=re.M)
    for m in pat.finditer(src):
        sig_end = src.index(")", m.end())
        nxt = src[sig_end + 1 : sig_end + 3].lstrip(" \t")
        if nxt.startswith(";"):
            continue  # forward declaration
        end = src.index("\n}\n", m.start())
        return src[m.start() : end + 3]
    raise AssertionError(f"function {name} not found")


def _extract_struct(src: str, name: str) -> str:
    start = src.index(f"struct {name} {{\n")
    end = src.index("\n}", start)
    close = src.index(";\n", end)
    return src[start : close + 2]


def _struct_body(src: str, name: str) -> list[str]:
    body = _extract_struct(src, name)
    lines = []
    for ln in body.splitlines()[1:-1]:
        ln = re.sub(r"/\*.*?\*/", "", ln).strip()
        if ln:
            lines.append(re.sub(r"\s+", " ", ln))
    return lines


# --------------------------------------------------------------------------

COMMON_SHIM = r"""
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <arpa/inet.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;
typedef int64_t s64;
typedef uint32_t __le32; typedef uint64_t __le64; typedef uint16_t __be16; typedef uint32_t __be32;
typedef uint64_t dma_addr_t; typedef int64_t ktime_t;
typedef u32 __wsum; typedef u16 __sum16;
#define __iomem
#define __rcu
#define __packed __attribute__((packed))
#define BIT(n) (1U << (n))
#define U16_MAX 0xffffU
#define XDP_PACKET_HEADROOM 256U
#define NSEC_PER_USEC 1000ULL
#define ETH_HLEN 14U
#define ETH_ALEN 6
#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD
#define CSUM_MANGLED_0 ((__sum16)0xffff)
#define cpu_to_le32(x) ((u32)(x))
#define le32_to_cpu(x) ((u32)(x))
#define cpu_to_le64(x) ((u64)(x))
#define le64_to_cpu(x) ((u64)(x))
#define cpu_to_be16(x) htons(x)
#define cpu_to_be32(x) htonl(x)
#define be16_to_cpu(x) ntohs(x)
#define be32_to_cpu(x) ntohl(x)
#define min(a, b) ((a) < (b) ? (a) : (b))
#define min_t(t, a, b) ((t)(a) < (t)(b) ? (t)(a) : (t)(b))
#define clamp_t(t, v, lo, hi) ((t)(v) < (t)(lo) ? (t)(lo) : ((t)(v) > (t)(hi) ? (t)(hi) : (t)(v)))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define likely(x) (x)
#define unlikely(x) (x)
#define container_of(ptr, type, member) ((type *)((char *)(ptr) - offsetof(type, member)))
#define put_unaligned(v, p) do { __typeof__(*(p)) __v = (v); memcpy((p), &__v, sizeof(__v)); } while (0)
struct iphdr { u8 b[20]; };
struct ipv6hdr { u8 b[40]; };
/* x86 csum_partial(): native little-endian 16-bit one's-complement words */
static __wsum csum_partial(const void *buff, int len, __wsum sum)
{
	const u8 *p = buff; u64 s = sum; int i;
	for (i = 0; i + 1 < len; i += 2) s += (u32)p[i] | ((u32)p[i + 1] << 8);
	if (len & 1) s += p[len - 1];
	while (s >> 32) s = (s & 0xffffffffULL) + (s >> 32);
	return (__wsum)s;
}
static inline __sum16 csum_fold(__wsum csum)
{
	u32 s = csum; s = (s & 0xffff) + (s >> 16); s = (s & 0xffff) + (s >> 16);
	return (__sum16)~s;
}
static int hexval(int c) { return c <= '9' ? c - '0' : (c | 32) - 'a' + 10; }
static size_t unhex(const char *h, u8 *out) { size_t n = 0; while (h[0] && h[1] && h[0] != '\n') { out[n++] = (u8)(hexval(h[0]) << 4 | hexval(h[1])); h += 2; } return n; }
static void phex(const u8 *b, size_t n) { for (size_t i = 0; i < n; i++) printf("%02x", b[i]); }
"""


TARGET_SHIM = (
    COMMON_SHIM
    + r"""
typedef int spinlock_t;
struct list_head { struct list_head *next, *prev; };
struct mutex { int x; };
struct delayed_work { int x; };
struct u64_stats_sync { int x; };
struct xdp_rxq_info { int x; };
struct napi_struct { int sched_count; };
struct hrtimer { int x; };
struct device; struct net_device; struct page; struct sk_buff; struct xdp_frame; struct bpf_prog; struct page_pool;
#define MAX_SKB_FRAGS 17U
/* fake time / scheduler for dbc_net_mwait_event() */
static u64 fake_ns; static int clock_calls, relax_calls, event_after = -1, resched_after = -1, resched;
static void *watch_evt; static u32 watch_cycle;
static inline u64 local_clock(void) { clock_calls++; return fake_ns; }
static inline int need_resched(void) { return resched; }
static void cpu_relax(void);
"""
)


HOST_SHIM = (
    COMMON_SHIM
    + r"""
#define GFP_ATOMIC 0
#define URB_NO_TRANSFER_DMA_MAP 0x4U
#define URB_ZERO_PACKET 0x40U
#define CHECKSUM_NONE 0
#define CHECKSUM_PARTIAL 3
#define HRTIMER_MODE_REL 0
static inline u16 get_unaligned_be16(const void *p) { const u8 *b = p; return (u16)(b[0] << 8 | b[1]); }
#define SKB_DATA_ALIGN(x) (((x) + 63U) & ~63U)
#define XDP_XMIT_FLUSH (1U << 0)
#define XDP_XMIT_FLAGS_MASK XDP_XMIT_FLUSH
enum xdp_action { XDP_ABORTED = 0, XDP_DROP, XDP_PASS, XDP_TX, XDP_REDIRECT };
#define fallthrough __attribute__((__fallthrough__))
#define rcu_dereference(p) (p)
typedef int spinlock_t;
#define spin_lock_irqsave(l, f) do { (void)(l); (f) = 0; } while (0)
#define spin_unlock_irqrestore(l, f) do { (void)(l); (void)(f); } while (0)
typedef struct { long long counter; } atomic64_t;
#define atomic64_inc(a) ((a)->counter++)
#define atomic64_add(n, a) ((a)->counter += (n))
struct list_head { struct list_head *next, *prev; };
static inline void INIT_LIST_HEAD(struct list_head *l) { l->next = l; l->prev = l; }
static inline int list_empty(const struct list_head *l) { return l->next == l; }
static inline void list_add_tail(struct list_head *n, struct list_head *h) { n->prev = h->prev; n->next = h; h->prev->next = n; h->prev = n; }
static inline void list_del_init(struct list_head *e) { e->prev->next = e->next; e->next->prev = e->prev; INIT_LIST_HEAD(e); }
#define list_first_entry(h, type, member) container_of((h)->next, type, member)
struct usb_device { int x; }; struct usb_interface { int x; };
/* p4a: tx_sg / tx_spsc fields in the host structs */
#define ____cacheline_aligned_in_smp
struct scatterlist { int x; };
struct sg_table { struct scatterlist *sgl; unsigned int nents; unsigned int orig_nents; };
static inline u32 get_unaligned_be32(const void *p) { const u8 *b = p; return (u32)b[0] << 24 | (u32)b[1] << 16 | (u32)b[2] << 8 | b[3]; }
struct usb_anchor { int n; };
struct work_struct { int x; }; struct delayed_work { int x; };
struct napi_struct { int x; };
struct hrtimer { int armed; ktime_t last; };
struct xdp_rxq_info { int reg; };
#define ARPHRD_NONE 0xFFFE
#define IFF_POINTOPOINT 0x10U
#define IFF_NOARP 0x80U
#define IFF_MULTICAST 0x1000U
#define NETIF_F_SG (1ULL << 0)
#define NETIF_F_GSO (1ULL << 1)
#define NETIF_F_GRO (1ULL << 2)
#define HZ 1000
struct net_device {
	unsigned int mtu, max_mtu, min_mtu; int carrier;
	const void *netdev_ops, *ethtool_ops; unsigned short type, hard_header_len; unsigned int flags;
	unsigned char addr_len; unsigned long tx_queue_len; int watchdog_timeo; u64 features, hw_features;
};
static const int usb_dbc_netdev_ops, usb_dbc_ethtool_ops;
struct urb { int status; void *transfer_buffer; int transfer_buffer_length; unsigned int transfer_flags; dma_addr_t transfer_dma; void *context; struct scatterlist *sg; int num_sgs; unsigned int num_mapped_sgs; };
struct ethhdr { u8 h_dest[ETH_ALEN]; u8 h_source[ETH_ALEN]; __be16 h_proto; } __packed;
struct skb_shared_info { u8 b[320]; };
struct sk_buff { u8 *head; u8 *data; u8 *mac_header; u32 len; u32 hash; int ip_summed; u32 csum_start; u16 csum_offset; __be16 protocol; int frag; struct net_device *dev; };
struct xdp_frame { void *data; u32 len; int frags; };
struct xdp_buff { void *data, *data_end, *data_meta, *data_hard_start; u32 frame_sz; struct xdp_rxq_info *rxq; };
struct bpf_prog { u32 act; __be16 rewrite_proto; int runs; u8 seen[2048]; u32 seen_len; };

static unsigned int coalesce_us = 25;
static void *g_priv;
#define netdev_priv(d) (g_priv)
static long long g_bql_sent, g_bql_done; static int g_submit_rc, g_submits, g_returned, g_frag_alloc, g_frag_free, g_frag_fail;
static int g_redirect_rc, g_redirects, g_exceptions, g_kfree, g_gro;
static const char *cur = "?";
static struct net_device *g_napi_dev; /* napi->dev: napi_alloc_skb() sets skb->dev, napi_build_skb() does not */
static inline void netdev_sent_queue(struct net_device *d, unsigned int b) { (void)d; g_bql_sent += b; }
static inline void netdev_completed_queue(struct net_device *d, unsigned int p, unsigned int b) { (void)d; (void)p; g_bql_done += b; }
static inline int netif_carrier_ok(const struct net_device *d) { return d->carrier; }
static inline void netif_carrier_off(struct net_device *d) { d->carrier = 0; }
static inline unsigned int usb_sndbulkpipe(struct usb_device *u, u8 ep) { (void)u; return ep; }
static inline void usb_fill_bulk_urb(struct urb *u, struct usb_device *d, unsigned int pipe, void *b, int len, void (*cb)(struct urb *), void *ctx)
{ (void)d; (void)pipe; (void)cb; u->transfer_buffer = b; u->transfer_buffer_length = len; u->context = ctx; }
static inline void usb_anchor_urb(struct urb *u, struct usb_anchor *a) { (void)u; a->n++; }
static inline void usb_unanchor_urb(struct urb *u) { (void)u; }
static int usb_submit_urb(struct urb *u, int gfp)
{
	(void)gfp;
	if (g_submit_rc) return g_submit_rc;
	printf("%s.urb%d zlp=%d ", cur, g_submits++, !!(u->transfer_flags & URB_ZERO_PACKET));
	phex(u->transfer_buffer, (size_t)u->transfer_buffer_length); printf("\n");
	return 0;
}
static inline ktime_t ns_to_ktime(u64 ns) { return (ktime_t)ns; }
static inline void hrtimer_start(struct hrtimer *t, ktime_t k, int m) { (void)m; t->armed++; t->last = k; }
static inline void xdp_return_frame(struct xdp_frame *f) { (void)f; g_returned++; }
static inline bool xdp_frame_has_frags(const struct xdp_frame *f) { return f->frags; }
static inline void *napi_alloc_frag(unsigned int sz) { if (g_frag_fail) return NULL; g_frag_alloc++; return calloc(1, sz); }
static inline void skb_free_frag(void *p) { g_frag_free++; free(p); }
static inline void xdp_init_buff(struct xdp_buff *x, u32 sz, struct xdp_rxq_info *rxq) { x->frame_sz = sz; x->rxq = rxq; }
static inline void xdp_prepare_buff(struct xdp_buff *x, unsigned char *hs, int hr, int len, bool mv)
{ x->data_hard_start = hs; x->data = hs + hr; x->data_end = (u8 *)x->data + len; x->data_meta = mv ? x->data : (u8 *)x->data + 1; }
static u32 bpf_prog_run_xdp(struct bpf_prog *p, struct xdp_buff *x)
{
	struct ethhdr *e = x->data;
	p->runs++;
	p->seen_len = (u32)((u8 *)x->data_end - (u8 *)x->data);
	memcpy(p->seen, x->data, p->seen_len < sizeof(p->seen) ? p->seen_len : sizeof(p->seen));
	if (p->rewrite_proto) e->h_proto = p->rewrite_proto;
	return p->act;
}
static inline int xdp_do_redirect(struct net_device *d, struct xdp_buff *x, struct bpf_prog *p)
{ (void)d; (void)p; if (g_redirect_rc) return g_redirect_rc; g_redirects++; free(x->data_hard_start); return 0; }
static inline void bpf_warn_invalid_xdp_action(struct net_device *d, struct bpf_prog *p, u32 a) { (void)d; (void)p; (void)a; }
static inline void trace_xdp_exception(struct net_device *d, struct bpf_prog *p, u32 a) { (void)d; (void)p; (void)a; g_exceptions++; }
static inline struct sk_buff *napi_build_skb(void *data, unsigned int sz)
{ (void)sz; struct sk_buff *s = calloc(1, sizeof(*s)); s->head = data; s->data = data; s->frag = 1; return s; }
static inline struct sk_buff *napi_alloc_skb(struct napi_struct *n, unsigned int len)
{ (void)n; struct sk_buff *s = calloc(1, sizeof(*s)); s->head = calloc(1, 64 + len); s->data = s->head + 64; s->dev = g_napi_dev; return s; }
static inline void skb_reserve(struct sk_buff *s, int n) { s->data += n; }
static inline void *skb_put(struct sk_buff *s, unsigned int n) { void *p = s->data + s->len; s->len += n; return p; }
static inline void *skb_put_data(struct sk_buff *s, const void *d, unsigned int n) { void *p = skb_put(s, n); memcpy(p, d, n); return p; }
static inline void *skb_pull(struct sk_buff *s, unsigned int n) { s->data += n; s->len -= n; return s->data; }
static inline void skb_reset_mac_header(struct sk_buff *s) { s->mac_header = s->data; }
static inline unsigned int skb_headroom(const struct sk_buff *s) { return (unsigned int)(s->data - s->head); }
/* 7.0 net/core/skbuff.c skb_partial_csum_set() semantics */
static bool skb_partial_csum_set(struct sk_buff *s, u16 start, u16 off)
{
	u32 csum_end = (u32)start + (u32)off + sizeof(__sum16);
	u32 csum_start = skb_headroom(s) + (u32)start;
	if (csum_start >= U16_MAX || csum_end > s->len) return false;
	s->ip_summed = CHECKSUM_PARTIAL; s->csum_start = csum_start; s->csum_offset = off;
	return true;
}
static void skb_free(struct sk_buff *s) { if (s->frag) free(s->head); else free(s->head); free(s); }
static inline void kfree_skb(struct sk_buff *s) { g_kfree++; skb_free(s); }
/*
 * 7.0 net/core/gro.c gro_list_prepare() for one held packet p, reduced to the
 * terms that are live on this port (vlan_all / metadata / slow_gro are 0):
 * maclen = skb->dev->hard_header_len; ETH_HLEN -> compare_ether_header(),
 * otherwise memcmp(maclen) over skb_mac_header(), which here is the IP header.
 */
static int g_gro_mode; static struct sk_buff *g_gro_held;
static unsigned long compare_ether_header(const void *a, const void *b)
{
	const u8 *x = a, *y = b; unsigned long d = 0;
	for (int i = 0; i < 14; i++) d |= (unsigned long)(x[i] ^ y[i]);
	return d;
}
static int gro_same_flow(const struct sk_buff *p, const struct sk_buff *skb)
{
	unsigned int maclen = skb->dev->hard_header_len;
	unsigned long diffs;
	if (skb->hash != p->hash) return 0;
	diffs = (unsigned long)p->dev ^ (unsigned long)skb->dev;
	if (maclen == ETH_HLEN)
		diffs |= compare_ether_header(p->mac_header, skb->mac_header);
	else if (!diffs)
		diffs = (unsigned long)memcmp(p->mac_header, skb->mac_header, maclen);
	return !diffs;
}
static void skb_free(struct sk_buff *s);
static void netif_rx(struct sk_buff *s) { skb_free(s); }
static void napi_gro_receive(struct napi_struct *n, struct sk_buff *s)
{
	(void)n;
	if (g_gro_mode) {
		if (!s->dev || s->mac_header != s->data) { printf("%s.gro bad-skb\n", cur); exit(3); }
		if (g_gro_held) {
			printf("%s.gro same_flow=%d maclen=%u\n", cur, gro_same_flow(g_gro_held, s), s->dev->hard_header_len);
			skb_free(g_gro_held);
		}
		g_gro_held = s;
		return;
	}
	printf("%s.rx%d dev=%d proto=%04x summed=%d cs=%d co=%u ", cur, g_gro++, s->dev == g_napi_dev && s->dev != NULL, ntohs(s->protocol), s->ip_summed,
	       s->ip_summed == CHECKSUM_PARTIAL ? (int)(s->csum_start - skb_headroom(s)) : -1, s->csum_offset);
	phex(s->data, s->len); printf("\n");
	skb_free(s);
}
static void usb_dbc_tx_complete(struct urb *urb) { (void)urb; }
"""
)


HOST_FUNCS = (
    "dbc_hdr_len",
    "dbc_write_hdr",
    "dbc_v4_hdr_check",
    "dbc_v4_ip_len_ok",
    "dbc_xdp_frame_l3",
    "dbc_submit_tx_locked",
    "usb_dbc_tx_reserve_locked",
    "usb_dbc_tx_commit_locked",
    "usb_dbc_xdp_stage_locked",
    "usb_dbc_xdp_flush_locked",
    "usb_dbc_xdp_xmit",
    "usb_dbc_xdp_truesize",
    "usb_dbc_xdp_len_ok",
    "usb_dbc_rx_deliver_skb",
    "usb_dbc_rx_xdp",
    "usb_dbc_deliver_l3",
    "usb_dbc_deliver_packet",
    "usb_dbc_parse_span",
    "usb_dbc_rx_resync",
    "usb_dbc_process_rx_bytes",
    "usb_dbc_rx_v4_deliver",
    "usb_dbc_rx_v4_xfer",
    "usb_dbc_net_setup",
)


def _host_defines(src: str) -> str:
    keep: list[str] = []
    cont = False
    for ln in src.splitlines():
        if cont or re.match(r"#define (DBC_|USB_DBC_)", ln):
            keep.append(ln)
            cont = ln.endswith("\\")
    return "\n".join(keep) + "\n"


# v5-only helpers that shared v3/v4 paths dispatch to (priv->is_v5): this
# harness drives v3/v4 only, so reaching any of them traps (proves no v3/v4
# frame or URB ever enters v5 code). tests/test_usbc_phase3_v5_superframe_gso.py
# compiles the real ones.
HOST_V5_TRAPS = r"""
static u32 crc32c(u32 c, const void *p, size_t l) { __builtin_trap(); }
static void dbc_v5_put_sf_hdr(u8 *d, u16 n, u32 t, u16 s, u32 c, u8 m) { __builtin_trap(); }
static int dbc_v5_hdr_crc(const u8 *b, u32 t, u16 n, u32 *c) { __builtin_trap(); }
/* p4a tx_spsc is never latched in the v3/v4 harness: reaching it traps */
static void usb_dbc_tx_reap_locked(struct usb_dbc_net *p) { if (p->tx_spsc_on) __builtin_trap(); }
static void usb_dbc_tx_spsc_recheck_locked(struct usb_dbc_net *p) { if (p->tx_spsc_on) __builtin_trap(); }
static u8 *usb_dbc_v5_tx_reserve_locked(struct usb_dbc_net *p, u32 l) { __builtin_trap(); }
static void usb_dbc_v5_tx_commit_locked(struct usb_dbc_net *p, u8 *s, u32 l, u8 f,
					u8 gt, u16 gs, u16 cs, u16 co) { __builtin_trap(); }
static void usb_dbc_v5_rx_set_gso(struct sk_buff *skb, const struct dbc_rx_meta *m) { __builtin_trap(); }
static void usb_dbc_v5_rx_xfer(struct usb_dbc_net *p, struct dbc_urb_slot *s, u32 a,
			       bool x, int *w) { __builtin_trap(); }
"""



def _cc(work: Path, name: str, text: str, *extra: str) -> Path:
    c = work / f"{name}.c"
    c.write_text(text, encoding="utf-8")
    exe = work / name
    build = subprocess.run(
        [GCC, "-std=gnu11", "-O0", "-Wall", "-Werror", "-Wno-unused-function", *extra, str(c), "-o", str(exe)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert build.returncode == 0, f"{name} build failed:\n{build.stderr}"
    return exe



def _run(exe: Path, *args: str, stdin: str = "") -> str:
    r = subprocess.run([str(exe), *args], input=stdin, capture_output=True, text=True, check=False, timeout=60)
    assert r.returncode == 0, r.stderr
    return r.stdout


def _kv(out: str, key: str) -> str:
    for ln in out.splitlines():
        k, _, rest = ln.partition(" ")
        if k == key:
            return rest
    raise AssertionError(f"{key} missing in:\n{out}")



def partial_csum_sites_gso_only(src: str) -> int:
    """v5-r2: CHECKSUM_PARTIAL is only ever rebuilt for a v5 TSO subframe.

    Every skb_partial_csum_set() call must sit directly inside an
    `if (... gso_type) {` block (a v5 F_GSO subframe whose whole superframe
    passed its CRC32C); v3/v4 records and non-GSO v5 subframes never reach
    one. Returns the number of guarded sites.
    """
    n = 0
    for m in re.finditer(r"skb_partial_csum_set\(", src):
        lines = src[: m.start()].splitlines()
        assert re.fullmatch(r"\tif \((m && m->|m->)?gso_type\) \{", lines[-2]), lines[-2]
        assert lines[-1].strip() == "if (unlikely(!", lines[-1]
        n += 1
    return n


FIXED_FUNCS = (
    "dbc_net_clear_tx_slot_meta",
    "dbc_net_retire_tx_slot",
    "dbc_net_classify_unmatched_tx",
    "dbc_net_complete_tx_event",
)
HELPER_FUNCS = (
    "dbc_net_trb_dma",
    "dbc_net_trb_to_noop",
    "dbc_net_num_trbs_free",
    "dbc_net_inc_enq",
    "dbc_net_inc_deq",
    "dbc_net_count_64k_trbs",
    "dbc_net_trbs_before_link",
    "dbc_net_needs_zlp",
    "dbc_net_emit_trb_chain",
    "dbc_net_unmap_tx_slot",
    "dbc_net_tx_slot_matches",
    "dbc_net_tx_slot_trb_len",
    "dbc_net_hw_deq_past_trb",
)



BURST_MAIN = r"""
#define NSEGS 4
#define NSLOTS 256
static const u64 seg_dma[NSEGS] = { 0xf81d4000ULL, 0xf97d3000ULL, 0xfdfdc000ULL, 0xfe147000ULL };
static struct xhci_segment segs[NSEGS];
static struct xhci_ring ring;
static struct xhci_dbc dbc;
static struct xhci_container_ctx ctx;
static u8 ctx_bytes[3 * DBC_CONTEXT_SIZE];
static struct xhci_dbc_net p;
static struct net_device ndev = { .name = "sl1" };
static struct dbc_net_tx_slot tx_slots[NSLOTS];
static struct sk_buff skb;

static struct xhci_segment *hw_seg;
static unsigned int hw_idx, hw_toggles;
static u32 hw_cycle;
struct evt { dma_addr_t dma; u32 comp; };
static struct evt evq[1U << 16];
static unsigned int evq_n, inj_inter, inj_dup;
static u32 rng;

static u32 xr(void)
{
	rng ^= rng << 13;
	rng ^= rng >> 17;
	rng ^= rng << 5;
	return rng;
}

static void reset(void)
{
	for (int s = 0; s < NSEGS; s++) {
		if (!segs[s].trbs)
			segs[s].trbs = aligned_alloc(4096, TRB_SEGMENT_SIZE);
		memset(segs[s].trbs, 0, TRB_SEGMENT_SIZE);
		segs[s].num = s;
		segs[s].dma = seg_dma[s];
		segs[s].next = &segs[(s + 1) % NSEGS];
		union xhci_trb *lk = &segs[s].trbs[TRBS_PER_SEGMENT - 1U];
		lk->link.segment_ptr = seg_dma[(s + 1) % NSEGS];
		lk->link.control = TRB_TYPE(TRB_LINK) | (s == NSEGS - 1 ? LINK_TOGGLE : 0);
	}
	memset(&ring, 0, sizeof(ring));
	ring.first_seg = &segs[0];
	ring.last_seg = &segs[NSEGS - 1];
	ring.num_segs = NSEGS;
	ring.cycle_state = 1;
	ring.enq_seg = ring.deq_seg = &segs[0];
	ring.enqueue = ring.dequeue = &segs[0].trbs[0];
	memset(&dbc, 0, sizeof(dbc));
	memset(ctx_bytes, 0, sizeof(ctx_bytes));
	ctx.bytes = ctx_bytes;
	dbc.ctx = &ctx;
	dbc.ring_out = &ring;
	memset(&p, 0, sizeof(p));
	memset(tx_slots, 0, sizeof(tx_slots));
	p.ndev = &ndev;
	p.dbc = &dbc;
	p.tx_slots = tx_slots;
	p.tx_count = NSLOTS;
	p.carrier_up = true;
	hw_seg = &segs[0];
	hw_idx = 0;
	hw_cycle = 1;
	hw_toggles = 0;
	evq_n = inj_inter = inj_dup = 0;
	g_warns = g_mod_work = g_unmaps = g_freed = 0;
	g_unmap_pages = g_stops = 0;
	rng = 0x2545f491U;
}

/* kind 0: TCP GSO segment, zero-copy (wire hdr + headers, 2 page frags);
 * 1: copy-path 16388 B frame; 2: 2048 B ZLP frame; 3: 56 B ACK. Mirrors
 * dbc_net_tx_enqueue_skb(): SG TDs that would cross a Link TRB go copy. */
static int queue_td(unsigned int kind)
{
	struct dbc_net_tx_slot *slot;
	u32 total;

	if (p.tx_inflight >= p.tx_count - 1U)
		return -1;
	slot = &tx_slots[p.tx_prod & (p.tx_count - 1U)];
	dbc_net_clear_tx_slot_meta(slot);
	slot->coherent_dma = 0xe0000000ULL + (u64)(p.tx_prod & (NSLOTS - 1U)) * 0x10000ULL;
	if (kind == 0 && dbc_net_trbs_before_link(&ring) < 3U)
		kind = 1;
	switch (kind) {
	case 0:
		slot->dma[0] = 0x20000040ULL + (u64)(p.tx_prod & 15U) * 0x1000ULL;
		slot->len[0] = 56;
		slot->dma[1] = 0x30000000ULL + (u64)(p.tx_prod & 3U) * 0x4000ULL;
		slot->len[1] = 8192;
		slot->dma[2] = 0x40000000ULL + (u64)(p.tx_prod & 3U) * 0x4000ULL;
		slot->len[2] = 8140;
		slot->nr_maps = 3;
		/* as dbc_net_tx_enqueue_skb(): linear head + 2 frag page maps */
		slot->map_kind[0] = DBC_NET_MAP_SINGLE;
		slot->map_kind[1] = DBC_NET_MAP_PAGE;
		slot->map_kind[2] = DBC_NET_MAP_PAGE;
		total = 16388;
		break;
	case 1:
		total = 16388;
		break;
	case 2:
		total = 2048;
		break;
	default:
		total = 56;
		break;
	}
	if (kind != 0) {
		slot->dma[0] = slot->coherent_dma;
		slot->len[0] = total;
		slot->nr_maps = 1;
	}
	if (dbc_net_emit_trb_chain(&ring, slot)) {
		dbc_net_clear_tx_slot_meta(slot);
		return -1;
	}
	slot->skb = &skb;
	slot->payload_bytes = total - 4U;
	slot->total_bytes = total;
	slot->active = true;
	p.tx_prod++;
	p.tx_inflight++;
	return 0;
}

static void push(dma_addr_t dma, u32 comp)
{
	evq[evq_n].dma = dma;
	evq[evq_n].comp = comp;
	evq_n++;
}

/* xHC stand-in: executes owned TRBs strictly by cycle bit, follows Link TRBs
 * (toggling on LINK_TOGGLE), posts SUCCESS for IOC TRBs. one_in > 0 adds the
 * surplus completions seen live: on a non-IOC TRB of the running TD, and a
 * repeat of an IOC completion. */
static unsigned int hw_run(unsigned int max_trbs, unsigned int one_in)
{
	unsigned int done = 0;

	while (done < max_trbs) {
		union xhci_trb *t = &hw_seg->trbs[hw_idx];
		u32 ctrl = t->generic.field[3];
		dma_addr_t dma;

		if ((ctrl & TRB_CYCLE) != hw_cycle)
			break;
		if (TRB_FIELD_TO_TYPE(ctrl) == TRB_LINK) {
			if (ctrl & LINK_TOGGLE) {
				hw_cycle ^= 1U;
				hw_toggles++;
			}
			hw_seg = hw_seg->next;
			hw_idx = 0;
			continue;
		}
		dma = hw_seg->dma + (u64)hw_idx * 16U;
		if (ctrl & TRB_IOC) {
			push(dma, COMP_SUCCESS);
			if (one_in && xr() % one_in == 0) {
				push(dma, COMP_SUCCESS);
				inj_dup++;
			}
		} else if (one_in && xr() % one_in == 0) {
			push(dma, COMP_SUCCESS);
			inj_inter++;
		}
		hw_idx++;
		done++;
	}
	return done;
}

static void napi_run(void)
{
	for (unsigned int i = 0; i < evq_n; i++)
		dbc_net_complete_tx_event(&p, evq[i].dma, evq[i].comp, 0, 64);
	evq_n = 0;
}

static void burst(const char *name, unsigned int total, unsigned int one_in)
{
	unsigned int queued = 0, maxdepth = 0, guard = 0;

	reset();
	while (queued < total) {
		unsigned int n = 1U + xr() % 48U;

		for (unsigned int b = 0; b < n && queued < total; b++) {
			unsigned int r = xr() % 48U;
			unsigned int kind = r < 3 ? 2 : (r < 9 ? 3 : (r < 21 ? 1 : 0));

			if (queue_td(kind))
				break;
			queued++;
		}
		if (p.tx_inflight > maxdepth)
			maxdepth = p.tx_inflight;
		hw_run(1U + xr() % 96U, one_in);
		napi_run();
	}
	while (p.tx_inflight && guard++ < 100000) {
		hw_run(4096, one_in);
		napi_run();
	}
	printf("%s queued=%u pkts=%llu inflight=%u errs=%llu warns=%d inter=%llu stale=%llu "
	       "unmatched=%llu inj_inter=%u inj_dup=%u deq_eq_enq=%d toggles_ge4=%d depth_ge128=%d\n",
	       name, queued, (unsigned long long)p.tx_packets, p.tx_inflight,
	       (unsigned long long)p.tx_errors, g_warns,
	       (unsigned long long)p.tx_evt_intermediate, (unsigned long long)p.tx_evt_stale,
	       (unsigned long long)p.tx_evt_unmatched, inj_inter, inj_dup,
	       ring.dequeue == ring.enqueue && ring.deq_seg == ring.enq_seg,
	       hw_toggles >= 4, maxdepth >= 128);
}

static void state(const char *name)
{
	printf("%s inflight=%u pkts=%llu errs=%llu warns=%d inter=%llu stale=%llu unmatched=%llu\n",
	       name, p.tx_inflight, (unsigned long long)p.tx_packets,
	       (unsigned long long)p.tx_errors, g_warns,
	       (unsigned long long)p.tx_evt_intermediate, (unsigned long long)p.tx_evt_stale,
	       (unsigned long long)p.tx_evt_unmatched);
}

static void complete_all(void)
{
	hw_run(1U << 20, 0);
	napi_run();
}

int main(void)
{
	struct dbc_net_tx_slot *s;
	dma_addr_t first_ioc;

	burst("clean", 20000, 0);
	burst("surplus", 20000, 40);

	/* Never-written ring TRB: genuinely unknown, must still warn */
	reset();
	queue_td(0);
	queue_td(1);
	dbc_net_complete_tx_event(&p, segs[2].dma + 200U * 16U, COMP_SUCCESS, 0, 64);
	state("bogus");

	/* Non-terminal TRB of a NON-head TD behind 2 uncompleted TDs: the xHC
	 * runs TDs in order, so this is an ordering anomaly - warn, retire nothing */
	reset();
	queue_td(0);
	queue_td(0);
	s = queue_td(0) ? NULL : &tx_slots[2];
	dbc_net_complete_tx_event(&p, s->first_dma, COMP_SUCCESS, 0, 64);
	state("inter_nonhead");

	/* Same, on the HEAD TD: the benign surplus case, counted, nothing retired */
	reset();
	queue_td(0);
	queue_td(0);
	queue_td(0);
	dbc_net_complete_tx_event(&p, tx_slots[0].first_dma, COMP_SUCCESS, 0, 64);
	state("inter_head");

	/* Only spurious-stalled TDs ahead: the controller restarts on them, so a
	 * later TD's non-terminal completion is still benign */
	reset();
	queue_td(0);
	queue_td(0);
	queue_td(0);
	tx_slots[0].stalled_spurious = true;
	tx_slots[1].stalled_spurious = true;
	dbc_net_complete_tx_event(&p, tx_slots[2].first_dma, COMP_SUCCESS, 0, 64);
	state("inter_after_stalls");

	/* One uncompleted, non-stalled TD between a stalled head and the match */
	reset();
	queue_td(0);
	queue_td(0);
	queue_td(0);
	tx_slots[0].stalled_spurious = true;
	dbc_net_complete_tx_event(&p, tx_slots[2].first_dma, COMP_SUCCESS, 0, 64);
	state("inter_behind_pending");

	/* History is bounded: a repeat for a TD retired 19 TDs ago is unknown */
	reset();
	for (int i = 0; i < 20; i++)
		queue_td(1);
	first_ioc = tx_slots[0].last_dma;
	complete_all();
	dbc_net_complete_tx_event(&p, tx_slots[18].trbs[0] ?
				  dbc_net_trb_dma(tx_slots[18].segs[0], tx_slots[18].trbs[0]) : 0,
				  COMP_SUCCESS, 0, 64);
	state("dup_recent");
	dbc_net_complete_tx_event(&p, first_ioc, COMP_SUCCESS, 0, 64);
	state("dup_old");

	/* An error completion on an unknown TRB is never classified away */
	reset();
	queue_td(1);
	dbc_net_complete_tx_event(&p, segs[3].dma + 100U * 16U, COMP_TRB_ERROR, 0, 64);
	state("err_unknown");
	return 0;
}
"""

