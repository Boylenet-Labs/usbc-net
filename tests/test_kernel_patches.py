# SPDX-License-Identifier: GPL-2.0-only
"""boylenet6 kernel patch tests (tx_sf_seq fix, dbc_max_burst, v5_crc_mode, batching).

Compiles and executes the real C logic from:
  - driver/target/xhci-dbgnet.{c,h}
  - driver/target/patches/0004-xhci-dbc-boylenet6-max-burst-param.patch
    applied on top of 0001 + 0002 onto upstream/linux-7.0.0-48/drivers/usb/host/xhci-dbgcap.{c,h}
  - driver/target/check-v6-build.sh
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
KERNEL_DIR = REPO_ROOT / "driver" / "target"
SRC_DIR = KERNEL_DIR
PATCH_DIR = KERNEL_DIR / "patches"
UPSTREAM_DIR = KERNEL_DIR / "upstream" / "linux-7.0.0-48"
DBGNET_C = SRC_DIR / "xhci-dbgnet.c"
DBGNET_H = SRC_DIR / "xhci-dbgnet.h"
HOST_C = REPO_ROOT / "driver" / "host" / "usb_dbc_net.c"
SYNC_SCRIPT = KERNEL_DIR / "scripts" / "sync-dbgnet-patch.py"
BUILD_SCRIPT = KERNEL_DIR / "scripts" / "build-linux-image-usbc.sh"
CHECK_SCRIPT = REPO_ROOT / "scripts" / "check-v6-build.sh"

PATCH_1 = PATCH_DIR / "0001-xhci-dbc-fix-dequeue-pointer-and-multi-segment-rings.patch"
PATCH_2 = PATCH_DIR / "0002-xhci-dbc-wire-xhci-dbgnet-and-dbc-mode-sysfs.patch"
PATCH_3 = PATCH_DIR / "0003-mptcp-export-sched-ops-and-add-usbc-blest.patch"
PATCH_4 = PATCH_DIR / "0004-xhci-dbc-boylenet6-max-burst-param.patch"

COMMON_SHIM = r"""
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stddef.h>
#include <limits.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint16_t __be16;
typedef uint32_t __be32;
typedef uint32_t __le32;
typedef uint64_t __le64;
typedef uint64_t dma_addr_t;

#define __packed __attribute__((packed))
#define __rcu
#define __iomem
typedef unsigned int gfp_t;
struct page;
struct page_pool;
#define BIT(n) (1U << (n))
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define likely(x) (x)
#define unlikely(x) (x)
#define min_t(t, a, b) ((t)(a) < (t)(b) ? (t)(a) : (t)(b))
#define cpu_to_be16(x) __builtin_bswap16((u16)(x))
#define cpu_to_be32(x) __builtin_bswap32((u32)(x))
#define be16_to_cpu(x) __builtin_bswap16((u16)(x))
#define be32_to_cpu(x) __builtin_bswap32((u32)(x))
#define cpu_to_le32(x) ((__le32)(x))
#define le32_to_cpu(x) ((u32)(x))
#define le64_to_cpu(x) ((u64)(x))
#define container_of(ptr, t, m) ((t *)((char *)(ptr) - offsetof(t, m)))

struct kernel_param { void *arg; };
struct mutex { int unused; };
typedef struct { int unused; } spinlock_t;
struct work_struct { int unused; };
struct delayed_work { int unused; };
struct list_head { struct list_head *next, *prev; };
struct hrtimer { int unused; };
struct napi_struct { int unused; };
struct xdp_rxq_info { int unused; };
struct u64_stats_sync { int unused; };
struct net_device { u32 mtu; char name[16]; };
struct device { int unused; };
struct skb_frag { u32 size; u32 off; };
typedef struct skb_frag skb_frag_t;
struct skb_shared_info { u8 nr_frags; unsigned int gso_type; unsigned short gso_size; skb_frag_t frags[17]; };
struct sk_buff {
    u8 *head;
    u8 *data;
    u32 len;
    u32 data_len;
    u8 ip_summed;
    u16 csum_offset;
    struct skb_shared_info shinfo;
    int headroom;
    bool header_cloned;
    bool has_frag_list;
    bool is_gso;
};
struct xdp_frame { int unused; };
struct bpf_prog { int unused; };

#define ETH_HLEN 14U
#define MAX_SKB_FRAGS 17U
#define XDP_PACKET_HEADROOM 256U
#define CHECKSUM_PARTIAL 3
#define U16_MAX 65535U
#define NETIF_F_TSO 1U
#define NETIF_F_TSO6 2U
#define NETIF_F_TSO_ECN 4U
#define NETIF_F_TSO_MANGLEID 8U
#define NETIF_F_GSO_ROBUST 16U
#define GFP_KERNEL 0
#define DMA_TO_DEVICE 1
#define EBADMSG 74

static inline int sysfs_streq(const char *s1, const char *s2)
{
    while (*s1 && *s1 == *s2) {
        s1++;
        s2++;
    }
    if (*s1 == *s2)
        return 1;
    if (*s1 == '\n' && !s1[1] && !*s2)
        return 1;
    if (*s2 == '\n' && !s2[1] && !*s1)
        return 1;
    return 0;
}

static inline int kstrtouint(const char *s, unsigned int base, unsigned int *res)
{
    char *end = NULL;
    unsigned long long val;
    if (!s || !*s)
        return -EINVAL;
    while (*s == ' ' || *s == '\t')
        s++;
    if (*s == '-' || *s == '+' || !*s)
        return -EINVAL;
    errno = 0;
    val = strtoull(s, &end, (int)base);
    if (errno == ERANGE || val > UINT_MAX)
        return -ERANGE;
    if (end == s)
        return -EINVAL;
    if (*end == '\n')
        end++;
    if (*end != '\0')
        return -EINVAL;
    *res = (unsigned int)val;
    return 0;
}

static inline int sysfs_emit(char *buf, const char *fmt, const char *val)
{
    return snprintf(buf, 64, fmt, val);
}

static inline u32 crc32c(u32 seed, const void *buf, size_t len)
{
    const u8 *p = (const u8 *)buf;
    u32 c = seed;
    for (size_t i = 0; i < len; i++) {
        c ^= p[i];
        for (int b = 0; b < 8; b++)
            c = (c >> 1) ^ (0x82F63B78U & (-(c & 1U)));
    }
    return c;
}
"""


def _extract_c_func(text: str, name: str) -> str:
    """Extract a top-level C function definition by name (ignoring comments)."""
    pat = re.compile(
        rf"^(?:static\s+(?:inline\s+)?|const\s+)?[A-Za-z_][\w \t\*]*?\b{re.escape(name)}\s*\(",
        re.M,
    )
    match = pat.search(text)
    assert match is not None, f"function {name!r} not found"
    start = match.start()
    brace = text.find("{", match.end())
    assert brace != -1, f"opening brace for {name!r} not found"
    depth = 0
    in_str: str | None = None
    i = brace
    while i < len(text):
        ch = text[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
        elif ch in ('"', "'"):
            in_str = ch
        elif ch == "/" and i + 1 < len(text) and text[i + 1] == "/":
            nl = text.find("\n", i)
            i = len(text) if nl == -1 else nl + 1
            continue
        elif ch == "/" and i + 1 < len(text) and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            assert end != -1
            i = end + 2
            continue
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start : i + 1] + "\n"
        i += 1
    raise AssertionError(f"unclosed braces for {name!r}")


def _compile_and_run(
    tmp_path: Path, name: str, code: str, *, include_dbgnet_h: bool = False
) -> str:
    gcc = shutil.which("gcc")
    if not gcc:
        pytest.skip("COULD-NOT-LOOK: gcc not available")
    c_file = tmp_path / f"{name}.c"
    exe = tmp_path / name
    if include_dbgnet_h:
        shutil.copy2(DBGNET_H, tmp_path / "xhci-dbgnet.h")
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
            hdr = tmp_path / rel
            hdr.parent.mkdir(parents=True, exist_ok=True)
            hdr.write_text("/* stub */\n", encoding="utf-8")
    c_file.write_text(code, encoding="utf-8")
    proc = subprocess.run(
        [gcc, "-O1", "-Wall", "-Werror", "-I", str(tmp_path), str(c_file), "-o", str(exe)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"gcc failed for {name}:\n{proc.stderr}\n{proc.stdout}"
    run = subprocess.run([str(exe)], capture_output=True, text=True, check=False)
    assert run.returncode == 0, f"{name} exited {run.returncode}:\n{run.stderr}\n{run.stdout}"
    return run.stdout


def _apply_patches_to_scratch(tmp_path: Path, patches: list[Path]) -> Path:
    tree = tmp_path / "upstream_tree"
    dbgcap_rel = ("drivers/usb/host/xhci-dbgcap.c", "drivers/usb/host/xhci-dbgcap.h")
    for rel in dbgcap_rel:
        dst = tree / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(UPSTREAM_DIR / rel, dst)
    for p in patches:
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(tree),
                "apply",
                "--include=drivers/usb/host/xhci-dbgcap.*",
                "--include=drivers/usb/host/xhci-dbgnet.*",
                str(p),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"git apply failed for {p.name}:\n{proc.stderr}"
    return tree


def test_tx_sf_seq_monotonic_across_sg_copy_fallback_and_failures(
    tmp_path: Path,
) -> None:
    """Real dbc_net_tx_enqueue_skb + dbc_net_fill_tx_hdr emit 0,1,2,3 without skips."""
    c_txt = DBGNET_C.read_text(encoding="utf-8")
    # Static source invariants (positive control + regression check)
    fill_fn = _extract_c_func(c_txt, "dbc_net_fill_tx_hdr")
    assert "p->tx_sf_seq++" not in fill_fn, "double-increment bug still in dbc_net_fill_tx_hdr"
    assert "p->tx_sf_seq," in fill_fn

    enq_fn = _extract_c_func(c_txt, "dbc_net_tx_enqueue_skb")
    assert enq_fn.count("p->tx_sf_seq++") == 1
    assert enq_fn.index("dbc_net_emit_trb_chain(ring_out, slot)") < enq_fn.index("p->tx_sf_seq++")

    shim = (
        COMMON_SHIM
        + r"""
#define XHCI_DBGNET_STANDALONE
#include "xhci-dbgnet.h"

#define DBC_NET_TX_ZCOPY_THRESH 2048U
static bool g_force_link_fallback = false;
static bool g_force_dma_fail = false;
static bool g_force_copy_fail = false;
static bool g_force_emit_fail = false;
static bool g_force_flush_fail = false;
static u16 g_emitted_seqs[32];
static unsigned int g_emitted_count = 0;

static inline size_t dbc_net_wire_hdr_len(const struct xhci_dbc_net *p)
{
    return p->wire_mode == DBC_NET_WIRE_V5 ? DBC_NET_V5_HDRS_LEN :
           p->wire_mode == DBC_NET_WIRE_V4 ? sizeof(struct dbc_net_v4_hdr) : 4U;
}
static inline void dbc_net_fill_wire_hdr(struct xhci_dbc_net *p, u8 *dst, u32 l3_len)
{ (void)p; (void)dst; (void)l3_len; }
static inline bool dbc_net_ip_frame(const u8 *d, u32 l) { (void)d; return l > ETH_HLEN; }
static inline bool pskb_may_pull(struct sk_buff *s, unsigned int l) { return s->len >= l; }
static inline bool skb_is_gso(const struct sk_buff *s) { return s->is_gso; }
static inline int skb_checksum_start_offset(const struct sk_buff *s) { (void)s; return ETH_HLEN + 20; }
static inline int skb_csum_hwoffload_help(struct sk_buff *s, u64 f) { (void)s; (void)f; return 0; }
static inline struct skb_shared_info *skb_shinfo(struct sk_buff *s) { return &s->shinfo; }
static inline bool skb_has_frag_list(const struct sk_buff *s) { return s->has_frag_list; }
static inline int skb_headroom(const struct sk_buff *s) { return s->headroom; }
static inline bool skb_header_cloned(const struct sk_buff *s) { return s->header_cloned; }
static inline u8 *skb_pull(struct sk_buff *s, unsigned int n) { s->data += n; s->len -= n; return s->data; }
static inline u8 *skb_push(struct sk_buff *s, unsigned int n) { s->data -= n; s->len += n; return s->data; }
static inline u32 skb_headlen(const struct sk_buff *s) { return s->len - s->data_len; }
static inline u32 skb_frag_size(const skb_frag_t *f) { return f->size; }
static inline dma_addr_t dma_map_single(struct device *d, void *p, size_t l, int dir)
{ (void)d; (void)l; (void)dir; return g_force_dma_fail ? 0xdeadULL : (dma_addr_t)(uintptr_t)p; }
static inline dma_addr_t skb_frag_dma_map(struct device *d, const skb_frag_t *f, size_t o, size_t l, int dir)
{ (void)d; (void)f; (void)o; (void)l; (void)dir; return 0x20000ULL; }
static inline bool dma_mapping_error(struct device *d, dma_addr_t a) { (void)d; return a == 0xdeadULL; }
static inline int skb_copy_bits(const struct sk_buff *s, int off, void *to, int len)
{
    if (g_force_copy_fail) return -1;
    memcpy(to, s->data + off, (size_t)len);
    return 0;
}
static inline void dbc_net_clear_tx_slot_meta(struct dbc_net_tx_slot *slot)
{
    void *cb = slot->coherent_buf;
    dma_addr_t cd = slot->coherent_dma;
    memset(slot, 0, sizeof(*slot));
    slot->coherent_buf = cb;
    slot->coherent_dma = cd;
}
static inline void dbc_net_unmap_tx_slot(struct xhci_dbc_net *p, struct dbc_net_tx_slot *s) { (void)p; (void)s; }
static inline unsigned int dbc_net_count_64k_trbs(dma_addr_t d, u32 l) { (void)d; return l ? 1U : 0U; }
static inline unsigned int dbc_net_trbs_before_link(struct xhci_ring *r)
{ (void)r; return g_force_link_fallback ? 0U : 200U; }
static inline unsigned int dbc_net_num_trbs_free(const struct xhci_ring *r) { (void)r; return 200U; }
static bool dbc_net_tx_td_align = false;
static inline bool dbc_net_tx_align_td(struct xhci_dbc_net *p, struct sk_buff *s, struct dbc_net_tx_slot *sl)
{ (void)p; (void)s; (void)sl; return true; }
static inline bool dbc_net_td_unaligned_ends(dma_addr_t *d, u32 *l, u8 n) { (void)d; (void)l; (void)n; return false; }
static inline int dbc_net_v5_gso_wire(const struct sk_buff *s, u8 *f, u8 *t, u16 *sz)
{ (void)s; *f |= DBC_NET_V5_F_GSO; *t = DBC_NET_V5_GSO_TCPV4; *sz = 1448; return 0; }
static inline u32 dbc_net_v5_skb_body_crc(const struct sk_buff *s, u32 l, u8 f, u16 cs, u16 co, u8 gt, u16 gs, u8 m)
{ (void)s; (void)l; (void)f; (void)cs; (void)co; (void)gt; (void)gs; (void)m; return 0x12345678U; }
static inline int dbc_net_v5_hdr_crc(const u8 *b, u32 t, u16 n, u32 *c)
{ (void)b; (void)t; (void)n; *c = 0; return 0; }
static inline int dbc_net_v5_tx_agg_skb(struct xhci_dbc_net *p, struct sk_buff *s, u32 l, u8 f, u16 cs, u16 co, bool xm)
{ (void)p; (void)s; (void)l; (void)f; (void)cs; (void)co; (void)xm; return -999; }
#define spin_lock_irqsave(l, f) do { (void)(l); (f) = 0; } while (0)
#define spin_unlock_irqrestore(l, f) do { (void)(l); (void)(f); } while (0)
static inline void netif_stop_queue(struct net_device *n) { (void)n; }
static inline bool netif_queue_stopped(struct net_device *n) { (void)n; return false; }
static inline void netdev_sent_queue(struct net_device *n, u32 l) { (void)n; (void)l; }
static inline void writel(u32 v, void *a) { (void)v; (void)a; }
static inline void dbc_net_arm_timer(struct xhci_dbc_net *p, u32 d) { (void)p; (void)d; }
#define net_warn_ratelimited(...) do {} while (0)

static int dbc_net_emit_trb_chain(struct xhci_ring *r, struct dbc_net_tx_slot *slot)
{
    (void)r;
    if (g_force_emit_fail || g_force_flush_fail)
        return -EBUSY;
    const u8 *buf = (const u8 *)(uintptr_t)slot->dma[0];
    struct dbc_net_v5_sf_hdr h;
    memcpy(&h, buf, sizeof(h));
    if (g_emitted_count < ARRAY_SIZE(g_emitted_seqs))
        g_emitted_seqs[g_emitted_count++] = be16_to_cpu(h.seq);
    return 0;
}
"""
    )

    funcs = "\n".join(
        _extract_c_func(c_txt, fn)
        for fn in (
            "dbc_net_v5_crc_finish",
            "dbc_net_v5_put_sf_hdr",
            "dbc_net_v5_put_sub_hdr",
            "dbc_net_fill_tx_hdr",
            "dbc_net_v5_tx_flush_locked",
            "dbc_net_tx_enqueue_skb",
        )
    )

    main_c = r"""
static int run_enqueue(struct xhci_dbc_net *p, u32 l3_len, bool has_headroom)
{
    static u8 pkt_buf[8192];
    memset(pkt_buf, 0x45, sizeof(pkt_buf));
    struct sk_buff skb;
    memset(&skb, 0, sizeof(skb));
    skb.head = pkt_buf;
    skb.data = pkt_buf + 64;
    skb.len = ETH_HLEN + l3_len;
    skb.data_len = 1000;
    skb.headroom = has_headroom ? 64 : 0;
    skb.shinfo.nr_frags = 1; /* force sg_trbs > 1 so Link-TRB fallback triggers */
    skb.shinfo.frags[0].size = 1000;
    return dbc_net_tx_enqueue_skb(p, &skb, false);
}

int main(void)
{
    static u8 coherent[8][8192];
    static struct dbc_net_tx_slot slots[8];
    struct device dev = {0};
    struct xhci_ring ring_out = {0};
    struct dbc_regs regs = {0};
    struct xhci_dbc dbc = { .dev = &dev, .ring_out = &ring_out, .regs = &regs };
    struct net_device ndev = { .mtu = 16384, .name = "dbc0" };
    struct xhci_dbc_net p;
    memset(&p, 0, sizeof(p));
    for (int i = 0; i < 8; i++) {
        slots[i].coherent_buf = coherent[i];
        slots[i].coherent_dma = (dma_addr_t)(uintptr_t)coherent[i];
    }
    p.dbc = &dbc;
    p.ndev = &ndev;
    p.tx_slots = slots;
    p.tx_count = 8;
    p.wire_mode = DBC_NET_WIRE_V5;
    p.v5_crc_mode = DBC_NET_V5_CRC_FULL;
    p.carrier_up = true;

    /* 1. SG path OK -> seq 0 */
    g_force_link_fallback = false;
    int r0 = run_enqueue(&p, 3000, true);
    /* 2. SG->copy fallback (Link-TRB proximity) -> MUST be seq 1, NOT 2! */
    g_force_link_fallback = true;
    int r1 = run_enqueue(&p, 3000, true);
    /* 3. DMA mapping failure -> MUST NOT advance seq */
    g_force_link_fallback = false;
    g_force_dma_fail = true;
    int r_dma = run_enqueue(&p, 3000, true);
    g_force_dma_fail = false;
    /* 4. copy failure -> MUST NOT advance seq */
    g_force_copy_fail = true;
    int r_copy = run_enqueue(&p, 3000, false);
    g_force_copy_fail = false;
    /* 5. emit failure -> MUST NOT advance seq */
    g_force_emit_fail = true;
    int r_emit = run_enqueue(&p, 3000, true);
    g_force_emit_fail = false;
    /* 6. Next copy path OK -> seq 2 */
    int r2 = run_enqueue(&p, 3000, false);
    /* 7. Next SG->copy fallback OK -> seq 3 */
    g_force_link_fallback = true;
    int r3 = run_enqueue(&p, 3000, true);

    printf("rc=%d,%d,%d,%d,%d,%d,%d\n", r0, r1, r_dma, r_copy, r_emit, r2, r3);
    printf("emitted=%u:", g_emitted_count);
    for (unsigned int i = 0; i < g_emitted_count; i++)
        printf("%s%u", i ? "," : "", g_emitted_seqs[i]);
    printf("\n");
    printf("seq=%u sfs=%llu subs=%llu\n",
           p.tx_sf_seq, (unsigned long long)p.tx_superframes, (unsigned long long)p.tx_subframes);

    /* Wraparound 65535 -> 0 -> 1 via both enqueue and flush_locked */
    p.tx_sf_seq = 65535;
    p.tx_inflight = 0;
    p.tx_prod = 0;
    for (int i = 0; i < 8; i++) slots[i].active = false;
    g_emitted_count = 0;
    g_force_link_fallback = true;
    int rw0 = run_enqueue(&p, 3000, true);
    /* flush failure must preserve seq=0 */
    p.tx_open = &slots[p.tx_prod & 7];
    p.tx_open->nr_sub = 1;
    p.tx_open_len = DBC_NET_V5_HDRS_LEN + 40;
    g_force_flush_fail = true;
    int rf_fail = dbc_net_v5_tx_flush_locked(&p);
    g_force_flush_fail = false;
    int rf_ok = dbc_net_v5_tx_flush_locked(&p);
    int rw1 = run_enqueue(&p, 3000, false);
    printf("wrap_rc=%d,%d,%d,%d wrap=%u,%u,%u next=%u\n",
           rw0, rf_fail, rf_ok, rw1,
           g_emitted_seqs[0], g_emitted_seqs[1], g_emitted_seqs[2], p.tx_sf_seq);
    return 0;
}
"""
    out = _compile_and_run(
        tmp_path, "tx_sf_seq_test", shim + funcs + main_c, include_dbgnet_h=True
    )
    lines = dict(ln.split("=", 1) for ln in out.strip().splitlines())
    assert lines["rc"] == "0,0,-5,-14,-16,0,0", out
    assert lines["emitted"] == "4:0,1,2,3", out
    assert lines["seq"] == "4 sfs=4 subs=4", out
    assert lines["wrap_rc"] == "0,-16,0,0 wrap=65535,0,1 next=2", out


def test_dbc_max_burst_bounds_validation_and_hw_clamping(tmp_path: Path) -> None:
    """Apply 0001+0002+0004 and execute real dbc_max_burst_set + dbc_resolve_max_burst."""
    tree = _apply_patches_to_scratch(tmp_path, [PATCH_1, PATCH_2, PATCH_4])
    dbgcap_c = (tree / "drivers/usb/host/xhci-dbgcap.c").read_text(encoding="utf-8")
    dbgcap_h = (tree / "drivers/usb/host/xhci-dbgcap.h").read_text(encoding="utf-8")

    assert "#define DBC_MAX_BURST_DEFAULT\t\t0U" in dbgcap_h
    assert "#define DBC_MAX_BURST_MAX\t\t15U" in dbgcap_h
    assert "module_param_cb(dbc_max_burst, &dbc_max_burst_ops, &dbc_max_burst, 0644);" in dbgcap_c

    init_fn = _extract_c_func(dbgcap_c, "xhci_dbc_init_ep_contexts")
    assert "dbc_resolve_max_burst(" in init_fn
    assert "dev_warn_once(" in init_fn

    code = (
        COMMON_SHIM
        + "#define DBC_MAX_BURST_DEFAULT 0U\n"
        + "#define DBC_MAX_BURST_MAX 15U\n"
        + "static unsigned int dbc_max_burst = DBC_MAX_BURST_DEFAULT;\n"
        + _extract_c_func(dbgcap_c, "dbc_max_burst_set")
        + _extract_c_func(dbgcap_c, "dbc_resolve_max_burst")
        + r"""
int main(void)
{
    struct kernel_param kp = { .arg = &dbc_max_burst };
    printf("default=%u\n", dbc_max_burst);

    const char *good[] = { "0", "1", "7", "15", "15\n", "0x0f" };
    unsigned int exp[] = { 0, 1, 7, 15, 15, 15 };
    for (size_t i = 0; i < ARRAY_SIZE(good); i++) {
        int rc = dbc_max_burst_set(good[i], &kp);
        if (rc != 0 || dbc_max_burst != exp[i]) {
            printf("GOOD_FAIL %zu rc=%d val=%u\n", i, rc, dbc_max_burst);
            return 1;
        }
    }

    dbc_max_burst = 5;
    const char *bad[] = { "16", "17", "255", "4294967296", "-1", "abc", "", "8x", " 16" };
    for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
        int rc = dbc_max_burst_set(bad[i], &kp);
        if (rc == 0 || dbc_max_burst != 5) {
            printf("BAD_FAIL %zu rc=%d val=%u\n", i, rc, dbc_max_burst);
            return 1;
        }
    }

    printf("resolve=%u,%u,%u,%u,%u,%u,%u,%u\n",
           dbc_resolve_max_burst(0, 0),
           dbc_resolve_max_burst(4, 0),
           dbc_resolve_max_burst(15, 0),
           dbc_resolve_max_burst(15, 15),
           dbc_resolve_max_burst(15, 8),
           dbc_resolve_max_burst(0, 15),
           dbc_resolve_max_burst(4, 15),
           dbc_resolve_max_burst(15, 16));
    printf("OK\n");
    return 0;
}
"""
    )
    out = _compile_and_run(tmp_path, "dbc_max_burst_test", code)
    assert "default=0" in out
    assert "resolve=0,4,15,15,8,0,4,15" in out
    assert out.strip().endswith("OK")


def test_v5_crc_mode_validation_target_and_host_parity(tmp_path: Path) -> None:
    """Real dbc_net_v5_crc_mode_{set,get} and host dbc_v5_crc_mode_parse reject unknowns."""
    t_txt = DBGNET_C.read_text(encoding="utf-8")
    h_txt = HOST_C.read_text(encoding="utf-8")

    code = (
        COMMON_SHIM
        + "#define XHCI_DBGNET_STANDALONE\n#include \"xhci-dbgnet.h\"\n"
        + "static unsigned int dbc_net_v5_crc_mode_param = DBC_NET_V5_CRC_FULL;\n"
        + _extract_c_func(t_txt, "dbc_net_v5_crc_mode_set")
        + _extract_c_func(t_txt, "dbc_net_v5_crc_mode_get")
        + _extract_c_func(h_txt, "dbc_v5_crc_mode_parse")
        + r"""
int main(void)
{
    struct kernel_param kp = { .arg = &dbc_net_v5_crc_mode_param };
    char buf[64];

    dbc_net_v5_crc_mode_get(buf, &kp);
    printf("default=%s", buf);

    const char *good[] = { "full", "hdr", "off", "hdr\n", "0", "1", "2" };
    const char *exp_get[] = { "full\n", "hdr\n", "off\n", "hdr\n", "full\n", "hdr\n", "off\n" };
    for (size_t i = 0; i < ARRAY_SIZE(good); i++) {
        int rc = dbc_net_v5_crc_mode_set(good[i], &kp);
        dbc_net_v5_crc_mode_get(buf, &kp);
        if (rc != 0 || strcmp(buf, exp_get[i]) != 0) {
            printf("GOOD_FAIL %zu rc=%d got=%s\n", i, rc, buf);
            return 1;
        }
    }

    dbc_net_v5_crc_mode_set("hdr", &kp);
    const char *bad[] = { "3", "-1", "crc", "none", "", "full ", "FULL" };
    for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
        int rc = dbc_net_v5_crc_mode_set(bad[i], &kp);
        if (rc != -EINVAL || dbc_net_v5_crc_mode_param != DBC_NET_V5_CRC_HDR) {
            printf("BAD_FAIL %zu rc=%d val=%u\n", i, rc, dbc_net_v5_crc_mode_param);
            return 1;
        }
    }

    /* Host parity positive/negative control */
    if (dbc_v5_crc_mode_parse("full") != DBC_NET_V5_CRC_FULL ||
        dbc_v5_crc_mode_parse("hdr") != DBC_NET_V5_CRC_HDR ||
        dbc_v5_crc_mode_parse("off") != DBC_NET_V5_CRC_OFF ||
        dbc_v5_crc_mode_parse("bogus") != -EINVAL ||
        dbc_v5_crc_mode_parse("") != -EINVAL) {
        printf("HOST_FAIL\n");
        return 1;
    }
    printf("OK\n");
    return 0;
}
"""
    )
    out = _compile_and_run(
        tmp_path, "v5_crc_mode_test", code, include_dbgnet_h=True
    )
    assert "default=full\n" in out
    assert out.strip().endswith("OK")


def test_rx_doorbell_and_erdp_batching_knobs(tmp_path: Path) -> None:
    """Test bounds, default-0 boylenet5 behavior, anti-starvation, and ERDP flush."""
    c_txt = DBGNET_C.read_text(encoding="utf-8")

    code = (
        COMMON_SHIM
        + "#define XHCI_DBGNET_STANDALONE\n#include \"xhci-dbgnet.h\"\n"
        + "static unsigned int dbc_net_rx_db_batch_param;\n"
        + "static unsigned int dbc_net_erdp_batch_param;\n"
        + _extract_c_func(c_txt, "dbc_net_bounded_uint_set")
        + _extract_c_func(c_txt, "dbc_net_rx_db_batch_set")
        + _extract_c_func(c_txt, "dbc_net_erdp_batch_set")
        + _extract_c_func(c_txt, "dbc_net_should_ring_rx_db")
        + r"""
static int g_erdp_writes = 0;
static u64 g_last_erdp = 0;
static inline void dma_rmb(void) {}
static inline void napi_complete_done(struct napi_struct *n, int w) { (void)n; (void)w; }
static inline void rcu_read_lock(void) {}
static inline void rcu_read_unlock(void) {}
static inline void dbc_net_rx_resync(struct xhci_dbc_net *p) { (void)p; }
static inline void dbc_net_drain_carry_stream(struct xhci_dbc_net *p, int b, int *w, bool *x)
{ (void)p; (void)b; (void)w; (void)x; }
static inline u32 readl(void *a) { (void)a; return 0; }
static inline void writel(u32 v, void *a) { (void)v; (void)a; }
static inline void xdp_do_flush(void) {}
static inline void dbc_net_refill_rx(struct xhci_dbc_net *p) { (void)p; }
static inline void dbc_net_v5_tx_flush(struct xhci_dbc_net *p) { (void)p; }
static inline void lo_hi_writeq(u64 v, void *a) { (void)a; g_erdp_writes++; g_last_erdp = v; }
static inline bool dbc_net_mwait_event(struct xhci_dbc_net *p, u32 b) { (void)p; (void)b; return false; }
static inline u32 dbc_net_mwait_budget(void) { return 0; }
static inline void dbc_net_arm_timer(struct xhci_dbc_net *p, u32 d) { (void)p; (void)d; }
static bool dbc_net_complete_tx_event(struct xhci_dbc_net *p, dma_addr_t d, u32 c, u32 r, int b)
{ (void)p; (void)d; (void)c; (void)r; (void)b; return true; }
static void dbc_net_complete_rx_event(struct xhci_dbc_net *p, dma_addr_t d, u32 c, u32 r, int *w, int b, bool *x)
{ (void)p; (void)d; (void)c; (void)r; (void)b; (void)x; (*w)++; }
#define TRB_SEGMENT_SIZE_BYTES_GUARD (TRBS_PER_SEGMENT * 16U)
"""
        + _extract_c_func(c_txt, "dbc_net_trb_dma")
        + _extract_c_func(c_txt, "dbc_net_inc_evt_deq")
        + _extract_c_func(c_txt, "dbc_net_napi_poll")
        + r"""
static void push_rx(union xhci_trb *ev, int idx, u32 cycle)
{
    ev[idx].trans_event.buffer = 0x100000ULL + (u64)idx * 64ULL;
    ev[idx].trans_event.transfer_len = (1U << 24);
    ev[idx].trans_event.flags = (3U << 16) | (32U << 10) | cycle;
}

int main(void)
{
    /* Param defaults and validation */
    struct kernel_param kp_rx = { .arg = &dbc_net_rx_db_batch_param };
    struct kernel_param kp_er = { .arg = &dbc_net_erdp_batch_param };
    if (dbc_net_rx_db_batch_param != 0 || dbc_net_erdp_batch_param != 0)
        return 1;
    if (dbc_net_rx_db_batch_set("64", &kp_rx) != 0 || dbc_net_rx_db_batch_param != 64)
        return 2;
    if (dbc_net_rx_db_batch_set("65", &kp_rx) != -EINVAL || dbc_net_rx_db_batch_param != 64)
        return 3;
    if (dbc_net_erdp_batch_set("0", &kp_er) != 0 || dbc_net_erdp_batch_set("64", &kp_er) != 0)
        return 4;
    if (dbc_net_erdp_batch_set("100", &kp_er) != -EINVAL ||
        dbc_net_erdp_batch_set("-1", &kp_er) != -EINVAL ||
        dbc_net_erdp_batch_set("xyz", &kp_er) != -EINVAL)
        return 5;

    /* Pure RX doorbell batching logic */
    if (dbc_net_should_ring_rx_db(0, 255, 256, 0) != false) return 10;
    if (dbc_net_should_ring_rx_db(1, 255, 256, 0) != true)  return 11;
    if (dbc_net_should_ring_rx_db(7, 255, 256, 8) != false) return 12;
    if (dbc_net_should_ring_rx_db(8, 255, 256, 8) != true)  return 13;
    if (dbc_net_should_ring_rx_db(1, 128, 256, 8) != true)  return 14;
    if (dbc_net_should_ring_rx_db(1, 1, 256, 8) != true)    return 15;

    /* NAPI ERDP batching: default 0 writes every poll */
    union xhci_trb ev[256];
    memset(ev, 0, sizeof(ev));
    struct xhci_segment seg = { .trbs = ev, .dma = 0x200000ULL, .num = 3 };
    seg.next = &seg;
    struct xhci_ring ring = { .deq_seg = &seg, .last_seg = &seg, .dequeue = ev, .cycle_state = 1 };
    struct dbc_regs regs = {0};
    struct xhci_dbc dbc = { .ring_evt = &ring, .regs = &regs };
    struct xhci_dbc_net p;
    memset(&p, 0, sizeof(p));
    p.dbc = &dbc;

    push_rx(ev, 0, 1);
    dbc_net_napi_poll(&p.napi, 64);
    if (g_erdp_writes != 1 || (g_last_erdp & 7ULL) != 3ULL) return 20;

    /* Batch = 4: 2 events defer, +2 flush once, +1 defers, idle poll flushes */
    g_erdp_writes = 0;
    p.erdp_batch = 4;
    push_rx(ev, 1, 1); push_rx(ev, 2, 1);
    dbc_net_napi_poll(&p.napi, 64);
    if (g_erdp_writes != 0 || p.erdp_pending != 2) return 21;
    push_rx(ev, 3, 1); push_rx(ev, 4, 1);
    dbc_net_napi_poll(&p.napi, 64);
    if (g_erdp_writes != 1 || p.erdp_pending != 0 || (g_last_erdp & 7ULL) != 3ULL) return 22;
    g_erdp_writes = 0;
    push_rx(ev, 5, 1);
    dbc_net_napi_poll(&p.napi, 64);
    if (g_erdp_writes != 0 || p.erdp_pending != 1) return 23;
    dbc_net_napi_poll(&p.napi, 64); /* idle poll drains 0 -> must flush */
    if (g_erdp_writes != 1 || p.erdp_pending != 0 || (g_last_erdp & 7ULL) != 3ULL) return 24;

    /* Zero-budget netpoll always flushes immediately */
    g_erdp_writes = 0;
    p.erdp_pending = 2;
    ev[6].trans_event.buffer = 0x300000ULL;
    ev[6].trans_event.transfer_len = (1U << 24);
    ev[6].trans_event.flags = (2U << 16) | (32U << 10) | 1U;
    dbc_net_napi_poll(&p.napi, 0);
    if (g_erdp_writes != 1 || p.erdp_pending != 0 || (g_last_erdp & 7ULL) != 3ULL) return 25;

    printf("OK\n");
    return 0;
}
"""
    )
    out = _compile_and_run(tmp_path, "batching_test", code, include_dbgnet_h=True)
    assert out.strip() == "OK"


def test_patch_sync_dry_run_and_build_check(tmp_path: Path) -> None:
    """Verify sync-dbgnet-patch, 0004 clean apply, negative control, and build harness."""
    # 1. Patch 0002 is byte-synced with src/xhci-dbgnet.{c,h}
    sync = subprocess.run(
        ["python3", str(SYNC_SCRIPT), "--apply-check"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert sync.returncode == 0, sync.stderr + sync.stdout

    # 2. All patches exist and build-linux-image-usbc.sh --dry-run references 0001, 0002, 0004
    for p in (PATCH_1, PATCH_2, PATCH_4):
        assert p.is_file(), f"missing patch {p}"
    dry = subprocess.run(
        [str(BUILD_SCRIPT), "--dry-run"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert dry.returncode == 0, dry.stderr + dry.stdout
    for p in (PATCH_1, PATCH_2, PATCH_4):
        assert p.name in dry.stdout

    # 3. Positive control (Rule 7): applying 0004 WITHOUT 0001+0002 must fail cleanly
    bare = tmp_path / "bare"
    (bare / "drivers/usb/host").mkdir(parents=True)
    for rel in ("drivers/usb/host/xhci-dbgcap.c", "drivers/usb/host/xhci-dbgcap.h"):
        shutil.copy2(UPSTREAM_DIR / rel, bare / rel)
    bad_apply = subprocess.run(
        ["git", "-C", str(bare), "apply", "--check", str(PATCH_4)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_apply.returncode != 0, "positive control: 0004 must not apply onto bare upstream"

    # 4. Standalone build-check harness (uses kbuild if headers exist; COULD-NOT-LOOK otherwise)
    kver = os.uname().release
    kdir = Path(f"/lib/modules/{kver}/build")
    cmd = [str(CHECK_SCRIPT)]
    if (kdir / "Makefile").is_file():
        cmd.append("--require-kbuild")
    chk = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert chk.returncode == 0, f"check-v6-build.sh failed:\n{chk.stdout}\n{chk.stderr}"
    assert "PASS: all 3 target patches wired" in chk.stdout
    if (kdir / "Makefile").is_file():
        assert "PASS: compiled xhci-dbgnet.o" in chk.stdout
    else:
        assert "COULD-NOT-LOOK: kernel headers not found" in chk.stdout


def test_no_absolute_symlinks_in_kernel_dir() -> None:
    """Reject any symlink targeting an absolute host path under infra/usbc-kernel-boylenet."""
    bad: list[str] = []
    for path in KERNEL_DIR.rglob("*"):
        if path.is_symlink():
            target = os.readlink(path)
            if os.path.isabs(target):
                bad.append(f"{path} -> {target}")
    assert not bad, f"absolute symlinks found: {bad}"
