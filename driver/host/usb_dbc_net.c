// SPDX-License-Identifier: GPL-2.0-only
/*
 * usb_dbc_net.c - Standalone Host USB L3 network driver for Linux xHCI Debug Capability
 *
 * Binds to Linux Foundation xHCI Debug Capability (1d6b:0010, class 0xdc/0x02/0x01)
 * using Bulk IN (0x81) and Bulk OUT (0x01) endpoints.
 *
 * Features:
 *   - Zero-copy coherent DMA RX & TX URB rings (URB_NO_TRANSFER_DMA_MAP)
 *   - NAPI + napi_gro_receive() with page-frag SKB allocation (napi_alloc_skb)
 *   - L3 ARPHRD_NONE point-to-point net_device (MTU 576..65500, default 16384)
 *   - Dual wire framing:
 *       * v3 (default): 0x55 0x42 <be16 len> + IP packet (drop-in Target ttyDBC0 compat)
 *       * v4:           14-byte struct dbc_net_v4_hdr (byte-identical to
 *                       xhci-dbgnet.h): 0x55 0x43 <be32 len> <u8 flags> <u8 rsv>
 *                       <be16 gso_size> <be16 csum_start> <be16 csum_offset>
 *                       + IP packet; flags/rsv/gso/csum always 0 on TX and
 *                       required 0 on RX (p0-integrity: no L4 checksum offload
 *                       across DbC), one record per Target TD on RX,
 *                       multi-pkt TX coalescing via netdev_xmit_more() + hrtimer
 *       * v5:           superframes (16-byte dbc_net_v5_sf_hdr + 1..64 x
 *                       [12-byte dbc_net_v5_sub_hdr + IP packet], byte-
 *                       identical to xhci-dbgnet.h wire_mode=2): one URB per
 *                       superframe, TSO/TSO6 superframes, fail-closed
 *                       validation, page_pool RX URB buffers with zero-copy
 *                       frag delivery and recycling
 *   - XDP: ndo_bpf (RX program over a synthesized Ethernet header, so the same
 *     transit program runs on xhci-dbgnet and usb_dbc_net ports) and
 *     ndo_xdp_xmit (Ethernet-framed DEVMAP redirects -> L3 wire frames)
 *   - Anchor-safe disconnect, halt recovery, and hot-unplug
 */

#include <linux/bpf.h>
#include <linux/bpf_trace.h>
#include <linux/crc32c.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/ethtool.h>
#include <linux/filter.h>
#include <linux/hrtimer.h>
#include <linux/if_arp.h>
#include <linux/if_ether.h>
#include <linux/if_vlan.h>
#include <linux/init.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/list.h>
#include <linux/log2.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/rcupdate.h>
#include <linux/scatterlist.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/sysfs.h>
#include <linux/types.h>
#include <linux/u64_stats_sync.h>
#include <linux/unaligned.h>
#include <linux/tcp.h>
#include <linux/usb.h>
#include <linux/usb/hcd.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>
#include <net/checksum.h>
#include <net/page_pool/helpers.h>
#include <net/xdp.h>

#define USB_DBC_NET_VERSION	"0.1.0"

#define USB_DBC_VID		0x1d6b
#define USB_DBC_PID		0x0010
#define USB_DBC_IF_CLASS	0xdc
#define USB_DBC_IF_SUBCLASS	0x02
#define USB_DBC_IF_PROTO	0x01

#define DBC_FRAME_MAGIC_0	0x55U
#define DBC_FRAME_V3_MAGIC_1	0x42U
#define DBC_FRAME_V4_MAGIC_1	0x43U
#define DBC_V3_HDR_LEN		4U
#define DBC_V4_HDR_LEN		14U
#define DBC_NET_V4_MAGIC	0x5543U
#define DBC_NET_V4_F_NEEDS_CSUM	BIT(0)

/* v5 superframe constants: same names and values as xhci-dbgnet.h */
#define DBC_FRAME_V5_MAGIC_1		0x44U
#define DBC_NET_V5_MAGIC		0x5544U
#define DBC_NET_V5_VERSION		2U
#define DBC_NET_V5_ALIGN		4U
#define DBC_NET_V5_PAD(x)		(((x) + DBC_NET_V5_ALIGN - 1U) & ~(DBC_NET_V5_ALIGN - 1U))
#define DBC_NET_V5_MAX_SF		65536U
#define DBC_NET_V5_MAX_SUBFRAMES	64U
#define DBC_NET_V5_F_NEEDS_CSUM		BIT(0)
#define DBC_NET_V5_F_GSO		BIT(1)
#define DBC_NET_V5_F_GSO_ECN		BIT(2)
#define DBC_NET_V5_F_MASK		0x07U
#define DBC_NET_V5_GSO_TCPV4		1U
#define DBC_NET_V5_GSO_TCPV6		2U
#define DBC_NET_V5_MIN_GSO_SIZE		88U
#define DBC_NET_V5_TCP_CSUM_OFF		16U
/*
 * p4a v5_crc_mode (wire contract in xhci-dbgnet.h): version 2 = FULL
 * (every byte), 3 = HDR (pad + subframe headers), 4 = OFF (crc32c 0). HDR
 * and OFF never carry TSO; a receiver drops modes weaker than its own.
 */
#define DBC_NET_V5_VERSION_CRC_HDR	3U
#define DBC_NET_V5_VERSION_CRC_OFF	4U
#define DBC_NET_V5_CRC_FULL		0U
#define DBC_NET_V5_CRC_HDR		1U
#define DBC_NET_V5_CRC_OFF		2U
#define DBC_V5_SF_HDR_LEN		16U
#define DBC_V5_SUB_HDR_LEN		12U
#define DBC_V5_HDRS_LEN			(DBC_V5_SF_HDR_LEN + DBC_V5_SUB_HDR_LEN)
#define DBC_NET_V5_MAX_L3		(DBC_NET_V5_MAX_SF - DBC_V5_HDRS_LEN)
#define DBC_NET_V5_GSO_FEATURES		(NETIF_F_TSO | NETIF_F_TSO6 | \
					 NETIF_F_TSO_ECN | NETIF_F_TSO_MANGLEID | \
					 NETIF_F_GSO_ROBUST)
/*
 * Host TX superframes stop at one order-4 target RX TRB (xhci-dbgnet
 * DBC_NET_RX_CHUNK_ORDER4), so the target takes them zero-copy.
 */
#define DBC_V5_TX_SF_MAX		63488U
/* v5 RX: subframes from this L3 length go up zero-copy as a page frag */
#define DBC_V5_RX_ZC_MIN		8192U
/* ...behind a linear head holding at least the IP + TCP headers */
#define DBC_V5_RX_HDR_COPY		128U

/*
 * v4 wire header. Layout is byte-identical to struct dbc_net_v4_hdr in
 * infra/usbc-kernel-boylenet/src/xhci-dbgnet.h (the target side); the test
 * suite diffs the two definitions and loops frames between both parsers.
 *
 * p0-integrity: flags (F_NEEDS_CSUM was bit 0), reserved, gso_size, csum_start
 * and csum_offset are written as zero and any non-zero value is rejected on
 * receive. A deferred L4 checksum let a receiver fabricate a checksum over
 * bytes damaged on the USB link (framing-splice RCA), so every sender finishes
 * its L4 checksum before the frame is handed to the wire.
 */
struct dbc_net_v4_hdr {
	__be16 magic;		/* 0x55 0x43 */
	__be32 len;		/* raw L3 IP packet length */
	u8 flags;		/* must be 0 */
	u8 reserved;		/* must be 0 */
	__be16 gso_size;	/* must be 0 */
	__be16 csum_start;	/* must be 0 */
	__be16 csum_offset;	/* must be 0 */
} __packed;

/*
 * v5 superframe + subframe headers. Layout is byte-identical to the structs
 * of the same name in xhci-dbgnet.h; the test suite diffs both definitions
 * and runs both codecs over one corpus. crc32c (version 2) is the inverted
 * CRC-32C of every superframe byte: the body [hdr_len, total_len) first,
 * then this header with crc32c zeroed (see xhci-dbgnet.h for the contract).
 */
struct dbc_net_v5_sf_hdr {
	__be16 magic;		/* 0x55 0x44 */
	u8 version;		/* DBC_NET_V5_VERSION */
	u8 hdr_len;		/* sizeof(struct dbc_net_v5_sf_hdr) */
	__be16 nr_frames;	/* 1..DBC_NET_V5_MAX_SUBFRAMES */
	__be16 seq;		/* per-link TX superframe counter (rx_v5_seq_gaps) */
	__be32 total_len;	/* superframe bytes incl. this header */
	__be32 crc32c;		/* ~CRC-32C of the whole superframe */
} __packed;

struct dbc_net_v5_sub_hdr {
	__be32 len;		/* L3 packet length */
	u8 flags;		/* DBC_NET_V5_F_* */
	u8 gso_type;		/* DBC_NET_V5_GSO_* with F_GSO, else 0 */
	__be16 gso_size;	/* MSS with F_GSO, else 0 */
	__be16 csum_start;	/* L3-relative, with F_NEEDS_CSUM */
	__be16 csum_offset;
} __packed;

/*
 * Per-frame metadata handed from the RX parser to delivery. gso_type is set
 * only by the v5 parser (validated by dbc_v5_sf_check()); v3/v4 leave it 0.
 */
struct dbc_rx_meta {
	u8 flags;
	u16 csum_start;
	u16 csum_offset;
	u8 gso_type;
	u16 gso_size;
};

/*
 * Host RX XDP runs on a napi_alloc_frag() copy laid out as
 * [XDP_PACKET_HEADROOM][synthetic ETH_HLEN][L3 packet][skb_shared_info].
 * Frames whose buffer would exceed the page-frag cache are refused at attach
 * (MTU) and dropped at RX, never passed around the program.
 */
#define DBC_XDP_FRAG_MAX	32768U

#define DBC_MIN_MTU		576U
#define DBC_DEFAULT_MTU		16384U
#define DBC_MAX_MTU		65500U

#define DBC_MIN_URBS		1U
#define DBC_MAX_URBS		64U
#define DBC_DEFAULT_URBS	32U

#define DBC_MIN_URB_SIZE	4096U
#define DBC_MAX_URB_SIZE	262144U
#define DBC_DEFAULT_URB_SIZE	65536U

#define DBC_MAX_RX_POOL_SIZE	1024U
#define DBC_MAX_RX_URB_BATCH	(DBC_MAX_URBS / 2U)
/* USB 3.x bulk wMaxPacketSize of the DbC endpoints */
#define DBC_MAX_PACKET		1024U
#define DBC_MIN_TX_COALESCE_BYTES	DBC_MAX_PACKET

#define DBC_MAX_COALESCE_US	200U
#define DBC_DEFAULT_COALESCE_US	25U

/* boylenet7 opt-in frontier tuning bounds (all default 0 = boylenet6) */
#define DBC_ADAPT_COAL_DEFAULT_MAX_US	80U
#define DBC_ADAPT_COAL_MIN_US		20U
#define DBC_ADAPT_COAL_MAX_US		100U
#define DBC_ADAPT_LOW_PPS		2000U
#define DBC_ADAPT_HIGH_PPS		25000U
#define DBC_ADAPT_LAT_BYTES		256U
#define DBC_ADAPT_BULK_BYTES		1024U
#define DBC_ADAPT_EPOCH_NS		1000000ULL
#define DBC_V5_RX_ZC_OPT_MIN		1024U
#define DBC_TX_RING_DEPTH_MIN		16U

#define DBC_B7_STAT_TX_BOUNCE_HIT	0U
#define DBC_B7_STAT_TX_BOUNCE_FALLBACK	1U
#define DBC_B7_STAT_ADAPT_HOLD		2U
#define DBC_B7_STAT_ADAPT_FLUSH		3U

static unsigned int rx_urbs = DBC_DEFAULT_URBS;
module_param(rx_urbs, uint, 0444);
MODULE_PARM_DESC(rx_urbs, "Number of pre-allocated Bulk IN URBs (1..64, default 32)");

static unsigned int tx_urbs = DBC_DEFAULT_URBS;
module_param(tx_urbs, uint, 0444);
MODULE_PARM_DESC(tx_urbs, "Number of pre-allocated Bulk OUT URBs (1..64, default 32)");

static unsigned int urb_size = DBC_DEFAULT_URB_SIZE;
module_param(urb_size, uint, 0444);
MODULE_PARM_DESC(urb_size, "Coherent DMA URB buffer size in bytes (4096..262144, default 65536)");

static char *proto_mode = "v3";
module_param(proto_mode, charp, 0444);
MODULE_PARM_DESC(proto_mode, "Wire framing protocol: v3 (0x55 0x42 <be16>, default); v4 = 14-byte dbc_net_v4_hdr, flags 0, one record per Target TD (peer xhci-dbgnet must run wire_mode=1); v5 = CRC32C superframes + TSO, one superframe per Target TD (peer xhci-dbgnet must run wire_mode=2)");

static unsigned int coalesce_us = DBC_DEFAULT_COALESCE_US;
module_param(coalesce_us, uint, 0644);
MODULE_PARM_DESC(coalesce_us, "v4 TX coalescing hrtimer window in microseconds (0..200, default 25)");

static char *v5_crc_mode = "full";
module_param(v5_crc_mode, charp, 0444);
MODULE_PARM_DESC(v5_crc_mode, "v5 superframe CRC32C coverage, latched at probe: full (default, every byte; TSO allowed) | hdr (headers only, no TSO) | off (no CRC, no TSO). The receiver drops superframes weaker than its own mode; set the peer xhci_hcd.v5_crc_mode to match.");

/*
 * p4a host TX/RX hot path (opt-in until gated on silicon; both
 * default to the pre-P4A behaviour). tx_spsc: URB completions hand free
 * TX slots back through a lockless SPSC ring instead of taking tx_lock.
 * tx_sg: a v5 TSO skb goes out as one SG URB (header + skb frags mapped in
 * place) instead of being copied into the staging buffer. rx_pool_size:
 * v5 RX page_pool ptr_ring size (0 = 2 x rx_urbs, the pre-P4A size).
 */
static bool tx_spsc;
module_param(tx_spsc, bool, 0444);
MODULE_PARM_DESC(tx_spsc, "Lockless SPSC TX completion hand-off (default N = tx_lock on every completion)");

static bool tx_sg;
module_param(tx_sg, bool, 0444);
MODULE_PARM_DESC(tx_sg, "v5 TSO and paged SKBs as SG URBs, no staging copy (default N); needs an HCD with no_sg_constraint");

static unsigned int max_superframe_bytes = DBC_V5_TX_SF_MAX;
module_param(max_superframe_bytes, uint, 0444);
MODULE_PARM_DESC(max_superframe_bytes, "v5 TX max superframe size in bytes (4096..65536, default 63488 = one order-4 target RX TRB; set 65536 for full 64 KiB superframes)");

static unsigned int rx_pool_size;
module_param(rx_pool_size, uint, 0444);
MODULE_PARM_DESC(rx_pool_size, "v5 RX page_pool ring size in pages (0 = 2 x rx_urbs default, max 1024)");

static unsigned int rx_urb_batch;
module_param(rx_urb_batch, uint, 0444);
MODULE_PARM_DESC(rx_urb_batch, "boylenet6 opt-in RX URB refill batch size in NAPI poll (0 = immediate resubmit default, 1..min(32, rx_urbs))");

static unsigned int tx_coalesce_bytes;
module_param(tx_coalesce_bytes, uint, 0444);
MODULE_PARM_DESC(tx_coalesce_bytes, "boylenet6 opt-in v4/v5 TX staging early-flush threshold in bytes (0 = disabled default, 1024..65536)");

static unsigned int dbc_adaptive_coalesce;
static unsigned int dbc_rx_zerocopy;
static unsigned int dbc_tx_ring_depth;

static int dbc_b7_bool_param_set(const char *val, const struct kernel_param *kp)
{
	unsigned int v;
	int ret;

	ret = kstrtouint(val, 0, &v);
	if (ret)
		return ret;
	if (v > 1U)
		return -EINVAL;
	WRITE_ONCE(*(unsigned int *)kp->arg, v);
	return 0;
}

static const struct kernel_param_ops dbc_b7_bool_param_ops = {
	.set = dbc_b7_bool_param_set,
	.get = param_get_uint,
};

module_param_cb(dbc_adaptive_coalesce, &dbc_b7_bool_param_ops,
		&dbc_adaptive_coalesce, 0644);
MODULE_PARM_DESC(dbc_adaptive_coalesce, "boylenet7 opt-in adaptive superframe coalescing (0 = boylenet6 default, 1 = 0..80 us scaling)");

module_param_cb(dbc_rx_zerocopy, &dbc_b7_bool_param_ops,
		&dbc_rx_zerocopy, 0644);
MODULE_PARM_DESC(dbc_rx_zerocopy, "boylenet7 opt-in aligned multi-subframe RX page_pool zero-copy fast-path (0 = boylenet6 default, 1 = enabled)");

static inline bool dbc_tx_ring_depth_valid(unsigned int depth)
{
	return depth == 0U ||
	       (depth >= DBC_TX_RING_DEPTH_MIN && depth <= DBC_MAX_URBS &&
		is_power_of_2(depth));
}

static int dbc_b7_tx_ring_depth_set(const char *val,
				    const struct kernel_param *kp)
{
	unsigned int v;
	int ret;

	ret = kstrtouint(val, 0, &v);
	if (ret)
		return ret;
	if (!dbc_tx_ring_depth_valid(v))
		return -EINVAL;
	WRITE_ONCE(*(unsigned int *)kp->arg, v);
	return 0;
}

static const struct kernel_param_ops dbc_b7_tx_ring_depth_ops = {
	.set = dbc_b7_tx_ring_depth_set,
	.get = param_get_uint,
};

module_param_cb(dbc_tx_ring_depth, &dbc_b7_tx_ring_depth_ops,
		&dbc_tx_ring_depth, 0444);
MODULE_PARM_DESC(dbc_tx_ring_depth, "boylenet7 opt-in pre-mapped coherent TX bounce ring depth (0 = tx_urbs default, or power-of-2 16..64)");

static bool xdp_ndo_xmit = true;
module_param(xdp_ndo_xmit, bool, 0444);
MODULE_PARM_DESC(xdp_ndo_xmit, "Advertise ndo_bpf + ndo_xdp_xmit (NETDEV_XDP_ACT_NDO_XMIT) so XDP DEVMAP transit may egress here (default Y; N = legacy, redirects refused). bd-xdp-ring-transit-ctl.py reads this marker");

/* Capability marker read by bd-deploy-usb-dbc-net-dkms.sh before proto_mode=v4 */
MODULE_INFO(dbc_v4_hdr_len, "14");
/* ... and before proto_mode=v5 (16-byte superframe header, wire version 1) */
MODULE_INFO(dbc_v5_sf_hdr_len, "16");

struct usb_dbc_net;
struct dbc_b7_state;

/* p4a tx_sg: SG URB entries = superframe header + skb head/frags */
#define DBC_TX_SG_ENTS		(MAX_SKB_FRAGS + 2U)
/* p4a tx_spsc: completion -> xmit free-slot ring (>= DBC_MAX_URBS, 2^n) */
#define DBC_TX_SPSC_SIZE	64U

struct dbc_urb_slot {
	struct list_head list;
	struct usb_dbc_net *priv;
	struct urb *urb;
	void *buf;
	dma_addr_t dma;
	size_t buf_size;
	unsigned int tx_pkt_bytes;
	unsigned int tx_pkt_count;
	/* v5 RX: page_pool page backing buf (NULL = coherent buffer) */
	struct page *page;
	/* tx_spsc: BQL of a completed URB, settled by the consumer (tx_lock) */
	unsigned int tx_done_bytes;
	unsigned int tx_done_count;
	/* tx_sg: the skb an SG URB maps in place, its header and sg_table */
	struct sk_buff *tx_skb;
	u8 *sg_hdr;
	struct sg_table sg_table;
	struct scatterlist *sg;
};

/*
 * p4a lockless single-producer / single-consumer ring of completed TX
 * slots. Producer: usb_dbc_tx_complete() (the HCD gives back one endpoint's
 * URBs one at a time); consumer: whoever holds tx_lock. Indices are free-
 * running u32 (wrap is harmless: head - tail <= DBC_TX_SPSC_SIZE). The
 * release store of an index publishes everything written before it; the
 * acquire load of the other side's index orders every access after it.
 */
struct dbc_tx_spsc {
	u32 head ____cacheline_aligned_in_smp;	/* producer-owned */
	u32 tail ____cacheline_aligned_in_smp;	/* consumer-owned */
	struct dbc_urb_slot *ent[DBC_TX_SPSC_SIZE];
};

struct usb_dbc_net {
	struct usb_device *udev;
	struct usb_interface *intf;
	struct net_device *netdev;
	struct napi_struct napi;

	u8 ep_in;
	u8 ep_out;
	bool is_v4;
	bool is_v5;
	/* xdp_ndo_xmit latched at probe */
	bool xdp_capable;
	struct bpf_prog __rcu *xdp_prog;
	struct xdp_rxq_info xdp_rxq;
	unsigned int rx_urb_count;
	unsigned int tx_urb_count;
	unsigned int urb_buf_size;

	bool dead;
	bool stopped;
	bool rx_halted;
	bool tx_halted;
	bool tx_epipe_seen;
	bool tx_timer_armed;

	struct usb_anchor rx_anchor;
	struct usb_anchor tx_anchor;

	struct dbc_urb_slot *rx_slots;
	struct dbc_urb_slot *tx_slots;

	spinlock_t rx_lock;
	struct list_head rx_done_list;
	struct list_head rx_parked_list;
	u8 *rx_carry;
	size_t rx_carry_len;
	size_t rx_carry_cap;
	/* NAPI-only: set on a URB error/kill, drops the discontinuous carry */
	bool rx_resync;
	/* NAPI-only (v4): discard IN data through the end of the current TD */
	bool rx_v4_desync;
	/* NAPI-only (v4): a record ended on a full URB, the TD's ZLP is next */
	bool rx_v4_await_zlp;
	/* NAPI-only (v5): discard IN data through the end of the current TD */
	bool rx_v5_desync;
	/* NAPI-only (v5): rx_v5_next_seq holds the seq expected next */
	bool rx_v5_seq_valid;
	u16 rx_v5_next_seq;
	/* NAPI-only: an RX XDP_REDIRECT happened; xdp_do_flush() before completing */
	bool rx_xdp_redirected;

	spinlock_t tx_lock;
	struct list_head tx_free_list;
	struct dbc_urb_slot *tx_staging;
	size_t tx_staging_len;
	unsigned int tx_in_flight;
	struct hrtimer tx_coalesce_timer;
	/* tx_lock: v5 superframe sequence number */
	u16 tx_sf_seq;

	/* v5 RX URB buffers (open..stop); NULL = coherent fallback */
	struct page_pool *rx_pool;
	struct device *rx_dma_dev;
	unsigned int rx_pp_truesize;

	struct work_struct rx_halt_work;
	struct work_struct tx_halt_work;
	struct delayed_work rx_resubmit_work;

	atomic64_t rx_packets;
	atomic64_t rx_bytes;
	atomic64_t rx_errors;
	atomic64_t rx_frame_errors;
	atomic64_t rx_dropped;
	atomic64_t tx_packets;
	atomic64_t tx_bytes;
	atomic64_t tx_errors;
	atomic64_t tx_dropped;
	atomic64_t xdp_pass;
	atomic64_t xdp_drop;
	atomic64_t xdp_redirect;
	atomic64_t xdp_xmit;
	atomic64_t xdp_xmit_err;
	/* p0-integrity v4 RX integrity drops (ethtool -S) */
	atomic64_t rx_short_trunc_drops;
	atomic64_t rx_v4_flag_drops;
	atomic64_t rx_v4_len_mismatch;
	/* v5 v5 superframe counters (ethtool -S) */
	atomic64_t rx_superframes;
	atomic64_t rx_subframes;
	atomic64_t rx_superframe_errors;
	atomic64_t tx_superframes;
	atomic64_t tx_subframes;
	atomic64_t rx_v5_crc_err;
	atomic64_t rx_v5_seq_gaps;
	atomic64_t rx_v5_short_trunc_drops;

	/* p4a: probe-latched v5_crc_mode / tx_spsc / tx_sg */
	u8 v5_crc_mode;
	bool tx_spsc_on;
	bool tx_sg_on;
	struct dbc_tx_spsc tx_done;
	atomic64_t rx_v5_crc_mode_drops;
	atomic64_t tx_spsc_handoffs;
	atomic64_t tx_sg_superframes;
	/* v5 tuning: probe-latched v5 superframe cap and NAPI active state */
	unsigned int v5_tx_sf_max;
	bool napi_enabled;
	/* boylenet6: probe-latched opt-in RX refill batch and TX coalesce byte threshold */
	unsigned int rx_urb_batch;
	unsigned int tx_coalesce_bytes;
	/* boylenet7: opt-in adaptive coalesce, RX zero-copy, TX bounce depth, opaque pcpu state */
	unsigned int adaptive_coalesce;
	unsigned int adaptive_win_us;
	unsigned int rx_zerocopy;
	unsigned int tx_ring_depth;
	struct dbc_b7_state *b7;
	void (*deliver_sf_zc)(struct usb_dbc_net *priv, const u8 *buf,
			      struct dbc_urb_slot *slot);
	unsigned int (*adapt_tick_fn)(struct usb_dbc_net *priv, u32 pkt_len,
				      unsigned int base_us);
	void (*b7_stat_fn)(struct usb_dbc_net *priv, unsigned int stat_id);
};

static void usb_dbc_rx_complete(struct urb *urb);
static void usb_dbc_tx_reap_locked(struct usb_dbc_net *priv);

static inline unsigned int dbc_hdr_len(const struct usb_dbc_net *priv)
{
	if (priv->is_v5)
		return DBC_V5_HDRS_LEN;
	return priv->is_v4 ? DBC_V4_HDR_LEN : DBC_V3_HDR_LEN;
}

/*
 * v3: 55 42 <be16 len> (unchanged, byte-for-byte). v4: the 14-byte
 * dbc_net_v4_hdr with flags, reserved, gso_size and both checksum fields
 * zero (p0-integrity: the L4 checksum is always final before the wire).
 */
static inline void dbc_write_hdr(u8 *dst, bool is_v4, u32 plen)
{
	struct dbc_net_v4_hdr *h;

	if (!is_v4) {
		dst[0] = DBC_FRAME_MAGIC_0;
		dst[1] = DBC_FRAME_V3_MAGIC_1;
		dst[2] = (u8)((plen >> 8) & 0xffU);
		dst[3] = (u8)(plen & 0xffU);
		return;
	}

	h = (struct dbc_net_v4_hdr *)dst;
	h->magic = cpu_to_be16(DBC_NET_V4_MAGIC);
	h->len = cpu_to_be32(plen);
	h->flags = 0;
	h->reserved = 0;
	h->gso_size = 0;
	h->csum_start = 0;
	h->csum_offset = 0;
}

/*
 * p0-integrity fail-closed v4 header gate, identical in body to xhci-dbgnet
 * dbc_net_v4_hdr_check(). 0 = acceptable; -EPROTO = a flag bit is set
 * (F_NEEDS_CSUM or unknown: never install peer checksum state, never
 * fabricate a checksum over received bytes); -EINVAL = a reserved,
 * gso_size or checksum field is non-zero; -EMSGSIZE = length out of range;
 * -EBADMSG = wrong magic.
 */
static int dbc_v4_hdr_check(const struct dbc_net_v4_hdr *h, u32 max_len)
{
	u32 plen = be32_to_cpu(h->len);

	if (be16_to_cpu(h->magic) != DBC_NET_V4_MAGIC)
		return -EBADMSG;
	if (h->flags)
		return -EPROTO;
	if (h->reserved || h->gso_size || h->csum_start || h->csum_offset)
		return -EINVAL;
	if (plen < sizeof(struct iphdr) || plen > max_len)
		return -EMSGSIZE;
	return 0;
}

/*
 * v4 RX: the IP header must describe a packet that fits the record. IPv4
 * needs IHL >= 5 and IHL*4 <= tot_len <= plen; IPv6 needs 40 + payload_len
 * <= plen, and jumbograms (payload_len 0 with a payload) are unsupported.
 * Trailing bytes are tolerated: xhci-dbgnet XDP TX can forward an
 * Ethernet-padded runt, and the IP layer trims it.
 */
static bool dbc_v4_ip_len_ok(const u8 *pkt, u32 plen)
{
	u32 ihl, tot;

	switch (pkt[0] >> 4) {
	case 4:
		ihl = (u32)(pkt[0] & 0x0fU) * 4U;
		tot = get_unaligned_be16(pkt + 2);
		return ihl >= sizeof(struct iphdr) && tot >= ihl && tot <= plen;
	case 6:
		if (plen < sizeof(struct ipv6hdr))
			return false;
		tot = get_unaligned_be16(pkt + 4);
		if (tot == 0)
			return plen == sizeof(struct ipv6hdr);
		return sizeof(struct ipv6hdr) + tot <= plen;
	default:
		return false;
	}
}

/*
 * ---- v5 superframe codec (pure; byte-identical rules in xhci-dbgnet.c) ----
 */

/*
 * CRC-32C of one superframe: body_crc = crc32c(~0U, body [hdr_len,
 * total_len)), then the header with crc32c zeroed. Returns the value stored
 * (big endian) in sf_hdr.crc32c. Same rule as xhci-dbgnet
 * dbc_net_v5_crc_finish().
 */
static u32 dbc_v5_crc_finish(u32 body_crc, const struct dbc_net_v5_sf_hdr *h)
{
	struct dbc_net_v5_sf_hdr z = *h;

	z.crc32c = 0;
	return ~crc32c(body_crc, &z, sizeof(z));
}

/*
 * Superframe header; body_crc covers what crc_mode says (FULL: every byte
 * after it; HDR: dbc_v5_hdr_crc(); OFF: nothing, crc32c written 0). Same
 * rule as xhci-dbgnet dbc_net_v5_put_sf_hdr().
 */
static void dbc_v5_put_sf_hdr(u8 *dst, u16 nr_frames, u32 total_len, u16 seq,
			      u32 body_crc, u8 crc_mode)
{
	struct dbc_net_v5_sf_hdr h;

	h.magic = cpu_to_be16(DBC_NET_V5_MAGIC);
	h.version = crc_mode == DBC_NET_V5_CRC_OFF ? DBC_NET_V5_VERSION_CRC_OFF :
		    crc_mode == DBC_NET_V5_CRC_HDR ? DBC_NET_V5_VERSION_CRC_HDR :
						     DBC_NET_V5_VERSION;
	h.hdr_len = sizeof(h);
	h.nr_frames = cpu_to_be16(nr_frames);
	h.seq = cpu_to_be16(seq);
	h.total_len = cpu_to_be32(total_len);
	h.crc32c = 0;
	if (crc_mode != DBC_NET_V5_CRC_OFF)
		h.crc32c = cpu_to_be32(dbc_v5_crc_finish(body_crc, &h));
	memcpy(dst, &h, sizeof(h));
}

/*
 * HDR-mode body CRC: crc32c(~0U, ...) over each subframe's pad bytes and
 * 12-byte header in order (L3 bytes skipped); -EBADMSG if the walk leaves
 * the superframe. Same rule as xhci-dbgnet dbc_net_v5_hdr_crc().
 */
static int dbc_v5_hdr_crc(const u8 *buf, u32 total, u16 nr, u32 *crc)
{
	u32 c = ~0U, off = DBC_V5_SF_HDR_LEN, end;
	u16 i;

	for (i = 0; i < nr; i++) {
		u32 plen;

		end = DBC_NET_V5_PAD(off) + DBC_V5_SUB_HDR_LEN;
		if (end > total)
			return -EBADMSG;
		c = crc32c(c, buf + off, end - off);
		plen = get_unaligned_be32(buf + end - DBC_V5_SUB_HDR_LEN);
		if (plen > total - end)
			return -EBADMSG;
		off = end + plen;
	}
	*crc = c;
	return 0;
}

/* v5_crc_mode module parameter -> DBC_NET_V5_CRC_*; -EINVAL otherwise */
static int dbc_v5_crc_mode_parse(const char *s)
{
	if (!s || sysfs_streq(s, "full"))
		return DBC_NET_V5_CRC_FULL;
	if (sysfs_streq(s, "hdr"))
		return DBC_NET_V5_CRC_HDR;
	if (sysfs_streq(s, "off"))
		return DBC_NET_V5_CRC_OFF;
	return -EINVAL;
}

/* Wire version byte -> DBC_NET_V5_CRC_*; -1 for any other version */
static int dbc_v5_crc_mode_of(u8 version)
{
	switch (version) {
	case DBC_NET_V5_VERSION:
		return DBC_NET_V5_CRC_FULL;
	case DBC_NET_V5_VERSION_CRC_HDR:
		return DBC_NET_V5_CRC_HDR;
	case DBC_NET_V5_VERSION_CRC_OFF:
		return DBC_NET_V5_CRC_OFF;
	default:
		return -1;
	}
}

static void dbc_v5_put_sub_hdr(u8 *dst, u32 len, u8 flags, u8 gso_type,
			       u16 gso_size, u16 csum_start, u16 csum_offset)
{
	struct dbc_net_v5_sub_hdr *s = (struct dbc_net_v5_sub_hdr *)dst;

	s->len = cpu_to_be32(len);
	s->flags = flags;
	s->gso_type = gso_type;
	s->gso_size = cpu_to_be16(gso_size);
	s->csum_start = cpu_to_be16(csum_start);
	s->csum_offset = cpu_to_be16(csum_offset);
}

/* TSO metadata rule; same as xhci-dbgnet dbc_net_v5_gso_ok() */
static bool dbc_v5_gso_ok(const u8 *l3, u32 plen, u8 flags, u8 gso_type,
			  u16 gso_size, u16 csum_start, u16 csum_offset)
{
	u32 l4, thlen;

	if (!(flags & DBC_NET_V5_F_NEEDS_CSUM) ||
	    gso_size < DBC_NET_V5_MIN_GSO_SIZE ||
	    csum_offset != DBC_NET_V5_TCP_CSUM_OFF ||
	    plen < sizeof(struct iphdr))
		return false;

	switch (gso_type) {
	case DBC_NET_V5_GSO_TCPV4:
		if ((l3[0] >> 4) != 4 || l3[9] != IPPROTO_TCP)
			return false;
		l4 = (u32)(l3[0] & 0x0fU) * 4U;
		if (l4 < sizeof(struct iphdr))
			return false;
		break;
	case DBC_NET_V5_GSO_TCPV6:
		if (plen < sizeof(struct ipv6hdr) || (l3[0] >> 4) != 6 ||
		    l3[6] != IPPROTO_TCP)
			return false;
		l4 = sizeof(struct ipv6hdr);
		break;
	default:
		return false;
	}

	if (csum_start != l4 || l4 + sizeof(struct tcphdr) > plen)
		return false;
	thlen = (u32)(l3[l4 + 12] >> 4) * 4U;
	return thlen >= sizeof(struct tcphdr) && l4 + thlen < plen;
}

/*
 * IP length of a v5 subframe: IPv4 IHL >= 5 and IHL*4 <= tot_len, IPv6
 * payload_len != 0 (no jumbograms) unless the packet is a bare 40-byte
 * header; a TSO subframe is exactly its IP length, a single packet may carry
 * trailing bytes (Ethernet-padded runt) but never fewer than its IP length.
 * Same rule as xhci-dbgnet dbc_net_v5_ip_len_ok().
 */
static bool dbc_v5_ip_len_ok(const u8 *l3, u32 plen, bool gso)
{
	u32 ihl, tot;

	if ((l3[0] >> 4) == 4) {
		ihl = (u32)(l3[0] & 0x0fU) * 4U;
		tot = get_unaligned_be16(l3 + 2);
		if (ihl < sizeof(struct iphdr) || tot < ihl)
			return false;
	} else {
		tot = get_unaligned_be16(l3 + 4);
		if (tot == 0)
			return !gso && plen == sizeof(struct ipv6hdr);
		tot += sizeof(struct ipv6hdr);
	}
	return gso ? tot == plen : tot <= plen;
}

/* One v5 subframe; same rule as xhci-dbgnet dbc_net_v5_sub_ok() */
static bool dbc_v5_sub_ok(const struct dbc_net_v5_sub_hdr *sh, const u8 *l3,
			  u32 plen)
{
	u16 csum_start = be16_to_cpu(sh->csum_start);
	u16 csum_offset = be16_to_cpu(sh->csum_offset);
	u16 gso_size = be16_to_cpu(sh->gso_size);
	u8 flags = sh->flags;

	if ((flags & ~DBC_NET_V5_F_MASK) || plen < sizeof(struct iphdr))
		return false;
	switch (l3[0] >> 4) {
	case 4:
		break;
	case 6:
		if (plen < sizeof(struct ipv6hdr))
			return false;
		break;
	default:
		return false;
	}
	if (!dbc_v5_ip_len_ok(l3, plen, flags & DBC_NET_V5_F_GSO))
		return false;

	if (flags & DBC_NET_V5_F_GSO) {
		if (plen > DBC_NET_V5_MAX_L3 ||
		    !dbc_v5_gso_ok(l3, plen, flags, sh->gso_type, gso_size,
				   csum_start, csum_offset))
			return false;
	} else if ((flags & DBC_NET_V5_F_GSO_ECN) || sh->gso_type || gso_size ||
		   plen > DBC_MAX_MTU) {
		return false;
	}

	/*
	 * p0-integrity: F_NEEDS_CSUM only rides with F_GSO (checked above by
	 * dbc_v5_gso_ok()); a non-GSO subframe carries a finished L4 checksum
	 * and all-zero checksum fields.
	 */
	if (flags & DBC_NET_V5_F_GSO)
		return true;
	return !(flags & DBC_NET_V5_F_NEEDS_CSUM) && !csum_start &&
	       !csum_offset;
}

/*
 * Whole-superframe validation before any delivery; same contract as
 * xhci-dbgnet dbc_net_v5_sf_check(): total_len (complete, CRC32C and
 * structure valid), 0 (incomplete: truncated at a transfer end), -EILSEQ
 * (CRC32C mismatch), -EPROTO (CRC mode weaker than crc_accept, this end's
 * v5_crc_mode), -EBADMSG (any other violation).
 */
static int dbc_v5_sf_check(const u8 *buf, u32 avail, u8 crc_accept)
{
	struct dbc_net_v5_sf_hdr h;
	u32 total, off, end, c;
	int mode;
	u16 nr, i;

	if (avail < sizeof(h))
		return 0;
	memcpy(&h, buf, sizeof(h));
	mode = dbc_v5_crc_mode_of(h.version);
	if (be16_to_cpu(h.magic) != DBC_NET_V5_MAGIC || mode < 0 ||
	    h.hdr_len != sizeof(h))
		return -EBADMSG;

	nr = be16_to_cpu(h.nr_frames);
	total = be32_to_cpu(h.total_len);
	if (!nr || nr > DBC_NET_V5_MAX_SUBFRAMES ||
	    total < DBC_V5_HDRS_LEN + sizeof(struct iphdr) ||
	    total > DBC_NET_V5_MAX_SF)
		return -EBADMSG;
	if (total > avail)
		return 0;
	/* p4a: never trust coverage weaker than this end's own mode */
	if (mode > crc_accept)
		return -EPROTO;
	if (mode == DBC_NET_V5_CRC_FULL) {
		/* Every byte is covered before any subframe header is trusted */
		if (be32_to_cpu(h.crc32c) !=
		    dbc_v5_crc_finish(crc32c(~0U, buf + sizeof(h),
					     total - sizeof(h)), &h))
			return -EILSEQ;
	} else if (mode == DBC_NET_V5_CRC_HDR) {
		if (dbc_v5_hdr_crc(buf, total, nr, &c))
			return -EBADMSG;
		if (be32_to_cpu(h.crc32c) != dbc_v5_crc_finish(c, &h))
			return -EILSEQ;
	} else if (h.crc32c) {
		return -EBADMSG;
	}

	off = sizeof(h);
	for (i = 0; i < nr; i++) {
		struct dbc_net_v5_sub_hdr sh;
		u32 plen;

		end = DBC_NET_V5_PAD(off);
		if (end > total)
			return -EBADMSG;
		for (; off < end; off++) {
			if (buf[off])
				return -EBADMSG;
		}
		if (off + sizeof(sh) > total)
			return -EBADMSG;
		memcpy(&sh, buf + off, sizeof(sh));
		off += sizeof(sh);
		plen = be32_to_cpu(sh.len);
		if (plen > total - off || !dbc_v5_sub_ok(&sh, buf + off, plen) ||
		    (mode != DBC_NET_V5_CRC_FULL && sh.flags))
			return -EBADMSG;
		off += plen;
	}

	return off == total ? (int)total : -EBADMSG;
}

/* v5 TSO: skb GSO -> subframe fields (checksum metadata already accepted) */
static int dbc_v5_gso_wire(const struct sk_buff *skb, u8 *flags, u8 *gso_type,
			   u16 *gso_size)
{
	const struct skb_shared_info *si = skb_shinfo(skb);
	unsigned int t = si->gso_type;

	if (!(*flags & DBC_NET_V5_F_NEEDS_CSUM) ||
	    (t & ~(SKB_GSO_TCPV4 | SKB_GSO_TCPV6 | SKB_GSO_TCP_ECN |
		   SKB_GSO_TCP_FIXEDID | SKB_GSO_DODGY)) ||
	    si->gso_size < DBC_NET_V5_MIN_GSO_SIZE)
		return -EPROTONOSUPPORT;
	if (t & SKB_GSO_TCPV4)
		*gso_type = DBC_NET_V5_GSO_TCPV4;
	else if (t & SKB_GSO_TCPV6)
		*gso_type = DBC_NET_V5_GSO_TCPV6;
	else
		return -EPROTONOSUPPORT;
	*flags |= DBC_NET_V5_F_GSO;
	if (t & SKB_GSO_TCP_ECN)
		*flags |= DBC_NET_V5_F_GSO_ECN;
	*gso_size = si->gso_size;
	return 0;
}

/*
 * A v5 TSO skb the peer's dbc_v5_gso_ok() accepts (TCPv4, or TCPv6 with no
 * extension headers; MSS >= DBC_NET_V5_MIN_GSO_SIZE); same rule as
 * xhci-dbgnet dbc_net_v5_gso_skb_ok().
 */
static bool dbc_v5_gso_skb_ok(const struct sk_buff *skb)
{
	const struct skb_shared_info *si = skb_shinfo(skb);

	if ((si->gso_type & ~(SKB_GSO_TCPV4 | SKB_GSO_TCPV6 | SKB_GSO_TCP_ECN |
			      SKB_GSO_TCP_FIXEDID | SKB_GSO_DODGY)) ||
	    !(si->gso_type & (SKB_GSO_TCPV4 | SKB_GSO_TCPV6)) ||
	    si->gso_size < DBC_NET_V5_MIN_GSO_SIZE)
		return false;
	return !(si->gso_type & SKB_GSO_TCPV6) ||
	       skb_transport_offset(skb) - skb_network_offset(skb) ==
	       (int)sizeof(struct ipv6hdr);
}

/* Rebuild the peer's TSO skb; DODGY makes TCP GSO re-validate it */
static void usb_dbc_v5_rx_set_gso(struct sk_buff *skb,
				  const struct dbc_rx_meta *m)
{
	struct skb_shared_info *si = skb_shinfo(skb);

	si->gso_size = m->gso_size;
	si->gso_type = (m->gso_type == DBC_NET_V5_GSO_TCPV6 ? SKB_GSO_TCPV6 :
			SKB_GSO_TCPV4) | SKB_GSO_DODGY;
	if (m->flags & DBC_NET_V5_F_GSO_ECN)
		si->gso_type |= SKB_GSO_TCP_ECN;
	si->gso_segs = 0;
}

/*
 * ndo_xdp_xmit input contract: every native-XDP ingress in the ring
 * (xhci-dbgnet, and usb_dbc_net's own RX program) presents an Ethernet
 * frame. Strip the 14-byte Ethernet header and return the L3 span, trimmed
 * to the IP length (drops Ethernet min-frame padding). Rejects non-IP
 * ethertypes, a version nibble that disagrees with the ethertype, and IP
 * lengths that overrun the frame.
 */
static int dbc_xdp_frame_l3(const u8 *data, u32 len, u32 *l3_len)
{
	const u8 *ip;
	u32 avail;
	u16 proto;

	if (len < ETH_HLEN + sizeof(struct iphdr))
		return -EINVAL;

	proto = ((u16)data[12] << 8) | data[13];
	ip = data + ETH_HLEN;
	avail = len - ETH_HLEN;

	if (proto == ETH_P_IP) {
		u32 ihl = (u32)(ip[0] & 0x0fU) * 4U;
		u32 tot = ((u32)ip[2] << 8) | ip[3];

		if ((ip[0] >> 4) != 4 || ihl < sizeof(struct iphdr) ||
		    tot < ihl || tot > avail)
			return -EINVAL;
		*l3_len = tot;
		return 0;
	}

	if (proto == ETH_P_IPV6) {
		u32 tot;

		if (avail < sizeof(struct ipv6hdr) || (ip[0] >> 4) != 6)
			return -EINVAL;
		tot = (u32)sizeof(struct ipv6hdr) + (((u32)ip[4] << 8) | ip[5]);
		if (tot > avail)
			return -EINVAL;
		*l3_len = tot;
		return 0;
	}

	return -EPROTONOSUPPORT;
}

static int usb_dbc_submit_rx_slot(struct usb_dbc_net *priv,
				    struct dbc_urb_slot *slot,
				    gfp_t mem_flags)
{
	int ret;

	if (READ_ONCE(priv->stopped) || READ_ONCE(priv->dead) ||
	    READ_ONCE(priv->rx_halted))
		return -ESHUTDOWN;

	usb_fill_bulk_urb(slot->urb, priv->udev,
			  usb_rcvbulkpipe(priv->udev, priv->ep_in),
			  slot->buf, slot->buf_size,
			  usb_dbc_rx_complete, slot);
	slot->urb->transfer_dma = slot->dma;
	slot->urb->transfer_flags |= URB_NO_TRANSFER_DMA_MAP;

	usb_anchor_urb(slot->urb, &priv->rx_anchor);
	ret = usb_submit_urb(slot->urb, mem_flags);
	if (ret < 0) {
		usb_unanchor_urb(slot->urb);
		if (ret == -ENODEV || ret == -ESHUTDOWN) {
			WRITE_ONCE(priv->dead, true);
			netif_carrier_off(priv->netdev);
		}
	}
	return ret;
}

static void usb_dbc_park_rx_slot(struct usb_dbc_net *priv,
				 struct dbc_urb_slot *slot)
{
	unsigned long flags;

	spin_lock_irqsave(&priv->rx_lock, flags);
	list_add_tail(&slot->list, &priv->rx_parked_list);
	spin_unlock_irqrestore(&priv->rx_lock, flags);
}

static void usb_dbc_resubmit_parked_rx(struct usb_dbc_net *priv, gfp_t mem_flags)
{
	LIST_HEAD(local_list);
	struct dbc_urb_slot *slot, *tmp;
	unsigned long flags;
	bool need_retry = false;

	if (READ_ONCE(priv->stopped) || READ_ONCE(priv->dead) ||
	    READ_ONCE(priv->rx_halted))
		return;

	spin_lock_irqsave(&priv->rx_lock, flags);
	list_splice_tail_init(&priv->rx_parked_list, &local_list);
	spin_unlock_irqrestore(&priv->rx_lock, flags);

	list_for_each_entry_safe(slot, tmp, &local_list, list) {
		int err;

		list_del_init(&slot->list);
		err = usb_dbc_submit_rx_slot(priv, slot, mem_flags);
		if (err < 0) {
			usb_dbc_park_rx_slot(priv, slot);
			if (err != -ENODEV && err != -ESHUTDOWN &&
			    !READ_ONCE(priv->stopped) && !READ_ONCE(priv->dead))
				need_retry = true;
		}
	}

	if (need_retry && !READ_ONCE(priv->stopped) && !READ_ONCE(priv->dead))
		schedule_delayed_work(&priv->rx_resubmit_work, msecs_to_jiffies(20));
}

static void usb_dbc_rx_resubmit_work(struct work_struct *work)
{
	struct usb_dbc_net *priv = container_of(work, struct usb_dbc_net,
						rx_resubmit_work.work);

	usb_dbc_resubmit_parked_rx(priv, GFP_KERNEL);
}

static void usb_dbc_rx_halt_work(struct work_struct *work)
{
	struct usb_dbc_net *priv = container_of(work, struct usb_dbc_net, rx_halt_work);
	unsigned long flags;
	bool more_done;
	int ret;

	if (READ_ONCE(priv->dead) || READ_ONCE(priv->stopped))
		return;

	/*
	 * Stop rx_resubmit_work from racing usb_kill_anchored_urbs() while
	 * rx_halted is true, wait for any active NAPI poll with a stop-aware
	 * exit (never napi_synchronize(), which deadlocks against napi_disable),
	 * then drain all anchored RX URBs before clearing endpoint halt.
	 */
	cancel_delayed_work_sync(&priv->rx_resubmit_work);
	while (test_bit(NAPI_STATE_SCHED, &priv->napi.state)) {
		if (READ_ONCE(priv->stopped) || READ_ONCE(priv->dead))
			return;
		msleep(1);
	}
	usb_kill_anchored_urbs(&priv->rx_anchor);
	while (test_bit(NAPI_STATE_SCHED, &priv->napi.state)) {
		if (READ_ONCE(priv->stopped) || READ_ONCE(priv->dead))
			return;
		msleep(1);
	}
	cancel_delayed_work_sync(&priv->rx_resubmit_work);

	if (READ_ONCE(priv->dead) || READ_ONCE(priv->stopped))
		return;

	ret = usb_clear_halt(priv->udev, usb_rcvbulkpipe(priv->udev, priv->ep_in));
	if (ret < 0 && ret != -ENODEV && ret != -ESHUTDOWN)
		netdev_warn(priv->netdev, "usb_clear_halt(IN 0x%02x) failed: %d\n",
			    priv->ep_in, ret);

	spin_lock_irqsave(&priv->rx_lock, flags);
	WRITE_ONCE(priv->rx_halted, false);
	more_done = !list_empty(&priv->rx_done_list);
	spin_unlock_irqrestore(&priv->rx_lock, flags);

	usb_dbc_resubmit_parked_rx(priv, GFP_KERNEL);
	if (more_done && !READ_ONCE(priv->stopped) && !READ_ONCE(priv->dead)) {
		local_bh_disable();
		napi_schedule(&priv->napi);
		local_bh_enable();
	}
}

static void usb_dbc_tx_complete(struct urb *urb);

/* Caller holds priv->tx_lock */
static int dbc_submit_tx_locked(struct usb_dbc_net *priv,
				struct dbc_urb_slot *slot,
				size_t len)
{
	int ret;

	if (unlikely(READ_ONCE(priv->stopped) || READ_ONCE(priv->dead) ||
		     READ_ONCE(priv->tx_halted))) {
		netdev_completed_queue(priv->netdev, slot->tx_pkt_count,
				       slot->tx_pkt_bytes);
		atomic64_add(slot->tx_pkt_count, &priv->tx_dropped);
		slot->tx_pkt_bytes = 0;
		slot->tx_pkt_count = 0;
		list_add_tail(&slot->list, &priv->tx_free_list);
		return -ESHUTDOWN;
	}

	/*
	 * v5: the staged subframes become one superframe here, at submit; its
	 * CRC32C is computed once, before the URB is handed to the HCD, over
	 * what v5_crc_mode covers (p4a; FULL = every byte).
	 */
	if (priv->is_v5) {
		u32 body_crc = 0;

		if (priv->v5_crc_mode == DBC_NET_V5_CRC_FULL)
			body_crc = crc32c(~0U, (u8 *)slot->buf + DBC_V5_SF_HDR_LEN,
					  len - DBC_V5_SF_HDR_LEN);
		else if (priv->v5_crc_mode == DBC_NET_V5_CRC_HDR)
			/* cannot fail: this end staged the subframes */
			(void)dbc_v5_hdr_crc(slot->buf, (u32)len,
					     (u16)slot->tx_pkt_count, &body_crc);
		dbc_v5_put_sf_hdr(slot->buf, (u16)slot->tx_pkt_count, (u32)len,
				  priv->tx_sf_seq, body_crc,
				  priv->v5_crc_mode);
	}

	usb_fill_bulk_urb(slot->urb, priv->udev,
			  usb_sndbulkpipe(priv->udev, priv->ep_out),
			  slot->buf, (int)len,
			  usb_dbc_tx_complete, slot);
	slot->urb->transfer_dma = slot->dma;
	/* p4a: a slot last used for an SG URB (tx_sg) goes linear again */
	slot->urb->sg = NULL;
	slot->urb->num_sgs = 0;
	slot->urb->num_mapped_sgs = 0;
	/*
	 * URB_ZERO_PACKET: a burst of exactly N x wMaxPacketSize bytes must be
	 * terminated by a ZLP, or the target's larger RX TRB never completes
	 * and the frame stalls until unrelated traffic arrives.
	 */
	slot->urb->transfer_flags |= URB_NO_TRANSFER_DMA_MAP | URB_ZERO_PACKET;

	usb_anchor_urb(slot->urb, &priv->tx_anchor);
	ret = usb_submit_urb(slot->urb, GFP_ATOMIC);
	if (ret < 0) {
		usb_unanchor_urb(slot->urb);
		netdev_completed_queue(priv->netdev, slot->tx_pkt_count,
				       slot->tx_pkt_bytes);
		atomic64_add(slot->tx_pkt_count, &priv->tx_dropped);
		slot->tx_pkt_bytes = 0;
		slot->tx_pkt_count = 0;
		list_add_tail(&slot->list, &priv->tx_free_list);
		if (ret == -ENODEV || ret == -ESHUTDOWN) {
			WRITE_ONCE(priv->dead, true);
			netif_carrier_off(priv->netdev);
		}
		return ret;
	}

	if (priv->is_v5) {
		priv->tx_sf_seq++;
		atomic64_inc(&priv->tx_superframes);
		atomic64_add(slot->tx_pkt_count, &priv->tx_subframes);
	}
	if (priv->b7_stat_fn)
		priv->b7_stat_fn(priv, DBC_B7_STAT_TX_BOUNCE_HIT);
	priv->tx_in_flight++;
	return 0;
}

static void usb_dbc_tx_halt_work(struct work_struct *work)
{
	struct usb_dbc_net *priv = container_of(work, struct usb_dbc_net, tx_halt_work);
	unsigned long flags;
	int ret;

	if (READ_ONCE(priv->dead) || READ_ONCE(priv->stopped))
		return;

	netif_tx_stop_all_queues(priv->netdev);
	spin_lock_irqsave(&priv->tx_lock, flags);
	WRITE_ONCE(priv->tx_halted, true);
	spin_unlock_irqrestore(&priv->tx_lock, flags);

	/* Drain all queued OUT URBs before usb_clear_halt() */
	usb_kill_anchored_urbs(&priv->tx_anchor);

	if (READ_ONCE(priv->dead) || READ_ONCE(priv->stopped))
		return;

	ret = usb_clear_halt(priv->udev, usb_sndbulkpipe(priv->udev, priv->ep_out));
	if (ret < 0 && ret != -ENODEV && ret != -ESHUTDOWN)
		netdev_warn(priv->netdev, "usb_clear_halt(OUT 0x%02x) failed: %d\n",
			    priv->ep_out, ret);

	spin_lock_irqsave(&priv->tx_lock, flags);
	usb_dbc_tx_reap_locked(priv);
	WRITE_ONCE(priv->tx_halted, false);
	priv->tx_epipe_seen = false;
	if (!READ_ONCE(priv->stopped) && !READ_ONCE(priv->dead)) {
		if (priv->tx_staging && priv->tx_staging_len > 0) {
			struct dbc_urb_slot *pending = priv->tx_staging;
			size_t plen = priv->tx_staging_len;

			priv->tx_staging = NULL;
			priv->tx_staging_len = 0;
			dbc_submit_tx_locked(priv, pending, plen);
		}
		if (!list_empty(&priv->tx_free_list))
			netif_wake_queue(priv->netdev);
	}
	spin_unlock_irqrestore(&priv->tx_lock, flags);
}

static void usb_dbc_rx_complete(struct urb *urb)
{
	struct dbc_urb_slot *slot = urb->context;
	struct usb_dbc_net *priv = slot->priv;
	unsigned long flags;

	if (READ_ONCE(priv->stopped) || READ_ONCE(priv->dead))
		return;

	if (urb->status == -ENODEV || urb->status == -ESHUTDOWN) {
		WRITE_ONCE(priv->dead, true);
		netif_carrier_off(priv->netdev);
		return;
	}

	if (urb->status == -ENOENT || urb->status == -ECONNRESET) {
		/*
		 * Killed mid-transfer with partial data: hand the slot to NAPI in
		 * stream order so it drops the now-discontinuous carry before any
		 * later URB is parsed (NAPI then parks or resubmits it).
		 */
		if (urb->actual_length > 0) {
			spin_lock_irqsave(&priv->rx_lock, flags);
			list_add_tail(&slot->list, &priv->rx_done_list);
			spin_unlock_irqrestore(&priv->rx_lock, flags);
			napi_schedule(&priv->napi);
			return;
		}
		if (READ_ONCE(priv->rx_halted))
			usb_dbc_park_rx_slot(priv, slot);
		return;
	}

	spin_lock_irqsave(&priv->rx_lock, flags);
	list_add_tail(&slot->list, &priv->rx_done_list);
	spin_unlock_irqrestore(&priv->rx_lock, flags);

	/* xHCI HCD_BH completes in system_bh_wq with IRQs enabled -> never _irqoff */
	napi_schedule(&priv->napi);
}

static inline unsigned int usb_dbc_xdp_truesize(u32 plen)
{
	return SKB_DATA_ALIGN(XDP_PACKET_HEADROOM + ETH_HLEN + plen) +
	       SKB_DATA_ALIGN(sizeof(struct skb_shared_info));
}

static inline bool usb_dbc_xdp_len_ok(u32 plen)
{
	return usb_dbc_xdp_truesize(plen) <= DBC_XDP_FRAG_MAX;
}

static int usb_dbc_xdp_stage_locked(struct usb_dbc_net *priv,
				    const u8 *data, u32 len);
static void usb_dbc_xdp_flush_locked(struct usb_dbc_net *priv, bool flush);

/*
 * Run the attached XDP program on one received L3 packet (NAPI, under
 * rcu_read_lock). The packet is copied once -- the same single copy the skb
 * path makes -- into a page frag behind a synthetic Ethernet header, so the
 * Ethernet-parsing transit program sees the view it gets on xhci-dbgnet.
 * Every frame either runs the program or is dropped; nothing bypasses an
 * attached program. Frames carry the sender's final L4 checksum (p0-integrity:
 * no checksum is ever computed over received bytes here).
 */
/*
 * Phase 5 RX delivery: coalesce TCP/UDP segments via napi_gro_receive() while
 * NAPI is active; safely fall back to netif_rx() otherwise.
 */
static inline void usb_dbc_rx_deliver_skb(struct usb_dbc_net *priv,
					  struct sk_buff *skb)
{
	if (likely(READ_ONCE(priv->napi_enabled)))
		napi_gro_receive(&priv->napi, skb);
	else
		netif_rx(skb);
}

static void usb_dbc_rx_xdp(struct usb_dbc_net *priv, struct bpf_prog *prog,
			   const u8 *pkt, u32 plen, __be16 proto)
{
	struct net_device *dev = priv->netdev;
	unsigned int truesize;
	struct sk_buff *skb;
	struct xdp_buff xdp;
	struct ethhdr *eth;
	unsigned long irqf;
	u8 *buf, *l3;
	u32 act, len;
	int rc;

	if (unlikely(!usb_dbc_xdp_len_ok(plen))) {
		atomic64_inc(&priv->rx_dropped);
		return;
	}
	truesize = usb_dbc_xdp_truesize(plen);
	buf = napi_alloc_frag(truesize);
	if (unlikely(!buf)) {
		atomic64_inc(&priv->rx_dropped);
		return;
	}

	eth = (struct ethhdr *)(buf + XDP_PACKET_HEADROOM);
	memset(eth, 0, 2 * ETH_ALEN);
	eth->h_proto = proto;
	l3 = (u8 *)(eth + 1);
	memcpy(l3, pkt, plen);

	xdp_init_buff(&xdp, truesize, &priv->xdp_rxq);
	xdp_prepare_buff(&xdp, buf, XDP_PACKET_HEADROOM, ETH_HLEN + plen, false);

	act = bpf_prog_run_xdp(prog, &xdp);
	switch (act) {
	case XDP_PASS:
		atomic64_inc(&priv->xdp_pass);
		break;
	case XDP_TX:
		spin_lock_irqsave(&priv->tx_lock, irqf);
		rc = -ENETDOWN;
		if (!READ_ONCE(priv->stopped) && !READ_ONCE(priv->dead) &&
		    !READ_ONCE(priv->tx_halted)) {
			rc = usb_dbc_xdp_stage_locked(priv, xdp.data,
						      (u32)(xdp.data_end - xdp.data));
			usb_dbc_xdp_flush_locked(priv, true);
		}
		spin_unlock_irqrestore(&priv->tx_lock, irqf);
		if (rc) {
			atomic64_inc(&priv->xdp_xmit_err);
			atomic64_inc(&priv->tx_dropped);
		} else {
			atomic64_inc(&priv->xdp_xmit);
		}
		skb_free_frag(buf);
		return;
	case XDP_REDIRECT:
		if (likely(!xdp_do_redirect(dev, &xdp, prog))) {
			atomic64_inc(&priv->xdp_redirect);
			priv->rx_xdp_redirected = true;
			return;
		}
		atomic64_inc(&priv->rx_dropped);
		skb_free_frag(buf);
		return;
	default:
		bpf_warn_invalid_xdp_action(dev, prog, act);
		fallthrough;
	case XDP_ABORTED:
		trace_xdp_exception(dev, prog, act);
		fallthrough;
	case XDP_DROP:
		atomic64_inc(&priv->xdp_drop);
		atomic64_inc(&priv->rx_dropped);
		skb_free_frag(buf);
		return;
	}

	/* XDP_PASS: the program may have moved data/data_end or rewritten L2 */
	len = (u32)(xdp.data_end - xdp.data);
	skb = napi_build_skb(buf, truesize);
	if (unlikely(!skb)) {
		skb_free_frag(buf);
		atomic64_inc(&priv->rx_dropped);
		return;
	}
	skb_reserve(skb, (int)((u8 *)xdp.data - buf));
	skb_put(skb, len);

	if (unlikely(len < ETH_HLEN + sizeof(struct iphdr)))
		goto bad_pass;
	eth = (struct ethhdr *)skb->data;
	proto = eth->h_proto;
	skb_pull(skb, ETH_HLEN);
	if (!((proto == htons(ETH_P_IP) && (skb->data[0] >> 4) == 4) ||
	      (proto == htons(ETH_P_IPV6) && (skb->data[0] >> 4) == 6 &&
	       skb->len >= sizeof(struct ipv6hdr))))
		goto bad_pass;

	skb_reset_mac_header(skb);
	/* napi_build_skb() leaves skb->dev NULL (napi_alloc_skb() sets it) */
	skb->dev = dev;
	skb->protocol = proto;
	skb->ip_summed = CHECKSUM_NONE;
	napi_gro_receive(&priv->napi, skb);
	atomic64_inc(&priv->rx_packets);
	atomic64_add(len - ETH_HLEN, &priv->rx_bytes);
	return;

bad_pass:
	/* An L3 device can only deliver IP; the program rewrote the frame */
	atomic64_inc(&priv->rx_errors);
	kfree_skb(skb);
}

/*
 * Deliver one received L3 packet as CHECKSUM_NONE: the stack verifies the
 * sender's L4 checksum, so bytes damaged on the link are dropped by TCP/UDP
 * rather than accepted under a receiver-computed checksum. m is NULL for
 * v3/v4; v5 passes its subframe metadata, where only a CRC32C-verified TSO
 * subframe (m->gso_type) is rebuilt as CHECKSUM_PARTIAL + GSO.
 */
static void usb_dbc_deliver_l3(struct usb_dbc_net *priv, const u8 *pkt,
			       u32 plen, const struct dbc_rx_meta *m)
{
	struct bpf_prog *prog;
	struct sk_buff *skb;
	__be16 proto;
	u8 ver;

	if (unlikely(plen < sizeof(struct iphdr))) {
		atomic64_inc(&priv->rx_errors);
		return;
	}

	ver = pkt[0] >> 4;
	if (ver == 4) {
		proto = htons(ETH_P_IP);
	} else if (ver == 6) {
		if (unlikely(plen < sizeof(struct ipv6hdr))) {
			atomic64_inc(&priv->rx_errors);
			return;
		}
		proto = htons(ETH_P_IPV6);
	} else {
		atomic64_inc(&priv->rx_errors);
		return;
	}

	/* A v5 TSO superframe is one skb for the stack, never an XDP frame */
	prog = rcu_dereference(priv->xdp_prog);
	if (prog && !(m && m->gso_type)) {
		usb_dbc_rx_xdp(priv, prog, pkt, plen, proto);
		return;
	}

	skb = napi_alloc_skb(&priv->napi, plen);
	if (unlikely(!skb)) {
		atomic64_inc(&priv->rx_dropped);
		return;
	}

	skb_put_data(skb, pkt, plen);
	skb_reset_mac_header(skb);
	skb->protocol = proto;
	skb->ip_summed = CHECKSUM_NONE;
	/*
	 * v5 TSO only: rebuild the sender's partial checksum and GSO state. The
	 * whole superframe passed its CRC32C (dbc_v5_sf_check()) before any
	 * delivery, so no corrupted byte reaches the GSO/TCP code; every other
	 * frame stays CHECKSUM_NONE and the stack verifies its L4 checksum.
	 */
	if (m && m->gso_type) {
		if (unlikely(!skb_partial_csum_set(skb, m->csum_start,
						   m->csum_offset))) {
			atomic64_inc(&priv->rx_errors);
			kfree_skb(skb);
			return;
		}
		usb_dbc_v5_rx_set_gso(skb, m);
	}
	usb_dbc_rx_deliver_skb(priv, skb);
	atomic64_inc(&priv->rx_packets);
	atomic64_add(plen, &priv->rx_bytes);
}

static void usb_dbc_deliver_packet(struct usb_dbc_net *priv,
				   const u8 *pkt, u32 plen)
{
	usb_dbc_deliver_l3(priv, pkt, plen, NULL);
}

/*
 * v5 zero-copy delivery of a superframe's last subframe straight from the
 * page_pool page under the URB: the IP/TCP headers (and, for TSO, the
 * checksum field) are copied into a small linear head, the rest becomes a
 * page frag, and the page returns to the pool when the stack frees the skb
 * (skb_mark_for_recycle). Page ownership: slot->page is replaced by a fresh
 * pool page ONLY after the old page has been attached to the skb with
 * skb_add_rx_frag(); every path that returns false leaves slot->page (and
 * the URB buffer) untouched and recycles anything it allocated. Without a
 * fresh page (or below DBC_V5_RX_ZC_MIN, where a 64 KiB truesize would bloat
 * socket accounting, or with an XDP program that needs the copy, or with
 * nothing left for a frag) the caller copies instead.
 */
static bool usb_dbc_v5_rx_zc(struct usb_dbc_net *priv, struct dbc_urb_slot *slot,
			     u32 l3_off, u32 plen, const struct dbc_rx_meta *m)
{
	struct page *page = slot->page;
	struct page *fresh;
	struct sk_buff *skb;
	const u8 *l3;
	u32 hlen;

	if (!page || plen < DBC_V5_RX_ZC_MIN ||
	    (rcu_access_pointer(priv->xdp_prog) && !m->gso_type))
		return false;

	hlen = DBC_V5_RX_HDR_COPY;
	if (m->gso_type)
		hlen = max_t(u32, hlen, (u32)m->csum_start + m->csum_offset +
				   sizeof(__sum16));
	/* The old page must end up in the skb: never swap it out otherwise */
	if (hlen >= plen)
		return false;

	fresh = page_pool_dev_alloc_pages(priv->rx_pool);
	if (!fresh)
		return false;
	skb = napi_alloc_skb(&priv->napi, hlen);
	if (unlikely(!skb)) {
		page_pool_recycle_direct(priv->rx_pool, fresh);
		return false;
	}

	l3 = (const u8 *)slot->buf + l3_off;
	skb_put_data(skb, l3, hlen);
	skb_add_rx_frag(skb, 0, page, (int)(l3_off + hlen),
			(int)(plen - hlen), priv->rx_pp_truesize);
	skb_mark_for_recycle(skb);
	/* The skb owns the old page now; the URB is re-armed on the fresh one */
	slot->page = fresh;
	slot->buf = page_address(fresh);
	slot->dma = page_pool_get_dma_addr(fresh);

	skb_reset_mac_header(skb);
	skb->protocol = (skb->data[0] >> 4) == 6 ? htons(ETH_P_IPV6) :
						   htons(ETH_P_IP);
	skb->ip_summed = CHECKSUM_NONE;
	if (m->gso_type) {
		if (unlikely(!skb_partial_csum_set(skb, m->csum_start,
						   m->csum_offset))) {
			atomic64_inc(&priv->rx_errors);
			kfree_skb(skb);
			return true;
		}
		usb_dbc_v5_rx_set_gso(skb, m);
	}

	usb_dbc_rx_deliver_skb(priv, skb);
	atomic64_inc(&priv->rx_packets);
	atomic64_add(plen, &priv->rx_bytes);
	return true;
}

/*
 * Deliver every subframe of a superframe dbc_v5_sf_check() accepted (CRC32C
 * and structure); with a page_pool slot the last one may go up zero-copy
 * (usb_dbc_v5_rx_zc()). seq is diagnostic: a gap counts superframes lost or
 * dropped since the last accepted one (rx_v5_seq_gaps), nothing is dropped
 * for it.
 */
static void usb_dbc_v5_deliver_sf(struct usb_dbc_net *priv, const u8 *buf,
				  struct dbc_urb_slot *slot)
{
	struct dbc_net_v5_sf_hdr h;
	u32 off = sizeof(h);
	u16 nr, i, seq;

	memcpy(&h, buf, sizeof(h));
	nr = be16_to_cpu(h.nr_frames);
	seq = be16_to_cpu(h.seq);
	if (priv->rx_v5_seq_valid && seq != priv->rx_v5_next_seq)
		atomic64_inc(&priv->rx_v5_seq_gaps);
	priv->rx_v5_next_seq = seq + 1U;
	priv->rx_v5_seq_valid = true;

	for (i = 0; i < nr; i++) {
		struct dbc_net_v5_sub_hdr sh;
		struct dbc_rx_meta m = { 0 };
		u32 plen;

		off = DBC_NET_V5_PAD(off);
		memcpy(&sh, buf + off, sizeof(sh));
		off += sizeof(sh);
		plen = be32_to_cpu(sh.len);
		if (sh.flags & DBC_NET_V5_F_GSO) {
			m.flags = sh.flags;
			m.gso_type = sh.gso_type;
			m.gso_size = be16_to_cpu(sh.gso_size);
			m.csum_start = be16_to_cpu(sh.csum_start);
			m.csum_offset = be16_to_cpu(sh.csum_offset);
		}
		if (!(slot && i + 1U == nr &&
		      usb_dbc_v5_rx_zc(priv, slot, off, plen, &m)))
			usb_dbc_deliver_l3(priv, buf + off, plen, &m);
		off += plen;
	}
	atomic64_inc(&priv->rx_superframes);
	atomic64_add(nr, &priv->rx_subframes);
}

/*
 * v3 stream parser (stock ttyDBC0 or xhci-dbgnet wire_mode=0 peer). A v3
 * peer may split or coalesce records across transfers (dbgtty writes up to
 * DBC_MAX_PACKET per request), so v3 keeps the stream carry and magic
 * resync. v4 and v5 never reach here: see usb_dbc_rx_v4_xfer() and
 * usb_dbc_v5_rx_xfer().
 */
static size_t usb_dbc_parse_span(struct usb_dbc_net *priv,
				   const u8 *buf, size_t len,
				   int *work_done, int budget)
{
	size_t off = 0;

	while (len - off >= DBC_V3_HDR_LEN && *work_done < budget) {
		const u8 *p = buf + off;
		size_t avail = len - off;
		u32 plen;

		if (unlikely(p[0] != DBC_FRAME_MAGIC_0 ||
			     p[1] != DBC_FRAME_V3_MAGIC_1)) {
			const u8 *next = memchr(p + 1, DBC_FRAME_MAGIC_0, avail - 1);

			atomic64_inc(&priv->rx_frame_errors);
			off = next ? (size_t)(next - buf) : len;
			continue;
		}

		plen = ((u32)p[2] << 8) | (u32)p[3];
		if (unlikely(plen == 0 || plen > priv->netdev->max_mtu)) {
			atomic64_inc(&priv->rx_frame_errors);
			off += 2;
			continue;
		}

		if (avail < (size_t)DBC_V3_HDR_LEN + plen)
			break;

		usb_dbc_deliver_packet(priv, p + DBC_V3_HDR_LEN, plen);
		(*work_done)++;
		off += (size_t)DBC_V3_HDR_LEN + plen;
	}

	return off;
}

/* NAPI context: drop a carry made discontinuous by an errored/killed URB */
static void usb_dbc_rx_resync(struct usb_dbc_net *priv)
{
	if (likely(!priv->rx_resync))
		return;
	priv->rx_resync = false;
	if (priv->rx_carry_len > 0)
		atomic64_inc(&priv->rx_frame_errors);
	priv->rx_carry_len = 0;
	/*
	 * v4: the errored URB may have ended mid-TD, so the next URB can be the
	 * tail of that damaged transfer (a payload byte run that merely looks
	 * like a record). Stay desynchronized until a successful short or
	 * zero-length completion proves a TD boundary; usb_dbc_rx_v4_xfer() is
	 * only ever called for status == 0 URBs. v3 keeps its stream resync.
	 */
	priv->rx_v4_desync = priv->is_v4;
	priv->rx_v4_await_zlp = false;
	/* v5: same TD-boundary discipline (usb_dbc_v5_rx_xfer()) */
	priv->rx_v5_desync = priv->is_v5;
}

static void usb_dbc_process_rx_bytes(struct usb_dbc_net *priv,
				     const u8 *data, size_t len,
				     int *work_done, int budget)
{
	usb_dbc_rx_resync(priv);
	if (len == 0)
		return;

	if (priv->rx_carry_len == 0) {
		size_t consumed = usb_dbc_parse_span(priv, data, len, work_done, budget);
		size_t rem = len - consumed;

		if (rem > 0) {
			if (unlikely(rem > priv->rx_carry_cap)) {
				atomic64_inc(&priv->rx_frame_errors);
				return;
			}
			memcpy(priv->rx_carry, data + consumed, rem);
			priv->rx_carry_len = rem;
		}
		return;
	}

	if (unlikely(priv->rx_carry_len + len > priv->rx_carry_cap)) {
		atomic64_inc(&priv->rx_frame_errors);
		priv->rx_carry_len = 0;
		if (len > priv->rx_carry_cap)
			return;
	}

	memcpy(priv->rx_carry + priv->rx_carry_len, data, len);
	priv->rx_carry_len += len;

	{
		size_t consumed = usb_dbc_parse_span(priv, priv->rx_carry,
						     priv->rx_carry_len,
						     work_done, budget);
		if (consumed == priv->rx_carry_len) {
			priv->rx_carry_len = 0;
		} else if (consumed > 0) {
			size_t rem = priv->rx_carry_len - consumed;

			memmove(priv->rx_carry, priv->rx_carry + consumed, rem);
			priv->rx_carry_len = rem;
		}
	}
}

/*
 * p0-integrity v4 Target -> Host record contract (NAPI, URBs in completion
 * order, called only for status == 0 URBs while the poll has budget left).
 *
 * xhci-dbgnet queues exactly one wire record per bulk TD on both of its TX
 * paths (dbc_net_tx_enqueue_skb() and dbc_net_xdp_xmit_one()) and ends a
 * TD whose length is a wMaxPacketSize multiple with a ZLP. A successful IN
 * URB that completes with actual_length < transfer_buffer_length (a short
 * packet or that ZLP) therefore ends a TD.
 *
 * max_mtu = min(DBC_MAX_MTU, urb_buf_size - DBC_V4_HDR_LEN) (probe), so a
 * valid record never spans URBs: a TD is one URB that ends short, or one
 * full URB followed by its ZLP. A record:
 *
 *  - must be the whole TD: bytes after it (a hole, a lost ZLP, a second
 *    record) make every boundary in that TD untrusted, so the whole TD is
 *    dropped (rx_v4_len_mismatch);
 *  - still incomplete when its TD ends was truncated in flight and is
 *    dropped (rx_short_trunc_drops), NEVER completed from the next URB:
 *    that splice delivered the next TD's "55 43 00 00 40 00 .." header as
 *    payload (framing-splice RCA);
 *  - that fills a full URB is held in rx_carry and delivered only when the
 *    TD's ZLP arrives; anything else in that slot drops it;
 *  - must pass dbc_v4_hdr_check() (flags 0: rx_v4_flag_drops) and
 *    dbc_v4_ip_len_ok() before XDP or GRO see it.
 *
 * After a bad header, or a URB error (usb_dbc_rx_resync()), the rest of the
 * TD is discarded up to a proven TD end; the parser never searches payload
 * for magic. At most one record is delivered per URB, so the NAPI budget
 * never strands a complete record.
 */
static void usb_dbc_rx_v4_deliver(struct usb_dbc_net *priv, const u8 *rec,
				  size_t need, int *work_done)
{
	u32 plen = (u32)(need - DBC_V4_HDR_LEN);

	if (likely(dbc_v4_ip_len_ok(rec + DBC_V4_HDR_LEN, plen))) {
		usb_dbc_deliver_packet(priv, rec + DBC_V4_HDR_LEN, plen);
		(*work_done)++;
	} else {
		atomic64_inc(&priv->rx_frame_errors);
	}
}

static void usb_dbc_rx_v4_xfer(struct usb_dbc_net *priv, const u8 *data,
			       size_t len, bool xfer_end, int *work_done)
{
	struct dbc_net_v4_hdr h;
	size_t need;
	int rc;

	usb_dbc_rx_resync(priv);

	if (priv->rx_v4_desync) {
		if (xfer_end)
			priv->rx_v4_desync = false;
		return;
	}

	if (priv->rx_v4_await_zlp) {
		size_t held = priv->rx_carry_len;

		priv->rx_v4_await_zlp = false;
		priv->rx_carry_len = 0;
		if (len == 0) {
			/* the TD's ZLP: the held full-URB record is the whole TD */
			usb_dbc_rx_v4_deliver(priv, priv->rx_carry, held, work_done);
			return;
		}
		/* the TD went on past a record that ended on a full URB */
		atomic64_inc(&priv->rx_v4_len_mismatch);
		goto drop_td;
	}

	if (len == 0)
		return;

	if (len < DBC_V4_HDR_LEN) {
		/* a full URB is never this small: xfer_end holds here */
		atomic64_inc(&priv->rx_short_trunc_drops);
		goto drop_td;
	}

	memcpy(&h, data, sizeof(h));
	rc = dbc_v4_hdr_check(&h, priv->netdev->max_mtu);
	if (unlikely(rc)) {
		if (rc == -EPROTO)
			atomic64_inc(&priv->rx_v4_flag_drops);
		else
			atomic64_inc(&priv->rx_frame_errors);
		goto drop_td;
	}

	need = DBC_V4_HDR_LEN + (size_t)be32_to_cpu(h.len);
	if (need > len) {
		/*
		 * xfer_end: truncated in flight. !xfer_end: a record claiming more
		 * than a full URB exceeds max_mtu and cannot be valid.
		 */
		if (xfer_end)
			atomic64_inc(&priv->rx_short_trunc_drops);
		else
			atomic64_inc(&priv->rx_v4_len_mismatch);
		goto drop_td;
	}
	if (unlikely(need < len)) {
		atomic64_inc(&priv->rx_v4_len_mismatch);
		goto drop_td;
	}

	/* exactly one complete record, ending where this URB ends */
	if (xfer_end) {
		usb_dbc_rx_v4_deliver(priv, data, need, work_done);
		return;
	}
	if (unlikely(need > priv->rx_carry_cap)) {
		atomic64_inc(&priv->rx_v4_len_mismatch);
		goto drop_td;
	}
	/* hold it until the TD's ZLP proves nothing followed it */
	memcpy(priv->rx_carry, data, need);
	priv->rx_carry_len = need;
	priv->rx_v4_await_zlp = true;
	return;

drop_td:
	priv->rx_carry_len = 0;
	priv->rx_v4_desync = !xfer_end;
}

/*
 * v5-r2 v5 Target -> Host transfer contract (NAPI, URBs in completion
 * order, called only for status == 0 URBs while the poll has budget left).
 *
 * xhci-dbgnet queues exactly one superframe per bulk TD and ends a TD whose
 * length is a wMaxPacketSize multiple with a ZLP, so a successful IN URB
 * with actual_length < transfer_buffer_length (a short packet or that ZLP)
 * ends a TD (xfer_end). A superframe is accepted only as one whole TD:
 *
 *  - the bytes of a TD that spans full URBs are gathered in rx_carry until
 *    its xfer_end URB; a TD that is one short URB is checked in place (its
 *    last subframe may go up zero-copy). A superframe that exactly fills a
 *    full URB therefore waits in rx_carry for its TD's ZLP;
 *  - at xfer_end the TD must be exactly one superframe: dbc_v5_sf_check()
 *    verifies the CRC32C over the whole superframe (rx_v5_crc_err) and the
 *    structure before ANY subframe is delivered. A superframe still
 *    incomplete when its TD ends was truncated in flight and is dropped
 *    (rx_v5_short_trunc_drops), NEVER completed from the next TD (the
 *    framing-splice 1 KiB splice); bytes after it drop the TD
 *    (rx_superframe_errors);
 *  - after a URB error (usb_dbc_rx_resync() latches rx_v5_desync) every
 *    URB is discarded up to and including the next proven TD end, since
 *    the errored URB may have ended mid-TD.
 *
 * Payload is never searched for magic, and at most one superframe (one NAPI
 * budget unit) is delivered per URB, so the budget never strands one.
 */
static void usb_dbc_v5_rx_xfer(struct usb_dbc_net *priv,
			       struct dbc_urb_slot *slot, u32 actual,
			       bool xfer_end, int *work_done)
{
	struct dbc_urb_slot *zc_slot = NULL;
	const u8 *sf;
	size_t len;
	int total;

	usb_dbc_rx_resync(priv);

	if (priv->rx_v5_desync) {
		if (xfer_end)
			priv->rx_v5_desync = false;
		return;
	}

	if (slot->page && actual)
		page_pool_dma_sync_for_cpu(priv->rx_pool, slot->page, 0, actual);

	if (unlikely(priv->rx_carry_len + actual > DBC_NET_V5_MAX_SF)) {
		/* a TD longer than any superframe: drop it to its proven end */
		atomic64_inc(&priv->rx_superframe_errors);
		atomic64_inc(&priv->rx_frame_errors);
		priv->rx_carry_len = 0;
		priv->rx_v5_desync = !xfer_end;
		goto sync_dev;
	}

	if (!xfer_end) {
		/* a full URB: the TD goes on */
		memcpy(priv->rx_carry + priv->rx_carry_len, slot->buf, actual);
		priv->rx_carry_len += actual;
		goto sync_dev;
	}

	if (priv->rx_carry_len == 0) {
		if (actual == 0)
			return;		/* ZLP ending an empty TD */
		sf = slot->buf;
		len = actual;
		zc_slot = slot;
	} else {
		memcpy(priv->rx_carry + priv->rx_carry_len, slot->buf, actual);
		len = priv->rx_carry_len + actual;
		sf = priv->rx_carry;
	}
	priv->rx_carry_len = 0;

	total = dbc_v5_sf_check(sf, (u32)len, priv->v5_crc_mode);
	if (likely(total == (int)len)) {
		if (unlikely(priv->rx_zerocopy && priv->deliver_sf_zc))
			priv->deliver_sf_zc(priv, sf, zc_slot);
		else
			usb_dbc_v5_deliver_sf(priv, sf, zc_slot);
		(*work_done)++;
	} else {
		if (total == 0)
			atomic64_inc(&priv->rx_v5_short_trunc_drops);
		else if (total == -EILSEQ)
			atomic64_inc(&priv->rx_v5_crc_err);
		else if (total == -EPROTO)
			atomic64_inc(&priv->rx_v5_crc_mode_drops);
		else
			atomic64_inc(&priv->rx_superframe_errors);
		atomic64_inc(&priv->rx_frame_errors);
	}

sync_dev:
	if (slot->page)
		dma_sync_single_for_device(priv->rx_dma_dev, slot->dma,
					   slot->buf_size, DMA_FROM_DEVICE);
}
static int usb_dbc_napi_poll(struct napi_struct *napi, int budget)
{
	struct usb_dbc_net *priv = container_of(napi, struct usb_dbc_net, napi);
	unsigned int rx_batch = priv->rx_urb_batch;
	unsigned int refill_half = priv->rx_urb_count > 1U ?
				   priv->rx_urb_count / 2U : 1U;
	unsigned int refill_thresh = rx_batch ?
				     (rx_batch < refill_half ? rx_batch : refill_half) :
				     1U;
	unsigned int refill_count = 0;
	struct list_head refill_list;
	int work_done = 0;
	unsigned long flags;

	INIT_LIST_HEAD(&refill_list);

	/* priv->xdp_prog is dereferenced per frame in usb_dbc_deliver_packet() */
	rcu_read_lock();
	usb_dbc_rx_resync(priv);
	/*
	 * v3 budget backlog; a v4 carry only holds one record awaiting its ZLP
	 * and a v5 carry only the full URBs of an unfinished TD
	 */
	if (!priv->is_v4 && !priv->is_v5 && priv->rx_carry_len > 0) {
		size_t consumed = usb_dbc_parse_span(priv, priv->rx_carry,
						     priv->rx_carry_len,
						     &work_done, budget);
		if (consumed == priv->rx_carry_len) {
			priv->rx_carry_len = 0;
		} else if (consumed > 0) {
			size_t rem = priv->rx_carry_len - consumed;

			memmove(priv->rx_carry, priv->rx_carry + consumed, rem);
			priv->rx_carry_len = rem;
		}
	}

	while (true) {
		struct dbc_urb_slot *slot = NULL;
		int status = 0;

		if (work_done < budget) {
			spin_lock_irqsave(&priv->rx_lock, flags);
			if (!list_empty(&priv->rx_done_list)) {
				slot = list_first_entry(&priv->rx_done_list,
							struct dbc_urb_slot, list);
				list_del_init(&slot->list);
			}
			spin_unlock_irqrestore(&priv->rx_lock, flags);
		}

		if (slot) {
			status = slot->urb->status;
			if (likely(status == 0)) {
				u32 actual = slot->urb->actual_length;
				/* short or zero-length completion = end of a Target TD */
				bool xfer_end = actual < (u32)slot->urb->transfer_buffer_length;

				if (priv->is_v5) {
					usb_dbc_v5_rx_xfer(priv, slot, actual, xfer_end,
							   &work_done);
				} else if (priv->is_v4) {
					usb_dbc_rx_v4_xfer(priv, slot->buf, actual, xfer_end,
							   &work_done);
				} else if (actual > 0) {
					usb_dbc_process_rx_bytes(priv, slot->buf, actual,
								 &work_done, budget);
				}
			} else {
				atomic64_inc(&priv->rx_errors);
				/* Lost/partial URB data: the carried stream is no longer contiguous */
				priv->rx_resync = true;
				if (status == -EPIPE) {
					bool schedule_halt = false;

					spin_lock_irqsave(&priv->rx_lock, flags);
					if (!READ_ONCE(priv->rx_halted)) {
						WRITE_ONCE(priv->rx_halted, true);
						schedule_halt = true;
					}
					list_add_tail(&slot->list, &priv->rx_parked_list);
					spin_unlock_irqrestore(&priv->rx_lock, flags);

					if (schedule_halt && !READ_ONCE(priv->stopped) &&
					    !READ_ONCE(priv->dead))
						schedule_work(&priv->rx_halt_work);
				}
			}

			if (status != -EPIPE && !READ_ONCE(priv->stopped) &&
			    !READ_ONCE(priv->dead)) {
				list_add_tail(&slot->list, &refill_list);
				refill_count++;
			}
		}

		if (!list_empty(&refill_list) &&
		    (!slot || refill_count >= refill_thresh ||
		     READ_ONCE(priv->rx_halted))) {
			bool need_retry = false;

			while (!list_empty(&refill_list)) {
				struct dbc_urb_slot *rslot;

				rslot = list_first_entry(&refill_list,
							 struct dbc_urb_slot, list);
				list_del_init(&rslot->list);
				if (READ_ONCE(priv->stopped) || READ_ONCE(priv->dead))
					continue;
				if (READ_ONCE(priv->rx_halted)) {
					usb_dbc_park_rx_slot(priv, rslot);
				} else {
					int err = usb_dbc_submit_rx_slot(priv, rslot,
									 GFP_ATOMIC);

					if (err < 0) {
						usb_dbc_park_rx_slot(priv, rslot);
						if (err != -ENODEV && err != -ESHUTDOWN) {
							atomic64_inc(&priv->rx_errors);
							need_retry = true;
						}
					}
				}
			}
			refill_count = 0;
			if (need_retry && !READ_ONCE(priv->stopped) &&
			    !READ_ONCE(priv->dead))
				schedule_delayed_work(&priv->rx_resubmit_work,
						      msecs_to_jiffies(10));
		}

		if (!slot)
			break;
	}
	rcu_read_unlock();

	/* Redirected frames must be flushed before NAPI ownership is released */
	if (priv->rx_xdp_redirected) {
		priv->rx_xdp_redirected = false;
		xdp_do_flush();
	}

	if (work_done < budget) {
		if (napi_complete_done(napi, work_done)) {
			bool more = false;

			spin_lock_irqsave(&priv->rx_lock, flags);
			more = !list_empty(&priv->rx_done_list);
			spin_unlock_irqrestore(&priv->rx_lock, flags);

			if (more && !READ_ONCE(priv->stopped) && !READ_ONCE(priv->dead))
				napi_schedule(napi);
		}
	}

	return work_done;
}

/*
 * p4a SPSC ring (struct dbc_tx_spsc). push: producer only; false when
 * full (cannot happen while DBC_TX_SPSC_SIZE >= tx_urb_count: every slot
 * is in at most one place). pop: consumer only; NULL when empty.
 */
static inline bool dbc_tx_spsc_push(struct dbc_tx_spsc *r,
				    struct dbc_urb_slot *slot)
{
	u32 head = READ_ONCE(r->head);

	/* acquire: the consumer is done reading ent[] at the freed tail */
	if (head - smp_load_acquire(&r->tail) >= DBC_TX_SPSC_SIZE)
		return false;
	r->ent[head & (DBC_TX_SPSC_SIZE - 1U)] = slot;
	/* release: ent[] and the completed slot's fields before head moves */
	smp_store_release(&r->head, head + 1U);
	return true;
}

static inline struct dbc_urb_slot *dbc_tx_spsc_pop(struct dbc_tx_spsc *r)
{
	u32 tail = READ_ONCE(r->tail);
	struct dbc_urb_slot *slot;

	/* acquire: pairs with the producer's release of head */
	if (tail == smp_load_acquire(&r->head))
		return NULL;
	slot = r->ent[tail & (DBC_TX_SPSC_SIZE - 1U)];
	/* release: ent[tail] is read before the producer may reuse it */
	smp_store_release(&r->tail, tail + 1U);
	return slot;
}

static inline bool dbc_tx_spsc_empty(struct dbc_tx_spsc *r)
{
	return READ_ONCE(r->tail) == smp_load_acquire(&r->head);
}

/*
 * Caller holds tx_lock (the SPSC consumer). Settle every slot the
 * completion side handed back lock-free: BQL, tx_in_flight, free list. A
 * no-op unless tx_spsc is latched.
 */
static void usb_dbc_tx_reap_locked(struct usb_dbc_net *priv)
{
	struct dbc_urb_slot *slot;
	unsigned int pkts = 0, bytes = 0;

	if (!priv->tx_spsc_on)
		return;
	while ((slot = dbc_tx_spsc_pop(&priv->tx_done))) {
		pkts += slot->tx_done_count;
		bytes += slot->tx_done_bytes;
		slot->tx_done_count = 0;
		slot->tx_done_bytes = 0;
		if (priv->tx_in_flight > 0)
			priv->tx_in_flight--;
		list_add_tail(&slot->list, &priv->tx_free_list);
	}
	if (pkts || bytes)
		netdev_completed_queue(priv->netdev, pkts, bytes);
}

/*
 * Caller holds tx_lock, after it may have stopped the queue (no free slot)
 * or BQL may have (netdev_sent_queue()). Store-buffer pairing with the
 * tx_spsc completion fast path: it publishes a slot, smp_mb(), then reads
 * the queue state; this side has set the queue state, smp_mb(), then reads
 * the ring. One of the two always sees the other, so a stopped queue
 * never strands slots in the ring with nothing left to wake it.
 */
static void usb_dbc_tx_spsc_recheck_locked(struct usb_dbc_net *priv)
{
	if (!priv->tx_spsc_on ||
	    !netif_xmit_stopped(netdev_get_tx_queue(priv->netdev, 0)))
		return;
	smp_mb();
	if (dbc_tx_spsc_empty(&priv->tx_done))
		return;
	usb_dbc_tx_reap_locked(priv);
	if (!READ_ONCE(priv->stopped) && !READ_ONCE(priv->dead) &&
	    !READ_ONCE(priv->tx_halted) && !list_empty(&priv->tx_free_list))
		netif_wake_queue(priv->netdev);
}

/* tx_sg: a finished SG URB gives its skb back and forgets its SG table */
static void usb_dbc_tx_sg_done(struct dbc_urb_slot *slot, bool ok)
{
	if (!slot->tx_skb)
		return;
	if (ok)
		dev_consume_skb_any(slot->tx_skb);
	else
		dev_kfree_skb_any(slot->tx_skb);
	slot->tx_skb = NULL;
	slot->urb->sg = NULL;
	slot->urb->num_sgs = 0;
	slot->urb->num_mapped_sgs = 0;
	slot->sg_table.nents = 0;
}

/*
 * tx_spsc slow path from completion context: the queue was stopped or a
 * staged partial burst waits for the pipe to drain, so take tx_lock once.
 */
static void usb_dbc_tx_reap(struct usb_dbc_net *priv)
{
	unsigned long flags;

	spin_lock_irqsave(&priv->tx_lock, flags);
	usb_dbc_tx_reap_locked(priv);
	if (!READ_ONCE(priv->stopped) && !READ_ONCE(priv->dead) &&
	    !READ_ONCE(priv->tx_halted)) {
		if (priv->tx_in_flight == 0 && priv->tx_staging &&
		    priv->tx_staging_len > 0) {
			struct dbc_urb_slot *pending = priv->tx_staging;
			size_t plen = priv->tx_staging_len;

			priv->tx_staging = NULL;
			priv->tx_staging_len = 0;
			dbc_submit_tx_locked(priv, pending, plen);
		}
		if (!list_empty(&priv->tx_free_list))
			netif_wake_queue(priv->netdev);
	}
	spin_unlock_irqrestore(&priv->tx_lock, flags);
}

static void usb_dbc_tx_complete(struct urb *urb)
{
	struct dbc_urb_slot *slot = urb->context;
	struct usb_dbc_net *priv = slot->priv;
	unsigned long flags;
	unsigned int pkt_bytes;
	unsigned int pkt_count;
	bool schedule_halt = false;

	pkt_bytes = slot->tx_pkt_bytes;
	pkt_count = slot->tx_pkt_count;
	slot->tx_pkt_bytes = 0;
	slot->tx_pkt_count = 0;

	if (likely(urb->status == 0)) {
		atomic64_add(pkt_count, &priv->tx_packets);
		atomic64_add(pkt_bytes, &priv->tx_bytes);
	} else {
		atomic64_inc(&priv->tx_errors);
	}
	usb_dbc_tx_sg_done(slot, urb->status == 0);

	/*
	 * p4a tx_spsc fast path: a successful completion on a running
	 * link hands the slot back without tx_lock; the next tx_lock holder
	 * settles BQL / tx_in_flight / the free list (usb_dbc_tx_reap_locked()).
	 * Errors, halts and teardown keep the locked path below.
	 */
	if (priv->tx_spsc_on && likely(urb->status == 0) &&
	    !READ_ONCE(priv->stopped) && !READ_ONCE(priv->dead) &&
	    !READ_ONCE(priv->tx_halted)) {
		slot->tx_done_bytes = pkt_bytes;
		slot->tx_done_count = pkt_count;
		if (likely(dbc_tx_spsc_push(&priv->tx_done, slot))) {
			atomic64_inc(&priv->tx_spsc_handoffs);
			/* pairs with smp_mb() in usb_dbc_tx_spsc_recheck_locked() */
			smp_mb();
			if (netif_xmit_stopped(netdev_get_tx_queue(priv->netdev, 0)) ||
			    READ_ONCE(priv->tx_staging))
				usb_dbc_tx_reap(priv);
			return;
		}
		slot->tx_done_bytes = 0;
		slot->tx_done_count = 0;
	}

	spin_lock_irqsave(&priv->tx_lock, flags);

	usb_dbc_tx_reap_locked(priv);
	netdev_completed_queue(priv->netdev, pkt_count, pkt_bytes);

	if (priv->tx_in_flight > 0)
		priv->tx_in_flight--;
	list_add_tail(&slot->list, &priv->tx_free_list);

	if (urb->status == -ENODEV || urb->status == -ESHUTDOWN) {
		WRITE_ONCE(priv->dead, true);
		netif_carrier_off(priv->netdev);
	} else if (urb->status == -EPIPE) {
		priv->tx_epipe_seen = true;
		if (!READ_ONCE(priv->tx_halted)) {
			WRITE_ONCE(priv->tx_halted, true);
			netif_stop_queue(priv->netdev);
			schedule_halt = true;
		}
	}

	if (!READ_ONCE(priv->stopped) && !READ_ONCE(priv->dead) &&
	    !READ_ONCE(priv->tx_halted)) {
		/* Flush staged partial burst once pipe drains to idle */
		if (priv->tx_in_flight == 0 && priv->tx_staging &&
		    priv->tx_staging_len > 0) {
			struct dbc_urb_slot *pending = priv->tx_staging;
			size_t plen = priv->tx_staging_len;

			priv->tx_staging = NULL;
			priv->tx_staging_len = 0;
			dbc_submit_tx_locked(priv, pending, plen);
		}
		if (!list_empty(&priv->tx_free_list))
			netif_wake_queue(priv->netdev);
	}

	spin_unlock_irqrestore(&priv->tx_lock, flags);

	if (schedule_halt && !READ_ONCE(priv->stopped) && !READ_ONCE(priv->dead))
		schedule_work(&priv->tx_halt_work);
}

static enum hrtimer_restart usb_dbc_tx_timer_fn(struct hrtimer *timer)
{
	struct usb_dbc_net *priv = container_of(timer, struct usb_dbc_net,
						tx_coalesce_timer);
	unsigned long flags;

	spin_lock_irqsave(&priv->tx_lock, flags);
	priv->tx_timer_armed = false;
	usb_dbc_tx_reap_locked(priv);
	if (priv->tx_staging && priv->tx_staging_len > 0 &&
	    !READ_ONCE(priv->stopped) && !READ_ONCE(priv->dead) &&
	    !READ_ONCE(priv->tx_halted)) {
		struct dbc_urb_slot *slot = priv->tx_staging;
		size_t len = priv->tx_staging_len;

		priv->tx_staging = NULL;
		priv->tx_staging_len = 0;
		dbc_submit_tx_locked(priv, slot, len);
	}
	spin_unlock_irqrestore(&priv->tx_lock, flags);

	return HRTIMER_NORESTART;
}

/*
 * Caller holds tx_lock: return the staging URB with room for frame_len,
 * submitting a staged URB the frame would overflow; NULL when no URB is free.
 */
static struct dbc_urb_slot *usb_dbc_tx_reserve_locked(struct usb_dbc_net *priv,
						      size_t frame_len)
{
	struct dbc_urb_slot *slot;

	if (priv->tx_staging && priv->tx_staging_len + frame_len > priv->urb_buf_size) {
		struct dbc_urb_slot *full_slot = priv->tx_staging;
		size_t full_len = priv->tx_staging_len;

		priv->tx_staging = NULL;
		priv->tx_staging_len = 0;
		dbc_submit_tx_locked(priv, full_slot, full_len);
	}

	if (priv->tx_staging)
		return priv->tx_staging;

	if (list_empty(&priv->tx_free_list))
		return NULL;

	slot = list_first_entry(&priv->tx_free_list, struct dbc_urb_slot, list);
	list_del_init(&slot->list);
	slot->tx_pkt_bytes = 0;
	slot->tx_pkt_count = 0;
	priv->tx_staging = slot;
	priv->tx_staging_len = 0;
	return slot;
}

/*
 * Caller holds tx_lock: account one framed packet staged into slot. Every
 * packet (skb or XDP) is BQL-accounted here, so the netdev_completed_queue()
 * calls on completion/drop stay symmetric with netdev_sent_queue().
 */
static void usb_dbc_tx_commit_locked(struct usb_dbc_net *priv,
				     struct dbc_urb_slot *slot,
				     size_t frame_len, u32 l3_len)
{
	priv->tx_staging_len += frame_len;
	slot->tx_pkt_bytes += l3_len;
	slot->tx_pkt_count++;
	netdev_sent_queue(priv->netdev, l3_len);
}

/* v5 TX superframe size cap: tunable up to 64 KiB (default 63488 B), within the URB */
static inline u32 usb_dbc_v5_tx_cap(const struct usb_dbc_net *priv)
{
	u32 sf_max = priv->v5_tx_sf_max ? priv->v5_tx_sf_max : DBC_V5_TX_SF_MAX;

	return min_t(u32, priv->urb_buf_size, sf_max);
}

/*
 * Caller holds tx_lock (v5). Reserve room for one subframe of l3_len in the
 * staging URB: submit a staged superframe it would overflow (64 KiB cap or 64
 * subframes), open a free URB behind a 16-byte header slot. Returns where
 * the subframe header goes (pad before it zeroed), or NULL when no URB is
 * free. The superframe header itself is written by dbc_submit_tx_locked().
 */
static u8 *usb_dbc_v5_tx_reserve_locked(struct usb_dbc_net *priv, u32 l3_len)
{
	struct dbc_urb_slot *slot = priv->tx_staging;
	size_t off;

	if (slot &&
	    (DBC_NET_V5_PAD(priv->tx_staging_len) + DBC_V5_SUB_HDR_LEN + l3_len >
	     usb_dbc_v5_tx_cap(priv) ||
	     slot->tx_pkt_count >= DBC_NET_V5_MAX_SUBFRAMES)) {
		size_t full_len = priv->tx_staging_len;

		priv->tx_staging = NULL;
		priv->tx_staging_len = 0;
		dbc_submit_tx_locked(priv, slot, full_len);
		slot = NULL;
	}

	if (!slot) {
		if (list_empty(&priv->tx_free_list))
			return NULL;
		slot = list_first_entry(&priv->tx_free_list,
					struct dbc_urb_slot, list);
		list_del_init(&slot->list);
		slot->tx_pkt_bytes = 0;
		slot->tx_pkt_count = 0;
		priv->tx_staging = slot;
		priv->tx_staging_len = DBC_V5_SF_HDR_LEN;
	}

	off = DBC_NET_V5_PAD(priv->tx_staging_len);
	memset((u8 *)slot->buf + priv->tx_staging_len, 0,
	       off - priv->tx_staging_len);
	return (u8 *)slot->buf + off;
}

/* Caller holds tx_lock: account a subframe copied behind sub (BQL + count) */
static void usb_dbc_v5_tx_commit_locked(struct usb_dbc_net *priv, u8 *sub,
					u32 l3_len, u8 flags, u8 gso_type,
					u16 gso_size, u16 csum_start,
					u16 csum_offset)
{
	struct dbc_urb_slot *slot = priv->tx_staging;
	size_t end = (size_t)(sub - (u8 *)slot->buf) + DBC_V5_SUB_HDR_LEN + l3_len;

	dbc_v5_put_sub_hdr(sub, l3_len, flags, gso_type, gso_size, csum_start,
			   csum_offset);
	usb_dbc_tx_commit_locked(priv, slot, end - priv->tx_staging_len, l3_len);
}

/* Caller holds tx_lock: give back a staging URB that holds no subframe yet */
static void usb_dbc_v5_tx_unreserve_locked(struct usb_dbc_net *priv)
{
	struct dbc_urb_slot *slot = priv->tx_staging;

	if (slot && !slot->tx_pkt_count) {
		priv->tx_staging = NULL;
		priv->tx_staging_len = 0;
		list_add_tail(&slot->list, &priv->tx_free_list);
	}
}

/*
 * Caller holds tx_lock. Copy one Ethernet-framed XDP frame into the staging
 * URB as an L3 wire frame (v3 or v4, flags 0: XDP frames carry final
 * checksums, p0-integrity). The source memory is not referenced after return.
 * -ENOSPC: no free URB (stop the batch); other errors: this frame is bad.
 */
static int usb_dbc_xdp_stage_locked(struct usb_dbc_net *priv,
				    const u8 *data, u32 len)
{
	unsigned int hlen = dbc_hdr_len(priv);
	struct dbc_urb_slot *slot;
	size_t frame_len;
	u32 l3_len;
	int rc;

	rc = dbc_xdp_frame_l3(data, len, &l3_len);
	if (rc)
		return rc;
	if (l3_len > priv->netdev->max_mtu)
		return -EMSGSIZE;
	/*
	 * p4a tx_spsc: settle handed-back URBs before reserving one. An
	 * XDP_TX hairpin (usb_dbc_rx_xdp()) never stops the queue, so the
	 * completion fast path would otherwise leave them parked in the ring.
	 */
	usb_dbc_tx_reap_locked(priv);
	if (priv->is_v5) {
		u8 *sub = usb_dbc_v5_tx_reserve_locked(priv, l3_len);

		if (!sub)
			return -ENOSPC;
		memcpy(sub + DBC_V5_SUB_HDR_LEN, data + ETH_HLEN, l3_len);
		usb_dbc_v5_tx_commit_locked(priv, sub, l3_len, 0, 0, 0, 0, 0);
		return 0;
	}
	frame_len = (size_t)hlen + l3_len;
	if (frame_len > priv->urb_buf_size)
		return -EMSGSIZE;

	slot = usb_dbc_tx_reserve_locked(priv, frame_len);
	if (!slot)
		return -ENOSPC;

	dbc_write_hdr((u8 *)slot->buf + priv->tx_staging_len, priv->is_v4,
		      l3_len);
	memcpy((u8 *)slot->buf + priv->tx_staging_len + hlen,
	       data + ETH_HLEN, l3_len);
	usb_dbc_tx_commit_locked(priv, slot, frame_len, l3_len);
	return 0;
}

/*
 * Caller holds tx_lock. XDP_XMIT_FLUSH (or a nearly full URB, or coalescing
 * disabled) submits the staging URB now; otherwise the coalesce hrtimer
 * guarantees it is submitted within coalesce_us.
 */
static void usb_dbc_xdp_flush_locked(struct usb_dbc_net *priv, bool flush)
{
	unsigned int win_us = min_t(unsigned int, READ_ONCE(coalesce_us),
				    DBC_MAX_COALESCE_US);
	struct dbc_urb_slot *slot = priv->tx_staging;
	size_t len = priv->tx_staging_len;

	if (unlikely(READ_ONCE(priv->adaptive_coalesce)))
		win_us = READ_ONCE(priv->adaptive_win_us);

	if (!slot || len == 0)
		return;

	if (flush || win_us == 0 ||
	    len + dbc_hdr_len(priv) + 64U > priv->urb_buf_size ||
	    ((priv->is_v4 || priv->is_v5) && priv->tx_coalesce_bytes &&
	     len >= priv->tx_coalesce_bytes)) {
		priv->tx_staging = NULL;
		priv->tx_staging_len = 0;
		dbc_submit_tx_locked(priv, slot, len);
	} else if (!priv->tx_timer_armed) {
		priv->tx_timer_armed = true;
		hrtimer_start(&priv->tx_coalesce_timer,
			      ns_to_ktime((u64)win_us * 1000ULL),
			      HRTIMER_MODE_REL);
	}
	/* p4a: BQL may have stopped the queue (XDP_TX and ndo_xdp_xmit) */
	usb_dbc_tx_spsc_recheck_locked(priv);
}

/*
 * ndo_xdp_xmit: DEVMAP redirects (e.g. an xhci-dbgnet sl or dbc port -> this host
 * port). Frames are copied into the TX URB, so each consumed frame is
 * returned immediately. Malformed frames are consumed and counted in
 * tx_dropped (a single bad frame never strands the rest of the batch); when
 * no URB is free the batch stops and the core frees frames[nxmit..n-1].
 */
static int usb_dbc_xdp_xmit(struct net_device *dev, int n,
			    struct xdp_frame **frames, u32 flags)
{
	struct usb_dbc_net *priv = netdev_priv(dev);
	unsigned long irqf;
	unsigned int bad = 0;
	int nxmit = 0;
	int i;

	if (unlikely(flags & ~XDP_XMIT_FLAGS_MASK))
		return -EINVAL;
	if (unlikely(!priv->xdp_capable))
		return -EOPNOTSUPP;

	spin_lock_irqsave(&priv->tx_lock, irqf);
	if (unlikely(READ_ONCE(priv->stopped) || READ_ONCE(priv->dead) ||
		     READ_ONCE(priv->tx_halted) || !netif_carrier_ok(dev))) {
		spin_unlock_irqrestore(&priv->tx_lock, irqf);
		atomic64_add(n, &priv->xdp_xmit_err);
		atomic64_add(n, &priv->tx_dropped);
		return -ENETDOWN;
	}

	usb_dbc_tx_reap_locked(priv);
	for (i = 0; i < n; i++) {
		struct xdp_frame *xdpf = frames[i];
		int rc;

		if (unlikely(xdp_frame_has_frags(xdpf)))
			rc = -EOPNOTSUPP;
		else if (unlikely(xdpf->len > READ_ONCE(dev->mtu) + ETH_HLEN))
			rc = -EMSGSIZE;	/* L3 must fit this port's mtu */
		else
			rc = usb_dbc_xdp_stage_locked(priv, xdpf->data, xdpf->len);
		if (rc == -ENOSPC)
			break;
		if (rc)
			bad++;
		nxmit++;
	}
	usb_dbc_xdp_flush_locked(priv, flags & XDP_XMIT_FLUSH);
	usb_dbc_tx_spsc_recheck_locked(priv);
	spin_unlock_irqrestore(&priv->tx_lock, irqf);

	for (i = 0; i < nxmit; i++)
		xdp_return_frame(frames[i]);
	atomic64_add(nxmit - bad, &priv->xdp_xmit);
	atomic64_add(n - nxmit + bad, &priv->xdp_xmit_err);
	if (bad || nxmit < n)
		atomic64_add(bad + (unsigned int)(n - nxmit), &priv->tx_dropped);

	return nxmit;
}

static int usb_dbc_xdp_setup(struct net_device *dev, struct netdev_bpf *bpf)
{
	struct usb_dbc_net *priv = netdev_priv(dev);
	struct bpf_prog *prog = bpf->prog;
	struct bpf_prog *old;

	if (prog) {
		if (!priv->xdp_capable) {
			NL_SET_ERR_MSG_MOD(bpf->extack, "XDP disabled (xdp_ndo_xmit=N)");
			return -EOPNOTSUPP;
		}
		if (prog->aux->xdp_has_frags) {
			NL_SET_ERR_MSG_MOD(bpf->extack, "multi-buffer XDP not supported");
			return -EOPNOTSUPP;
		}
		if (!usb_dbc_xdp_len_ok(READ_ONCE(dev->mtu))) {
			NL_SET_ERR_MSG_MOD(bpf->extack, "MTU too large for single-frag XDP");
			return -EOPNOTSUPP;
		}
	}

	/* RTNL-serialized; NAPI readers hold rcu_read_lock and bpf_prog_put() frees after a GP */
	old = rcu_replace_pointer(priv->xdp_prog, prog, lockdep_rtnl_is_held());
	if (old)
		bpf_prog_put(old);
	return 0;
}

static int usb_dbc_ndo_bpf(struct net_device *dev, struct netdev_bpf *bpf)
{
	switch (bpf->command) {
	case XDP_SETUP_PROG:
		return usb_dbc_xdp_setup(dev, bpf);
	default:
		return -EINVAL;
	}
}

static int usb_dbc_change_mtu(struct net_device *dev, int new_mtu)
{
	struct usb_dbc_net *priv = netdev_priv(dev);

	if (rcu_access_pointer(priv->xdp_prog) && !usb_dbc_xdp_len_ok((u32)new_mtu)) {
		netdev_warn(dev, "MTU %d too large while an XDP program is attached\n",
			    new_mtu);
		return -EINVAL;
	}
	WRITE_ONCE(dev->mtu, new_mtu);
	return 0;
}

/* Disconnect backstop: unregister_netdev() already uninstalled the program */
static void usb_dbc_xdp_release(struct usb_dbc_net *priv)
{
	struct bpf_prog *old = rcu_replace_pointer(priv->xdp_prog, NULL, true);

	if (old) {
		synchronize_rcu();
		bpf_prog_put(old);
	}
}

/*
 * v5 xmit: every packet is a subframe of the staging URB's superframe (the
 * same coalescing rules as v4: netdev_xmit_more() + the coalesce hrtimer); a
 * TSO skb is one subframe with F_GSO and goes out at once.
 */
/*
 * p4a tx_sg: send a v5 TSO skb as one SG URB, [16 B sf_hdr + 12 B
 * sub_hdr in slot->sg_hdr][skb head][skb frags], mapped in place by the
 * HCD (no copy into a staging buffer). Its CRC32C (FULL: TSO never travels
 * under HDR/OFF) is taken over the skb once, before tx_lock. A staged
 * superframe is submitted first (frame order). The URB owns the skb until
 * its completion (usb_dbc_tx_sg_done()). Returns 0 (sent), -EBUSY (no free
 * URB: NETDEV_TX_BUSY), -EAGAIN (not SG-able: copy it instead), other
 * negative (drop it).
 */
static int usb_dbc_v5_xmit_sg(struct usb_dbc_net *priv, struct sk_buff *skb,
			      u8 flags, u8 gso_type, u16 gso_size,
			      u16 csum_start, u16 csum_offset)
{
	struct net_device *dev = priv->netdev;
	u8 sub[DBC_V5_SUB_HDR_LEN];
	struct dbc_urb_slot *slot;
	unsigned long irqf;
	u32 len = skb->len;
	u32 body_crc = 0;
	int nsg, ret;

	if (skb_has_frag_list(skb) ||
	    skb_shinfo(skb)->nr_frags + 2U > DBC_TX_SG_ENTS)
		return -EAGAIN;
	dbc_v5_put_sub_hdr(sub, len, flags, gso_type, gso_size, csum_start,
			   csum_offset);
	if (priv->v5_crc_mode == DBC_NET_V5_CRC_FULL)
		body_crc = skb_crc32c(skb, 0, (int)len,
				      crc32c(~0U, sub, sizeof(sub)));
	else if (priv->v5_crc_mode == DBC_NET_V5_CRC_HDR)
		body_crc = crc32c(~0U, sub, sizeof(sub));

	spin_lock_irqsave(&priv->tx_lock, irqf);
	if (unlikely(READ_ONCE(priv->stopped) || READ_ONCE(priv->dead) ||
		     READ_ONCE(priv->tx_halted) || !netif_carrier_ok(dev))) {
		ret = READ_ONCE(priv->tx_halted) ? -EBUSY : -ENETDOWN;
		if (ret == -EBUSY)
			netif_stop_queue(dev);
		spin_unlock_irqrestore(&priv->tx_lock, irqf);
		return ret;
	}
	usb_dbc_tx_reap_locked(priv);
	if (priv->tx_staging) {
		struct dbc_urb_slot *st = priv->tx_staging;
		size_t sl = priv->tx_staging_len;

		priv->tx_staging = NULL;
		priv->tx_staging_len = 0;
		if (st->tx_pkt_count)
			dbc_submit_tx_locked(priv, st, sl);
		else
			list_add_tail(&st->list, &priv->tx_free_list);
	}
	if (list_empty(&priv->tx_free_list)) {
		netif_stop_queue(dev);
		usb_dbc_tx_spsc_recheck_locked(priv);
		spin_unlock_irqrestore(&priv->tx_lock, irqf);
		return -EBUSY;
	}
	slot = list_first_entry(&priv->tx_free_list, struct dbc_urb_slot, list);
	if (unlikely(!slot->sg_table.sgl || !slot->sg || !slot->sg_hdr)) {
		spin_unlock_irqrestore(&priv->tx_lock, irqf);
		return -EAGAIN;
	}
	sg_init_table(slot->sg, DBC_TX_SG_ENTS);
	nsg = skb_to_sgvec(skb, slot->sg + 1, 0, (int)len);
	if (unlikely(nsg <= 0)) {
		spin_unlock_irqrestore(&priv->tx_lock, irqf);
		return -EAGAIN;
	}
	list_del_init(&slot->list);
	memcpy(slot->sg_hdr + DBC_V5_SF_HDR_LEN, sub, sizeof(sub));
	dbc_v5_put_sf_hdr(slot->sg_hdr, 1, DBC_V5_HDRS_LEN + len,
			  priv->tx_sf_seq, body_crc, priv->v5_crc_mode);
	sg_set_buf(&slot->sg[0], slot->sg_hdr, DBC_V5_HDRS_LEN);
	slot->sg_table.nents = (unsigned int)(nsg + 1);

	usb_fill_bulk_urb(slot->urb, priv->udev,
			  usb_sndbulkpipe(priv->udev, priv->ep_out),
			  NULL, (int)(DBC_V5_HDRS_LEN + len),
			  usb_dbc_tx_complete, slot);
	slot->urb->sg = slot->sg_table.sgl;
	slot->urb->num_sgs = nsg + 1;
	slot->urb->num_mapped_sgs = 0;
	/* the HCD maps/unmaps the sg_table; URB_ZERO_PACKET as for every TX URB */
	slot->urb->transfer_flags =
		(slot->urb->transfer_flags & ~URB_NO_TRANSFER_DMA_MAP) |
		URB_ZERO_PACKET;
	slot->tx_skb = skb;
	slot->tx_pkt_bytes = len;
	slot->tx_pkt_count = 1;
	netdev_sent_queue(dev, len);

	usb_anchor_urb(slot->urb, &priv->tx_anchor);
	ret = usb_submit_urb(slot->urb, GFP_ATOMIC);
	if (ret < 0) {
		usb_unanchor_urb(slot->urb);
		slot->tx_skb = NULL;
		slot->urb->sg = NULL;
		slot->urb->num_sgs = 0;
		slot->urb->num_mapped_sgs = 0;
		slot->sg_table.nents = 0;
		netdev_completed_queue(dev, 1, len);
		slot->tx_pkt_bytes = 0;
		slot->tx_pkt_count = 0;
		list_add_tail(&slot->list, &priv->tx_free_list);
		if (ret == -ENODEV || ret == -ESHUTDOWN) {
			WRITE_ONCE(priv->dead, true);
			netif_carrier_off(dev);
		}
		spin_unlock_irqrestore(&priv->tx_lock, irqf);
		return ret;
	}
	priv->tx_sf_seq++;
	priv->tx_in_flight++;
	atomic64_inc(&priv->tx_superframes);
	atomic64_inc(&priv->tx_subframes);
	atomic64_inc(&priv->tx_sg_superframes);
	if (priv->b7_stat_fn)
		priv->b7_stat_fn(priv, DBC_B7_STAT_TX_BOUNCE_FALLBACK);
	if (list_empty(&priv->tx_free_list))
		netif_stop_queue(dev);
	usb_dbc_tx_spsc_recheck_locked(priv);
	spin_unlock_irqrestore(&priv->tx_lock, irqf);
	return 0;
}

static netdev_tx_t usb_dbc_v5_start_xmit(struct sk_buff *skb,
					 struct net_device *dev)
{
	struct usb_dbc_net *priv = netdev_priv(dev);
	u32 cap = usb_dbc_v5_tx_cap(priv);
	bool gso = skb_is_gso(skb);
	struct dbc_urb_slot *slot;
	unsigned long flags;
	u16 csum_start = 0, csum_offset = 0, gso_size = 0;
	u8 sub_flags = 0, gso_type = 0;
	bool flush_now;
	u8 *sub;

	if (unlikely(skb->len == 0 ||
		     skb->len > (gso ? cap - DBC_V5_HDRS_LEN : dev->max_mtu)))
		goto drop;

	/*
	 * p0-integrity: a single packet never defers its L4 checksum across DbC:
	 * non-GSO CHECKSUM_PARTIAL is finished here, before the copy, and
	 * travels with flags 0 (skb_csum_hwoffload_help() with no features
	 * resolves an SCTP CRC32c skb with CRC32c). Only a TSO skb keeps its
	 * partial checksum, as F_NEEDS_CSUM | F_GSO metadata the peer's stack
	 * finishes per segment; the superframe CRC32C protects its bytes.
	 */
	if (gso) {
		int start = skb_checksum_start_offset(skb);

		/* p4a: only a FULL-CRC superframe may carry TSO */
		if (priv->v5_crc_mode != DBC_NET_V5_CRC_FULL ||
		    skb->ip_summed != CHECKSUM_PARTIAL || start < 0 ||
		    start > U16_MAX)
			goto drop;
		sub_flags = DBC_NET_V5_F_NEEDS_CSUM;
		csum_start = (u16)start;
		csum_offset = skb->csum_offset;
		if (dbc_v5_gso_wire(skb, &sub_flags, &gso_type, &gso_size))
			goto drop;
	} else if (skb->ip_summed == CHECKSUM_PARTIAL &&
		   skb_csum_hwoffload_help(skb, 0)) {
		goto drop;
	}

	if (gso && priv->tx_sg_on) {
		int ret = usb_dbc_v5_xmit_sg(priv, skb, sub_flags, gso_type,
					     gso_size, csum_start, csum_offset);

		if (!ret)
			return NETDEV_TX_OK;
		if (ret == -EBUSY)
			return NETDEV_TX_BUSY;
		if (ret != -EAGAIN)
			goto drop;
		/* -EAGAIN: this skb is not SG-able; copy it below */
	} else if (priv->tx_sg_on && skb_is_nonlinear(skb)) {
		/* Phase 5: zero-copy sg_table TX for non-GSO paged SKBs */
		int ret = usb_dbc_v5_xmit_sg(priv, skb, sub_flags, gso_type,
					     gso_size, csum_start, csum_offset);

		if (!ret)
			return NETDEV_TX_OK;
		if (ret == -EBUSY)
			return NETDEV_TX_BUSY;
		if (ret != -EAGAIN)
			goto drop;
		/* -EAGAIN: frag_list or too many frags; copy it below */
	}

	spin_lock_irqsave(&priv->tx_lock, flags);
	if (unlikely(READ_ONCE(priv->stopped) || READ_ONCE(priv->dead) ||
		     READ_ONCE(priv->tx_halted) || !netif_carrier_ok(dev))) {
		if (READ_ONCE(priv->tx_halted)) {
			netif_stop_queue(dev);
			spin_unlock_irqrestore(&priv->tx_lock, flags);
			return NETDEV_TX_BUSY;
		}
		spin_unlock_irqrestore(&priv->tx_lock, flags);
		goto drop;
	}

	usb_dbc_tx_reap_locked(priv);
	sub = usb_dbc_v5_tx_reserve_locked(priv, skb->len);
	if (!sub) {
		netif_stop_queue(dev);
		usb_dbc_tx_spsc_recheck_locked(priv);
		spin_unlock_irqrestore(&priv->tx_lock, flags);
		return NETDEV_TX_BUSY;
	}
	slot = priv->tx_staging;
	if (unlikely(skb_copy_bits(skb, 0, sub + DBC_V5_SUB_HDR_LEN,
				   skb->len) < 0)) {
		usb_dbc_v5_tx_unreserve_locked(priv);
		atomic64_inc(&priv->tx_errors);
		spin_unlock_irqrestore(&priv->tx_lock, flags);
		dev_kfree_skb_any(skb);
		return NETDEV_TX_OK;
	}
	usb_dbc_v5_tx_commit_locked(priv, sub, skb->len, sub_flags, gso_type,
				    gso_size, csum_start, csum_offset);

	unsigned int win_us = min_t(unsigned int, READ_ONCE(coalesce_us),
				    DBC_MAX_COALESCE_US);
	unsigned int coal_b = priv->tx_coalesce_bytes;
	size_t coal_cap = coal_b < cap ? (size_t)coal_b : (size_t)cap;

	if (unlikely(READ_ONCE(priv->adaptive_coalesce) && priv->adapt_tick_fn))
		win_us = priv->adapt_tick_fn(priv, skb->len, win_us);

	flush_now = gso || slot->tx_pkt_count >= DBC_NET_V5_MAX_SUBFRAMES ||
		    cap < DBC_NET_V5_PAD(priv->tx_staging_len) +
			  DBC_V5_SUB_HDR_LEN + 64U ||
		    (coal_b && priv->tx_staging_len >= coal_cap) ||
		    win_us == 0 ||
		    (!READ_ONCE(priv->adaptive_coalesce) &&
		     !netdev_xmit_more() && priv->tx_in_flight < 2U);

	if (flush_now) {
		size_t submit_len = priv->tx_staging_len;

		priv->tx_staging = NULL;
		priv->tx_staging_len = 0;
		dbc_submit_tx_locked(priv, slot, submit_len);
		if (unlikely(READ_ONCE(priv->adaptive_coalesce) && priv->b7_stat_fn))
			priv->b7_stat_fn(priv, DBC_B7_STAT_ADAPT_FLUSH);
	} else if (!priv->tx_timer_armed) {
		priv->tx_timer_armed = true;
		hrtimer_start(&priv->tx_coalesce_timer,
			      ns_to_ktime((u64)win_us * 1000ULL),
			      HRTIMER_MODE_REL);
		if (unlikely(READ_ONCE(priv->adaptive_coalesce) && priv->b7_stat_fn))
			priv->b7_stat_fn(priv, DBC_B7_STAT_ADAPT_HOLD);
	}

	if (!priv->tx_staging && list_empty(&priv->tx_free_list))
		netif_stop_queue(dev);
	usb_dbc_tx_spsc_recheck_locked(priv);
	spin_unlock_irqrestore(&priv->tx_lock, flags);

	consume_skb(skb);
	return NETDEV_TX_OK;

drop:
	atomic64_inc(&priv->tx_dropped);
	dev_kfree_skb_any(skb);
	return NETDEV_TX_OK;
}

static netdev_tx_t usb_dbc_start_xmit(struct sk_buff *skb,
				      struct net_device *dev)
{
	struct usb_dbc_net *priv = netdev_priv(dev);
	unsigned int hlen = dbc_hdr_len(priv);
	size_t frame_len;
	unsigned long flags;
	struct dbc_urb_slot *slot;
	bool flush_now;
	int copy_ret;

	if (priv->is_v5)
		return usb_dbc_v5_start_xmit(skb, dev);

	if (unlikely(skb->len == 0 || skb->len > dev->max_mtu)) {
		atomic64_inc(&priv->tx_dropped);
		dev_kfree_skb_any(skb);
		return NETDEV_TX_OK;
	}

	/*
	 * p0-integrity: never defer an L4 checksum across DbC. No NETIF_F_HW_CSUM
	 * or GSO feature is advertised, so the stack finishes checksums and
	 * segments upstream; anything still CHECKSUM_PARTIAL is finished here
	 * before it is copied into the URB, and every v4 header carries flags 0
	 * (both RX parsers reject F_NEEDS_CSUM). skb_csum_hwoffload_help() with
	 * no features resolves a csum_not_inet (SCTP CRC32c) skb with CRC32c
	 * instead of folding an Internet checksum into it; failure drops.
	 */
	if (unlikely(skb_is_gso(skb)) ||
	    (skb->ip_summed == CHECKSUM_PARTIAL &&
	     skb_csum_hwoffload_help(skb, 0))) {
		atomic64_inc(&priv->tx_dropped);
		dev_kfree_skb_any(skb);
		return NETDEV_TX_OK;
	}

	frame_len = (size_t)hlen + skb->len;
	if (unlikely(frame_len > priv->urb_buf_size)) {
		atomic64_inc(&priv->tx_dropped);
		dev_kfree_skb_any(skb);
		return NETDEV_TX_OK;
	}

	spin_lock_irqsave(&priv->tx_lock, flags);

	if (unlikely(READ_ONCE(priv->stopped) || READ_ONCE(priv->dead) ||
		     READ_ONCE(priv->tx_halted) || !netif_carrier_ok(dev))) {
		if (READ_ONCE(priv->tx_halted)) {
			netif_stop_queue(dev);
			spin_unlock_irqrestore(&priv->tx_lock, flags);
			return NETDEV_TX_BUSY;
		}
		spin_unlock_irqrestore(&priv->tx_lock, flags);
		atomic64_inc(&priv->tx_dropped);
		dev_kfree_skb_any(skb);
		return NETDEV_TX_OK;
	}

	usb_dbc_tx_reap_locked(priv);
	/* Flush pending staged URB if this frame does not fit, then reserve */
	slot = usb_dbc_tx_reserve_locked(priv, frame_len);
	if (!slot) {
		netif_stop_queue(dev);
		usb_dbc_tx_spsc_recheck_locked(priv);
		spin_unlock_irqrestore(&priv->tx_lock, flags);
		return NETDEV_TX_BUSY;
	}

	dbc_write_hdr((u8 *)slot->buf + priv->tx_staging_len, priv->is_v4,
		      skb->len);
	copy_ret = skb_copy_bits(skb, 0,
				 (u8 *)slot->buf + priv->tx_staging_len + hlen,
				 skb->len);
	if (unlikely(copy_ret < 0)) {
		if (priv->tx_staging_len == 0) {
			priv->tx_staging = NULL;
			list_add_tail(&slot->list, &priv->tx_free_list);
		}
		atomic64_inc(&priv->tx_errors);
		spin_unlock_irqrestore(&priv->tx_lock, flags);
		dev_kfree_skb_any(skb);
		return NETDEV_TX_OK;
	}

	usb_dbc_tx_commit_locked(priv, slot, frame_len, skb->len);

	{
		unsigned int win_us = min_t(unsigned int, READ_ONCE(coalesce_us),
					    DBC_MAX_COALESCE_US);

		if (unlikely(READ_ONCE(priv->adaptive_coalesce) && priv->adapt_tick_fn))
			win_us = priv->adapt_tick_fn(priv, skb->len, win_us);

		flush_now = false;
		if (priv->tx_staging_len + hlen + 64U > priv->urb_buf_size) {
			flush_now = true;
		} else if (priv->is_v4 && priv->tx_coalesce_bytes &&
			   priv->tx_staging_len >= priv->tx_coalesce_bytes) {
			flush_now = true;
		} else if (!netdev_xmit_more() && !READ_ONCE(priv->adaptive_coalesce)) {
			if (!priv->is_v4 || win_us == 0 || priv->tx_in_flight < 2U)
				flush_now = true;
		} else if (win_us == 0) {
			flush_now = true;
		}

		if (flush_now) {
			size_t submit_len = priv->tx_staging_len;

			priv->tx_staging = NULL;
			priv->tx_staging_len = 0;
			dbc_submit_tx_locked(priv, slot, submit_len);
		} else if (win_us == 0) {
			size_t submit_len = priv->tx_staging_len;

			priv->tx_staging = NULL;
			priv->tx_staging_len = 0;
			dbc_submit_tx_locked(priv, slot, submit_len);
		} else if (!priv->tx_timer_armed) {
			priv->tx_timer_armed = true;
			hrtimer_start(&priv->tx_coalesce_timer,
				      ns_to_ktime((u64)win_us * 1000ULL),
				      HRTIMER_MODE_REL);
		}
	}

	if (!priv->tx_staging && list_empty(&priv->tx_free_list))
		netif_stop_queue(dev);
	usb_dbc_tx_spsc_recheck_locked(priv);

	spin_unlock_irqrestore(&priv->tx_lock, flags);

	/* Free skb outside IRQ-disabled tx_lock */
	consume_skb(skb);
	return NETDEV_TX_OK;
}

static void usb_dbc_free_rings(struct usb_dbc_net *priv)
{
	unsigned int i;

	if (priv->rx_slots) {
		for (i = 0; i < priv->rx_urb_count; i++) {
			struct dbc_urb_slot *slot = &priv->rx_slots[i];

			if (slot->page && priv->rx_pool)
				page_pool_put_full_page(priv->rx_pool,
							slot->page, false);
			else if (slot->buf)
				usb_free_coherent(priv->udev, slot->buf_size,
						  slot->buf, slot->dma);
			slot->page = NULL;
			slot->buf = NULL;
			slot->dma = 0;
			slot->buf_size = 0;
			usb_free_urb(slot->urb);
		}
		kfree(priv->rx_slots);
		priv->rx_slots = NULL;
	}

	/* Pages still held by skbs come back through skb recycling first */
	if (priv->rx_pool) {
		page_pool_destroy(priv->rx_pool);
		priv->rx_pool = NULL;
	}
	priv->rx_dma_dev = NULL;
	priv->rx_pp_truesize = 0;

	if (priv->tx_slots) {
		for (i = 0; i < priv->tx_urb_count; i++) {
			struct dbc_urb_slot *slot = &priv->tx_slots[i];

			if (slot->buf)
				usb_free_coherent(priv->udev, slot->buf_size,
						  slot->buf, slot->dma);
			/* tx_sg: every URB is dead, so no skb is still mapped */
			if (slot->tx_skb) {
				dev_kfree_skb_any(slot->tx_skb);
				slot->tx_skb = NULL;
			}
			if (slot->sg_table.sgl)
				sg_free_table(&slot->sg_table);
			slot->sg = NULL;
			kfree(slot->sg_hdr);
			slot->sg_hdr = NULL;
			usb_free_urb(slot->urb);
		}
		kfree(priv->tx_slots);
		priv->tx_slots = NULL;
	}

	kvfree(priv->rx_carry);
	priv->rx_carry = NULL;
	priv->rx_carry_len = 0;
	priv->rx_carry_cap = 0;
}

/*
 * v5: RX URB buffers come from a page_pool pre-mapped for the HCD's DMA
 * device (the device usb_alloc_coherent() and URB mapping use), so a large
 * last subframe goes up as a page frag and the page is recycled when the
 * stack frees it. An HCD without DMA, or a pool that cannot be created,
 * keeps the coherent buffers (copy delivery, same wire behaviour).
 */
static void usb_dbc_v5_rx_pool_create(struct usb_dbc_net *priv)
{
	struct usb_hcd *hcd = bus_to_hcd(priv->udev->bus);
	struct device *dma_dev = priv->udev->bus->sysdev;
	struct page_pool_params pp = { 0 };
	struct page_pool *pool;

	priv->rx_pool = NULL;
	priv->rx_dma_dev = NULL;
	priv->rx_pp_truesize = 0;
	if (!priv->is_v5 || !dma_dev || !hcd_uses_dma(hcd))
		return;

	pp.order = get_order(priv->urb_buf_size);
	/*
	 * p4a rx_pool_size: pages freed outside NAPI (TCP recvmsg) come
	 * back through this ptr_ring; when it is full they go to the page
	 * allocator and every later refill allocates (and, with
	 * init_on_alloc, zeroes) a fresh 64 KiB page: rx_page_pool_ring_full /
	 * rx_page_pool_slow_allocs in ethtool -S measure exactly that.
	 */
	pp.pool_size = rx_pool_size ?
		       clamp_t(unsigned int, rx_pool_size, priv->rx_urb_count,
			       DBC_MAX_RX_POOL_SIZE) :
		       priv->rx_urb_count * 2U;
	pp.nid = dev_to_node(dma_dev);
	pp.dev = dma_dev;
	pp.napi = &priv->napi;
	pp.dma_dir = DMA_FROM_DEVICE;
	pp.flags = PP_FLAG_DMA_MAP | PP_FLAG_DMA_SYNC_DEV;
	pp.max_len = priv->urb_buf_size;
	pp.offset = 0;

	pool = page_pool_create(&pp);
	if (IS_ERR(pool)) {
		netdev_info(priv->netdev,
			    "v5 RX page_pool unavailable (%ld): coherent URB buffers\n",
			    PTR_ERR(pool));
		return;
	}
	priv->rx_pool = pool;
	priv->rx_dma_dev = dma_dev;
	priv->rx_pp_truesize = PAGE_SIZE << pp.order;
}

static int usb_dbc_alloc_rings(struct usb_dbc_net *priv)
{
	unsigned int i;
	size_t max_frame = (size_t)dbc_hdr_len(priv) + priv->netdev->max_mtu;

	/* v5: a superframe split across URBs is carried whole (<= 64 KiB) */
	if (priv->is_v5)
		max_frame = max_t(size_t, max_frame, DBC_NET_V5_MAX_SF);
	priv->rx_carry_cap = priv->urb_buf_size + max_frame + 64U;
	priv->rx_carry = kvzalloc(priv->rx_carry_cap, GFP_KERNEL);
	if (!priv->rx_carry)
		return -ENOMEM;
	priv->rx_carry_len = 0;
	priv->rx_resync = false;
	priv->rx_v4_desync = false;
	priv->rx_v4_await_zlp = false;
	priv->rx_v5_desync = false;
	priv->rx_v5_seq_valid = false;

	priv->rx_slots = kcalloc(priv->rx_urb_count, sizeof(*priv->rx_slots),
				 GFP_KERNEL);
	priv->tx_slots = kcalloc(priv->tx_urb_count, sizeof(*priv->tx_slots),
				 GFP_KERNEL);
	if (!priv->rx_slots || !priv->tx_slots) {
		usb_dbc_free_rings(priv);
		return -ENOMEM;
	}

	INIT_LIST_HEAD(&priv->rx_done_list);
	INIT_LIST_HEAD(&priv->rx_parked_list);
	INIT_LIST_HEAD(&priv->tx_free_list);
	/* p4a tx_spsc: empty ring (no URB is in flight yet) */
	WRITE_ONCE(priv->tx_done.head, 0U);
	WRITE_ONCE(priv->tx_done.tail, 0U);

	usb_dbc_v5_rx_pool_create(priv);

	for (i = 0; i < priv->rx_urb_count; i++) {
		struct dbc_urb_slot *slot = &priv->rx_slots[i];

		INIT_LIST_HEAD(&slot->list);
		slot->priv = priv;
		slot->buf_size = priv->urb_buf_size;
		slot->urb = usb_alloc_urb(0, GFP_KERNEL);
		if (!slot->urb)
			goto err_alloc;
		if (priv->rx_pool) {
			/* NAPI is not enabled yet: the pool has one user */
			slot->page = page_pool_alloc_pages(priv->rx_pool,
							   GFP_KERNEL);
			if (!slot->page)
				goto err_alloc;
			slot->buf = page_address(slot->page);
			slot->dma = page_pool_get_dma_addr(slot->page);
			continue;
		}
		slot->buf = usb_alloc_coherent(priv->udev, slot->buf_size,
					       GFP_KERNEL, &slot->dma);
		if (!slot->buf)
			goto err_alloc;
	}

	for (i = 0; i < priv->tx_urb_count; i++) {
		struct dbc_urb_slot *slot = &priv->tx_slots[i];

		INIT_LIST_HEAD(&slot->list);
		slot->priv = priv;
		slot->buf_size = priv->urb_buf_size;
		slot->urb = usb_alloc_urb(0, GFP_KERNEL);
		if (!slot->urb)
			goto err_alloc;
		slot->buf = usb_alloc_coherent(priv->udev, slot->buf_size,
					       GFP_KERNEL, &slot->dma);
		if (!slot->buf)
			goto err_alloc;
		if (priv->tx_sg_on) {
			/* tx_sg: header + sg_table preallocated, never per packet */
			slot->sg_hdr = kzalloc(DBC_V5_HDRS_LEN, GFP_KERNEL);
			if (!slot->sg_hdr ||
			    sg_alloc_table(&slot->sg_table, DBC_TX_SG_ENTS,
					   GFP_KERNEL))
				goto err_alloc;
			slot->sg = slot->sg_table.sgl;
		}
		list_add_tail(&slot->list, &priv->tx_free_list);
	}

	return 0;

err_alloc:
	usb_dbc_free_rings(priv);
	return -ENOMEM;
}

static int usb_dbc_open(struct net_device *dev)
{
	struct usb_dbc_net *priv = netdev_priv(dev);
	unsigned int i;
	int ret;

	if (READ_ONCE(priv->dead))
		return -ENODEV;

	priv->adaptive_coalesce = READ_ONCE(dbc_adaptive_coalesce);
	priv->rx_zerocopy = READ_ONCE(dbc_rx_zerocopy);
	priv->adaptive_win_us = 0U;

	ret = usb_dbc_alloc_rings(priv);
	if (ret < 0)
		return ret;

	WRITE_ONCE(priv->stopped, false);
	WRITE_ONCE(priv->rx_halted, false);
	WRITE_ONCE(priv->tx_halted, false);
	priv->tx_epipe_seen = false;
	priv->tx_timer_armed = false;
	priv->tx_staging = NULL;
	priv->tx_staging_len = 0;
	priv->tx_in_flight = 0;
	netdev_reset_queue(dev);

	napi_enable(&priv->napi);
	WRITE_ONCE(priv->napi_enabled, true);

	if (priv->xdp_capable) {
		ret = xdp_rxq_info_reg(&priv->xdp_rxq, dev, 0, priv->napi.napi_id);
		if (!ret)
			ret = xdp_rxq_info_reg_mem_model(&priv->xdp_rxq,
							 MEM_TYPE_PAGE_SHARED, NULL);
		if (ret < 0) {
			netdev_err(dev, "xdp_rxq_info registration failed: %d\n", ret);
			goto err_prime;
		}
	}

	for (i = 0; i < priv->rx_urb_count; i++) {
		ret = usb_dbc_submit_rx_slot(priv, &priv->rx_slots[i], GFP_KERNEL);
		if (ret < 0) {
			netdev_err(dev, "failed to prime RX URB %u: %d\n", i, ret);
			goto err_prime;
		}
	}

	netif_carrier_on(dev);
	netif_start_queue(dev);
	return 0;

err_prime:
	WRITE_ONCE(priv->stopped, true);
	smp_mb();
	usb_kill_anchored_urbs(&priv->rx_anchor);
	cancel_work_sync(&priv->rx_halt_work);
	cancel_work_sync(&priv->tx_halt_work);
	cancel_delayed_work_sync(&priv->rx_resubmit_work);
	WRITE_ONCE(priv->napi_enabled, false);
	napi_disable(&priv->napi);
	if (xdp_rxq_info_is_reg(&priv->xdp_rxq))
		xdp_rxq_info_unreg(&priv->xdp_rxq);
	cancel_work_sync(&priv->rx_halt_work);
	cancel_work_sync(&priv->tx_halt_work);
	cancel_delayed_work_sync(&priv->rx_resubmit_work);
	usb_kill_anchored_urbs(&priv->rx_anchor);
	usb_kill_anchored_urbs(&priv->tx_anchor);
	usb_dbc_free_rings(priv);
	return ret;
}

static int usb_dbc_stop(struct net_device *dev)
{
	struct usb_dbc_net *priv = netdev_priv(dev);
	unsigned long flags;

	WRITE_ONCE(priv->stopped, true);
	smp_mb();
	/*
	 * ndo_xdp_xmit is not fenced by dev_deactivate(): it checks `stopped`
	 * under tx_lock. After this lock/unlock no tx_lock holder can still
	 * see stopped == false, so every URB it submitted is anchored before
	 * the kills below and no hrtimer re-arm can follow hrtimer_cancel().
	 */
	spin_lock_irqsave(&priv->tx_lock, flags);
	spin_unlock_irqrestore(&priv->tx_lock, flags);
	netif_carrier_off(dev);
	netif_tx_stop_all_queues(dev);

	hrtimer_cancel(&priv->tx_coalesce_timer);

	usb_kill_anchored_urbs(&priv->rx_anchor);
	usb_kill_anchored_urbs(&priv->tx_anchor);

	cancel_work_sync(&priv->rx_halt_work);
	cancel_work_sync(&priv->tx_halt_work);
	cancel_delayed_work_sync(&priv->rx_resubmit_work);

	WRITE_ONCE(priv->napi_enabled, false);
	napi_disable(&priv->napi);
	if (xdp_rxq_info_is_reg(&priv->xdp_rxq))
		xdp_rxq_info_unreg(&priv->xdp_rxq);

	cancel_work_sync(&priv->rx_halt_work);
	cancel_work_sync(&priv->tx_halt_work);
	cancel_delayed_work_sync(&priv->rx_resubmit_work);

	usb_kill_anchored_urbs(&priv->rx_anchor);
	usb_kill_anchored_urbs(&priv->tx_anchor);

	spin_lock_irqsave(&priv->tx_lock, flags);
	priv->tx_timer_armed = false;
	/* every TX URB is dead: settle slots still parked in the SPSC ring */
	usb_dbc_tx_reap_locked(priv);
	if (priv->tx_staging) {
		struct dbc_urb_slot *slot = priv->tx_staging;

		priv->tx_staging = NULL;
		priv->tx_staging_len = 0;
		slot->tx_pkt_bytes = 0;
		slot->tx_pkt_count = 0;
		list_add_tail(&slot->list, &priv->tx_free_list);
	}
	priv->tx_in_flight = 0;
	spin_unlock_irqrestore(&priv->tx_lock, flags);

	spin_lock_irqsave(&priv->rx_lock, flags);
	INIT_LIST_HEAD(&priv->rx_done_list);
	INIT_LIST_HEAD(&priv->rx_parked_list);
	spin_unlock_irqrestore(&priv->rx_lock, flags);

	netdev_reset_queue(dev);
	usb_dbc_free_rings(priv);
	return 0;
}

static void usb_dbc_tx_timeout(struct net_device *dev, unsigned int txqueue)
{
	struct usb_dbc_net *priv = netdev_priv(dev);
	unsigned long flags;
	bool need_halt_recovery = false;

	(void)txqueue;
	netdev_warn_once(dev, "TX timeout (in_flight=%u epipe=%u)\n",
			 priv->tx_in_flight, priv->tx_epipe_seen ? 1U : 0U);

	spin_lock_irqsave(&priv->tx_lock, flags);
	usb_dbc_tx_reap_locked(priv);
	if (!READ_ONCE(priv->stopped) && !READ_ONCE(priv->dead)) {
		if (priv->tx_epipe_seen && !READ_ONCE(priv->tx_halted)) {
			WRITE_ONCE(priv->tx_halted, true);
			netif_stop_queue(dev);
			need_halt_recovery = true;
		} else if (!READ_ONCE(priv->tx_halted)) {
			if (priv->tx_staging && priv->tx_staging_len > 0) {
				struct dbc_urb_slot *slot = priv->tx_staging;
				size_t len = priv->tx_staging_len;

				priv->tx_staging = NULL;
				priv->tx_staging_len = 0;
				dbc_submit_tx_locked(priv, slot, len);
			}
			if (!list_empty(&priv->tx_free_list))
				netif_wake_queue(dev);
		}
	}
	spin_unlock_irqrestore(&priv->tx_lock, flags);

	if (need_halt_recovery)
		schedule_work(&priv->tx_halt_work);
}

static void usb_dbc_get_stats64(struct net_device *dev,
				struct rtnl_link_stats64 *stats)
{
	struct usb_dbc_net *priv = netdev_priv(dev);

	stats->rx_packets = (u64)atomic64_read(&priv->rx_packets);
	stats->rx_bytes = (u64)atomic64_read(&priv->rx_bytes);
	stats->rx_errors = (u64)atomic64_read(&priv->rx_errors);
	stats->rx_frame_errors = (u64)atomic64_read(&priv->rx_frame_errors);
	stats->rx_dropped = (u64)atomic64_read(&priv->rx_dropped);
	stats->tx_packets = (u64)atomic64_read(&priv->tx_packets);
	stats->tx_bytes = (u64)atomic64_read(&priv->tx_bytes);
	stats->tx_errors = (u64)atomic64_read(&priv->tx_errors);
	stats->tx_dropped = (u64)atomic64_read(&priv->tx_dropped);
}

/*
 * v5 only: keep TSO in hardware just for skbs the peer accepts
 * (dbc_v5_gso_skb_ok()) that fit one superframe (the same cap - HDRS bound
 * usb_dbc_v5_start_xmit() enforces, so a forwarded 63461..65536-byte GRO skb
 * is segmented, not dropped); everything else is segmented by the stack.
 * v3/v4 never enable TSO, so for them this is exactly the core default
 * (vlan_features_check()).
 */
static netdev_features_t usb_dbc_features_check(struct sk_buff *skb,
						struct net_device *dev,
						netdev_features_t features)
{
	struct usb_dbc_net *priv = netdev_priv(dev);

	features = vlan_features_check(skb, features);
	if (skb_is_gso(skb) &&
	    (!priv->is_v5 || priv->v5_crc_mode != DBC_NET_V5_CRC_FULL ||
	     !dbc_v5_gso_skb_ok(skb) ||
	     skb->len > usb_dbc_v5_tx_cap(priv) - DBC_V5_HDRS_LEN))
		features &= ~NETIF_F_GSO_MASK;
	return features;
}

/* xdp_ndo_xmit=N: exactly the legacy ops (no ndo_bpf, so XDP attach falls back to generic) */
static const struct net_device_ops usb_dbc_netdev_ops = {
	.ndo_open = usb_dbc_open,
	.ndo_stop = usb_dbc_stop,
	.ndo_start_xmit = usb_dbc_start_xmit,
	.ndo_tx_timeout = usb_dbc_tx_timeout,
	.ndo_features_check = usb_dbc_features_check,
	.ndo_get_stats64 = usb_dbc_get_stats64,
};

static const struct net_device_ops usb_dbc_netdev_xdp_ops = {
	.ndo_open = usb_dbc_open,
	.ndo_stop = usb_dbc_stop,
	.ndo_start_xmit = usb_dbc_start_xmit,
	.ndo_tx_timeout = usb_dbc_tx_timeout,
	.ndo_features_check = usb_dbc_features_check,
	.ndo_get_stats64 = usb_dbc_get_stats64,
	.ndo_change_mtu = usb_dbc_change_mtu,
	.ndo_bpf = usb_dbc_ndo_bpf,
	.ndo_xdp_xmit = usb_dbc_xdp_xmit,
};

static void usb_dbc_get_drvinfo(struct net_device *dev,
				struct ethtool_drvinfo *info)
{
	struct usb_dbc_net *priv = netdev_priv(dev);

	strscpy(info->driver, KBUILD_MODNAME, sizeof(info->driver));
	strscpy(info->version, USB_DBC_NET_VERSION, sizeof(info->version));
	usb_make_path(priv->udev, info->bus_info, sizeof(info->bus_info));
}

/*
 * ethtool -S: XDP counters (indices 0..4, xdp-transit), then the latched framing
 * (0 = v3, 1 = v4, 2 = v5, like xhci-dbgnet's wire_mode) and the v5
 * superframe counters; rx_page_pool_recycles is the v5 RX page_pool's
 * recycle count (cached + ring) since the last ifup.
 */
static const char usb_dbc_stats[][ETH_GSTRING_LEN] = {
	"xdp_pass",
	"xdp_drop",
	"xdp_redirect",
	"xdp_xmit",
	"xdp_xmit_err",
	/* p0-integrity: appended so existing indexes never move */
	"rx_short_trunc_drops",
	"rx_v4_flag_drops",
	"rx_v4_len_mismatch",
	/* v5 v5 (appended after the p0-integrity counters) */
	"wire_mode",
	"rx_superframes",
	"rx_subframes",
	"tx_superframes",
	"tx_subframes",
	"rx_page_pool_recycles",
	"rx_superframe_errors",
	"rx_v5_crc_err",
	"rx_v5_seq_gaps",
	"rx_v5_short_trunc_drops",
	/* p4a (appended): CRC mode, page_pool attribution, TX hot path */
	"v5_crc_mode",
	"rx_v5_crc_mode_drops",
	"rx_page_pool_slow_allocs",
	"rx_page_pool_ring_full",
	"tx_spsc_handoffs",
	"tx_sg_superframes",
};

static int usb_dbc_get_sset_count(struct net_device *dev, int sset)
{
	return sset == ETH_SS_STATS ? (int)ARRAY_SIZE(usb_dbc_stats) : -EOPNOTSUPP;
}

static void usb_dbc_get_strings(struct net_device *dev, u32 sset, u8 *data)
{
	if (sset == ETH_SS_STATS)
		memcpy(data, usb_dbc_stats, sizeof(usb_dbc_stats));
}

/* RTNL-serialized with ndo_stop, which destroys the v5 RX pool */
static void usb_dbc_get_stats(struct net_device *dev,
			      struct ethtool_stats *stats, u64 *data)
{
	struct usb_dbc_net *priv = netdev_priv(dev);
	u64 recycles = 0, slow = 0, ring_full = 0;

#ifdef CONFIG_PAGE_POOL_STATS
	struct page_pool_stats pps = { };

	if (priv->rx_pool && page_pool_get_stats(priv->rx_pool, &pps)) {
		recycles = pps.recycle_stats.cached + pps.recycle_stats.ring;
		/* fresh pages from the page allocator (zeroed under init_on_alloc) */
		slow = pps.alloc_stats.slow + pps.alloc_stats.slow_high_order;
		ring_full = pps.recycle_stats.ring_full;
	}
#endif
	data[0] = atomic64_read(&priv->xdp_pass);
	data[1] = atomic64_read(&priv->xdp_drop);
	data[2] = atomic64_read(&priv->xdp_redirect);
	data[3] = atomic64_read(&priv->xdp_xmit);
	data[4] = atomic64_read(&priv->xdp_xmit_err);
	data[5] = atomic64_read(&priv->rx_short_trunc_drops);
	data[6] = atomic64_read(&priv->rx_v4_flag_drops);
	data[7] = atomic64_read(&priv->rx_v4_len_mismatch);
	data[8] = priv->is_v5 ? 2U : priv->is_v4 ? 1U : 0U;
	data[9] = (u64)atomic64_read(&priv->rx_superframes);
	data[10] = (u64)atomic64_read(&priv->rx_subframes);
	data[11] = (u64)atomic64_read(&priv->tx_superframes);
	data[12] = (u64)atomic64_read(&priv->tx_subframes);
	data[13] = recycles;
	data[14] = (u64)atomic64_read(&priv->rx_superframe_errors);
	data[15] = (u64)atomic64_read(&priv->rx_v5_crc_err);
	data[16] = (u64)atomic64_read(&priv->rx_v5_seq_gaps);
	data[17] = (u64)atomic64_read(&priv->rx_v5_short_trunc_drops);
	data[18] = priv->v5_crc_mode;
	data[19] = (u64)atomic64_read(&priv->rx_v5_crc_mode_drops);
	data[20] = slow;
	data[21] = ring_full;
	data[22] = (u64)atomic64_read(&priv->tx_spsc_handoffs);
	data[23] = (u64)atomic64_read(&priv->tx_sg_superframes);
}

static const struct ethtool_ops usb_dbc_ethtool_ops = {
	.get_drvinfo = usb_dbc_get_drvinfo,
	.get_sset_count = usb_dbc_get_sset_count,
	.get_strings = usb_dbc_get_strings,
	.get_ethtool_stats = usb_dbc_get_stats,
	.get_link = ethtool_op_get_link,
};

static void usb_dbc_net_setup(struct net_device *dev)
{
	dev->netdev_ops = &usb_dbc_netdev_ops;
	dev->ethtool_ops = &usb_dbc_ethtool_ops;
	dev->type = ARPHRD_NONE;
	dev->flags = IFF_POINTOPOINT | IFF_NOARP | IFF_MULTICAST;
	dev->hard_header_len = 0;
	dev->addr_len = 0;
	dev->mtu = DBC_DEFAULT_MTU;
	dev->min_mtu = DBC_MIN_MTU;
	dev->max_mtu = DBC_MAX_MTU;
	dev->tx_queue_len = 256;
	dev->watchdog_timeo = 5 * HZ;
	dev->features = NETIF_F_SG | NETIF_F_GSO | NETIF_F_GRO;
	dev->hw_features = dev->features;
}

/* boylenet6 fail-closed module parameter bounds validators */
static inline bool dbc_rx_pool_size_valid(unsigned int pool_sz,
					  unsigned int rx_cnt)
{
	return pool_sz == 0U ||
	       (pool_sz >= rx_cnt && pool_sz <= DBC_MAX_RX_POOL_SIZE);
}

static inline bool dbc_rx_urb_batch_valid(unsigned int batch,
					  unsigned int rx_cnt)
{
	return batch == 0U ||
	       (batch <= DBC_MAX_RX_URB_BATCH && batch <= rx_cnt);
}

static inline bool dbc_tx_coalesce_bytes_valid(unsigned int bytes)
{
	return bytes == 0U ||
	       (bytes >= DBC_MIN_TX_COALESCE_BYTES && bytes <= DBC_NET_V5_MAX_SF);
}

/* boylenet7 fail-closed parameter bounds, adaptive window, ZC eligibility & pcpu stats */
static inline bool dbc_adaptive_coalesce_valid(unsigned int mode)
{
	return mode <= 1U;
}

static inline bool dbc_rx_zerocopy_valid(unsigned int mode)
{
	return mode <= 1U;
}

static unsigned int dbc_adaptive_coalesce_calc_us(unsigned int mode,
						  unsigned int base_us,
						  u32 pps_est, u32 avg_len,
						  unsigned int in_flight)
{
	unsigned int target_max;
	unsigned int win;
	unsigned int span;

	if (!mode)
		return min_t(unsigned int, base_us, DBC_MAX_COALESCE_US);
	if (pps_est < DBC_ADAPT_LOW_PPS || avg_len <= DBC_ADAPT_LAT_BYTES)
		return 0U;
	target_max = clamp_t(unsigned int,
			     base_us > DBC_ADAPT_COAL_DEFAULT_MAX_US ?
				base_us : DBC_ADAPT_COAL_DEFAULT_MAX_US,
			     DBC_ADAPT_COAL_DEFAULT_MAX_US,
			     DBC_ADAPT_COAL_MAX_US);
	if (pps_est >= DBC_ADAPT_HIGH_PPS &&
	    avg_len >= DBC_ADAPT_BULK_BYTES && in_flight >= 2U)
		return target_max;
	span = target_max - DBC_ADAPT_COAL_MIN_US;
	win = DBC_ADAPT_COAL_MIN_US +
	      (unsigned int)(((u64)clamp_t(u32, pps_est, DBC_ADAPT_LOW_PPS,
					   DBC_ADAPT_HIGH_PPS) -
			      DBC_ADAPT_LOW_PPS) * span /
			     (DBC_ADAPT_HIGH_PPS - DBC_ADAPT_LOW_PPS));
	if (in_flight < 2U)
		win = min_t(unsigned int, win, target_max / 2U);
	return clamp_t(unsigned int, win, DBC_ADAPT_COAL_MIN_US,
		       DBC_ADAPT_COAL_MAX_US);
}

static bool dbc_rx_zc_eligible(unsigned int mode, bool has_page,
			       bool has_xdp, bool is_gso,
			       u32 l3_off, u32 plen, u32 page_size)
{
	if (!mode || !has_page)
		return false;
	if (has_xdp && !is_gso)
		return false;
	if (plen < DBC_V5_RX_ZC_OPT_MIN)
		return false;
	if (l3_off & (DBC_NET_V5_ALIGN - 1U))
		return false;
	if (l3_off > page_size || plen > page_size - l3_off)
		return false;
	return true;
}

/* Separate RX (NAPI) and TX (tx_lock irqsave) seqcounts prevent same-CPU races */
struct dbc_pcpu_stats {
	struct u64_stats_sync rx_syncp;
	u64 rx_zc_hits;
	u64 rx_zc_fallbacks;
	struct u64_stats_sync tx_syncp;
	u64 tx_bounce_hits;
	u64 tx_bounce_fallbacks;
	u64 adapt_coalesce_holds;
	u64 adapt_coalesce_flushes;
};

struct dbc_b7_state {
	struct dbc_pcpu_stats __percpu *pcpu_stats;
	u64 adapt_epoch_ns;
	u32 adapt_epoch_pkts;
	u64 adapt_epoch_bytes;
	bool sysfs_created;
};

static void dbc_b7_rx_stat_inc(struct usb_dbc_net *priv, bool hit)
{
	struct dbc_pcpu_stats *s;

	if (!priv->b7 || !priv->b7->pcpu_stats)
		return;
	s = this_cpu_ptr(priv->b7->pcpu_stats);
	u64_stats_update_begin(&s->rx_syncp);
	if (hit)
		s->rx_zc_hits++;
	else
		s->rx_zc_fallbacks++;
	u64_stats_update_end(&s->rx_syncp);
}

static void usb_dbc_b7_stat_inc(struct usb_dbc_net *priv, unsigned int stat_id)
{
	struct dbc_pcpu_stats *s;

	if (!priv->b7 || !priv->b7->pcpu_stats)
		return;
	s = this_cpu_ptr(priv->b7->pcpu_stats);
	u64_stats_update_begin(&s->tx_syncp);
	switch (stat_id) {
	case DBC_B7_STAT_TX_BOUNCE_HIT:
		s->tx_bounce_hits++;
		break;
	case DBC_B7_STAT_TX_BOUNCE_FALLBACK:
		s->tx_bounce_fallbacks++;
		break;
	case DBC_B7_STAT_ADAPT_HOLD:
		s->adapt_coalesce_holds++;
		break;
	case DBC_B7_STAT_ADAPT_FLUSH:
		s->adapt_coalesce_flushes++;
		break;
	default:
		break;
	}
	u64_stats_update_end(&s->tx_syncp);
}

/* Caller holds priv->tx_lock (irqsave) */
static unsigned int usb_dbc_b7_adapt_tick(struct usb_dbc_net *priv,
					  u32 pkt_len, unsigned int base_us)
{
	struct dbc_b7_state *b7 = priv->b7;
	u64 now;

	if (!b7)
		return base_us;
	if (pkt_len <= DBC_ADAPT_LAT_BYTES && priv->tx_in_flight == 0U) {
		WRITE_ONCE(priv->adaptive_win_us, 0U);
		return 0U;
	}
	now = ktime_get_ns();
	b7->adapt_epoch_pkts++;
	b7->adapt_epoch_bytes += pkt_len;
	if (!b7->adapt_epoch_ns || now - b7->adapt_epoch_ns >= DBC_ADAPT_EPOCH_NS) {
		u64 dt = b7->adapt_epoch_ns ? (now - b7->adapt_epoch_ns) :
			 DBC_ADAPT_EPOCH_NS;
		u32 pps = dt ? (u32)div64_u64((u64)b7->adapt_epoch_pkts *
					      NSEC_PER_SEC, dt) : 0U;
		u32 avg = b7->adapt_epoch_pkts ?
			  (u32)div64_u64(b7->adapt_epoch_bytes,
					 b7->adapt_epoch_pkts) : pkt_len;
		unsigned int win = dbc_adaptive_coalesce_calc_us(
			1U, base_us, pps, avg, priv->tx_in_flight);

		WRITE_ONCE(priv->adaptive_win_us, win);
		b7->adapt_epoch_ns = now;
		b7->adapt_epoch_pkts = 0U;
		b7->adapt_epoch_bytes = 0ULL;
	}
	return READ_ONCE(priv->adaptive_win_us);
}

/*
 * boylenet7 read-only zero-copy slice for non-GSO subframes: never writes into
 * @page, so multiple aligned subframes from one page_pool page are safe to share
 * until freed. Single-subframe GSO stays on the audited usb_dbc_v5_rx_zc() path.
 */
static bool usb_dbc_v5_rx_zc_slice(struct usb_dbc_net *priv, struct page *page,
				   u32 l3_off, u32 plen,
				   const struct dbc_rx_meta *m)
{
	struct sk_buff *skb;
	const u8 *l3;
	u32 truesize;
	u32 hlen = DBC_V5_RX_HDR_COPY;

	if (m->gso_type || hlen >= plen)
		return false;
	skb = napi_alloc_skb(&priv->napi, hlen);
	if (unlikely(!skb))
		return false;
	l3 = (const u8 *)page_address(page) + l3_off;
	skb_put_data(skb, l3, hlen);
	truesize = min_t(u32, priv->rx_pp_truesize,
			 ALIGN(plen - hlen, PAGE_SIZE));
	page_pool_ref_page(page);
	skb_add_rx_frag(skb, 0, page, (int)(l3_off + hlen),
			(int)(plen - hlen), truesize);
	skb_mark_for_recycle(skb);
	skb_reset_mac_header(skb);
	skb->protocol = (skb->data[0] >> 4) == 6 ? htons(ETH_P_IPV6) :
						   htons(ETH_P_IP);
	skb->ip_summed = CHECKSUM_NONE;
	usb_dbc_rx_deliver_skb(priv, skb);
	atomic64_inc(&priv->rx_packets);
	atomic64_add(plen, &priv->rx_bytes);
	return true;
}

/*
 * DMA-safe multi-subframe ZC delivery: defer @fresh allocation until a
 * subframe is actually eligible for usb_dbc_v5_rx_zc_slice(), and still
 * allocate @fresh BEFORE taking any slice reference on slot->page so the HCD
 * can never DMA-overwrite a live TCP frag. Single-subframe GSO allocates its
 * own replacement page inside usb_dbc_v5_rx_zc().
 */
static void usb_dbc_v5_deliver_sf_zc(struct usb_dbc_net *priv, const u8 *buf,
				     struct dbc_urb_slot *slot)
{
	struct dbc_net_v5_sf_hdr h;
	struct page *page = slot ? slot->page : NULL;
	struct page *fresh = NULL;
	bool fresh_tried = false;
	bool has_xdp = rcu_access_pointer(priv->xdp_prog) != NULL;
	u32 zc_refs = 0U;
	u32 off = sizeof(h);
	u16 nr, i, seq;

	memcpy(&h, buf, sizeof(h));
	nr = be16_to_cpu(h.nr_frames);
	seq = be16_to_cpu(h.seq);
	if (priv->rx_v5_seq_valid && seq != priv->rx_v5_next_seq)
		atomic64_inc(&priv->rx_v5_seq_gaps);
	priv->rx_v5_next_seq = seq + 1U;
	priv->rx_v5_seq_valid = true;

	for (i = 0; i < nr; i++) {
		struct dbc_net_v5_sub_hdr sh;
		struct dbc_rx_meta m = { 0 };
		u32 plen;
		bool elig;

		off = DBC_NET_V5_PAD(off);
		memcpy(&sh, buf + off, sizeof(sh));
		off += sizeof(sh);
		plen = be32_to_cpu(sh.len);
		if (sh.flags & DBC_NET_V5_F_GSO) {
			m.flags = sh.flags;
			m.gso_type = sh.gso_type;
			m.gso_size = be16_to_cpu(sh.gso_size);
			m.csum_start = be16_to_cpu(sh.csum_start);
			m.csum_offset = be16_to_cpu(sh.csum_offset);
		}
		if (nr == 1U && m.gso_type && slot &&
		    usb_dbc_v5_rx_zc(priv, slot, off, plen, &m)) {
			/* usb_dbc_v5_rx_zc() already swapped slot->page */
			dbc_b7_rx_stat_inc(priv, true);
			off += plen;
			continue;
		}
		elig = !m.gso_type &&
		       dbc_rx_zc_eligible(1U, page != NULL, has_xdp, false,
					  off, plen, priv->rx_pp_truesize);
		if (elig && !fresh && !fresh_tried) {
			fresh = page_pool_dev_alloc_pages(priv->rx_pool);
			fresh_tried = true;
		}
		if (elig && fresh &&
		    usb_dbc_v5_rx_zc_slice(priv, page, off, plen, &m)) {
			zc_refs++;
			dbc_b7_rx_stat_inc(priv, true);
		} else {
			usb_dbc_deliver_l3(priv, buf + off, plen, &m);
			dbc_b7_rx_stat_inc(priv, false);
		}
		off += plen;
	}

	if (fresh) {
		if (zc_refs > 0U) {
			/* Sliced skbs own @page via page_pool_ref_page(); drop driver ref */
			slot->page = fresh;
			slot->buf = page_address(fresh);
			slot->dma = page_pool_get_dma_addr(fresh);
			page_pool_recycle_direct(priv->rx_pool, page);
		} else {
			page_pool_recycle_direct(priv->rx_pool, fresh);
		}
	}
	atomic64_inc(&priv->rx_superframes);
	atomic64_add(nr, &priv->rx_subframes);
}

static u64 dbc_b7_sum_stat(const struct usb_dbc_net *priv, unsigned int which)
{
	u64 total = 0;
	int cpu;

	if (!priv->b7 || !priv->b7->pcpu_stats)
		return 0;
	for_each_possible_cpu(cpu) {
		const struct dbc_pcpu_stats *s =
			per_cpu_ptr(priv->b7->pcpu_stats, cpu);
		unsigned int start;
		u64 v = 0;

		if (which <= 1U) {
			do {
				start = u64_stats_fetch_begin(&s->rx_syncp);
				v = which == 0U ? s->rx_zc_hits :
						  s->rx_zc_fallbacks;
			} while (u64_stats_fetch_retry(&s->rx_syncp, start));
		} else {
			do {
				start = u64_stats_fetch_begin(&s->tx_syncp);
				if (which == 2U)
					v = s->tx_bounce_hits;
				else if (which == 3U)
					v = s->tx_bounce_fallbacks;
				else if (which == 4U)
					v = s->adapt_coalesce_holds;
				else
					v = s->adapt_coalesce_flushes;
			} while (u64_stats_fetch_retry(&s->tx_syncp, start));
		}
		total += v;
	}
	return total;
}

#define DBC_B7_PCPU_ATTR_RO(_name, _which)				\
static ssize_t _name##_show(struct device *dev,				\
			    struct device_attribute *attr, char *buf)	\
{									\
	struct usb_dbc_net *priv = netdev_priv(to_net_dev(dev));	\
	return sysfs_emit(buf, "%llu\n", dbc_b7_sum_stat(priv, _which));\
}									\
static DEVICE_ATTR_RO(_name)

DBC_B7_PCPU_ATTR_RO(rx_zc_hits, 0U);
DBC_B7_PCPU_ATTR_RO(rx_zc_fallbacks, 1U);
DBC_B7_PCPU_ATTR_RO(tx_bounce_hits, 2U);
DBC_B7_PCPU_ATTR_RO(tx_bounce_fallbacks, 3U);
DBC_B7_PCPU_ATTR_RO(adapt_coalesce_holds, 4U);
DBC_B7_PCPU_ATTR_RO(adapt_coalesce_flushes, 5U);

static ssize_t adaptive_coalesce_us_show(struct device *dev,
					 struct device_attribute *attr,
					 char *buf)
{
	struct usb_dbc_net *priv = netdev_priv(to_net_dev(dev));

	return sysfs_emit(buf, "%u\n", READ_ONCE(priv->adaptive_win_us));
}
static DEVICE_ATTR_RO(adaptive_coalesce_us);

static ssize_t tx_ring_depth_show(struct device *dev,
				  struct device_attribute *attr, char *buf)
{
	struct usb_dbc_net *priv = netdev_priv(to_net_dev(dev));

	return sysfs_emit(buf, "%u\n", priv->tx_urb_count);
}
static DEVICE_ATTR_RO(tx_ring_depth);

static ssize_t adaptive_coalesce_show(struct device *dev,
				      struct device_attribute *attr, char *buf)
{
	struct usb_dbc_net *priv = netdev_priv(to_net_dev(dev));

	return sysfs_emit(buf, "%u\n", READ_ONCE(priv->adaptive_coalesce));
}
static DEVICE_ATTR_RO(adaptive_coalesce);

static ssize_t rx_zerocopy_show(struct device *dev,
				struct device_attribute *attr, char *buf)
{
	struct usb_dbc_net *priv = netdev_priv(to_net_dev(dev));

	return sysfs_emit(buf, "%u\n", READ_ONCE(priv->rx_zerocopy));
}
static DEVICE_ATTR_RO(rx_zerocopy);

static struct attribute *dbc_b7_attrs[] = {
	&dev_attr_rx_zc_hits.attr,
	&dev_attr_rx_zc_fallbacks.attr,
	&dev_attr_tx_bounce_hits.attr,
	&dev_attr_tx_bounce_fallbacks.attr,
	&dev_attr_adaptive_coalesce_us.attr,
	&dev_attr_adapt_coalesce_holds.attr,
	&dev_attr_adapt_coalesce_flushes.attr,
	&dev_attr_tx_ring_depth.attr,
	&dev_attr_adaptive_coalesce.attr,
	&dev_attr_rx_zerocopy.attr,
	NULL,
};

static const struct attribute_group dbc_b7_attr_group = {
	.name = "boylenet7",
	.attrs = dbc_b7_attrs,
};

static int usb_dbc_probe(struct usb_interface *intf,
			 const struct usb_device_id *id)
{
	struct usb_device *udev = interface_to_usbdev(intf);
	struct usb_endpoint_descriptor *bulk_in = NULL;
	struct usb_endpoint_descriptor *bulk_out = NULL;
	struct net_device *netdev;
	struct usb_dbc_net *priv;
	bool use_v4;
	bool use_v5 = false;
	unsigned int eff_rx_urbs;
	unsigned int clamped_urb_sz;
	unsigned int hdr_sz;
	int crc_mode;
	int ret;

	(void)id;

	/* Wire ABI shared with xhci-dbgnet.h: 55 43 <be32> <u8> <u8> <be16> <be16> <be16> */
	BUILD_BUG_ON(sizeof(struct dbc_net_v4_hdr) != 14);
	BUILD_BUG_ON(sizeof(struct dbc_net_v4_hdr) != DBC_V4_HDR_LEN);
	BUILD_BUG_ON(offsetof(struct dbc_net_v4_hdr, len) != 2);
	BUILD_BUG_ON(offsetof(struct dbc_net_v4_hdr, flags) != 6);
	BUILD_BUG_ON(offsetof(struct dbc_net_v4_hdr, gso_size) != 8);
	BUILD_BUG_ON(offsetof(struct dbc_net_v4_hdr, csum_start) != 10);
	BUILD_BUG_ON(offsetof(struct dbc_net_v4_hdr, csum_offset) != 12);
	/* v5 superframe ABI shared with xhci-dbgnet.h */
	BUILD_BUG_ON(sizeof(struct dbc_net_v5_sf_hdr) != DBC_V5_SF_HDR_LEN);
	BUILD_BUG_ON(offsetof(struct dbc_net_v5_sf_hdr, nr_frames) != 4);
	BUILD_BUG_ON(offsetof(struct dbc_net_v5_sf_hdr, total_len) != 8);
	BUILD_BUG_ON(offsetof(struct dbc_net_v5_sf_hdr, seq) != 6);
	BUILD_BUG_ON(offsetof(struct dbc_net_v5_sf_hdr, crc32c) != 12);
	BUILD_BUG_ON(sizeof(struct dbc_net_v5_sub_hdr) != DBC_V5_SUB_HDR_LEN);
	BUILD_BUG_ON(offsetof(struct dbc_net_v5_sub_hdr, gso_size) != 6);
	BUILD_BUG_ON(offsetof(struct dbc_net_v5_sub_hdr, csum_offset) != 10);
	BUILD_BUG_ON(DBC_V5_HDRS_LEN % DBC_NET_V5_ALIGN);
	BUILD_BUG_ON(DBC_V5_TX_SF_MAX > DBC_NET_V5_MAX_SF);
	BUILD_BUG_ON(DBC_MIN_URB_SIZE < DBC_V5_HDRS_LEN + DBC_MIN_MTU);

	if (!proto_mode || strcmp(proto_mode, "v3") == 0) {
		use_v4 = false;
	} else if (strcmp(proto_mode, "v4") == 0) {
		/*
		 * 14-byte dbc_net_v4_hdr parity with xhci-dbgnet, flags always 0
		 * (tests/test_usbc_phase2b_frontier.py loops frames between both
		 * parsers). Both link peers must run v4: a v3 peer drops every frame.
		 */
		use_v4 = true;
	} else if (strcmp(proto_mode, "v5") == 0) {
		/*
		 * Superframes + TSO, byte-identical to xhci-dbgnet wire_mode=2
		 * (tests/test_usbc_phase3_v5_superframe_gso.py runs both codecs
		 * over one corpus). Both link peers must run v5.
		 */
		use_v4 = false;
		use_v5 = true;
	} else {
		dev_err(&intf->dev, "invalid proto_mode='%s' (expected v3, v4 or v5)\n",
			proto_mode);
		return -EINVAL;
	}

	/* p4a: an unknown CRC mode never loads (fail closed, like proto_mode) */
	crc_mode = dbc_v5_crc_mode_parse(v5_crc_mode);
	if (crc_mode < 0) {
		dev_err(&intf->dev, "invalid v5_crc_mode='%s' (expected full, hdr or off)\n",
			v5_crc_mode);
		return -EINVAL;
	}

	eff_rx_urbs = clamp_t(unsigned int, rx_urbs, DBC_MIN_URBS, DBC_MAX_URBS);
	if (!dbc_rx_pool_size_valid(rx_pool_size, eff_rx_urbs)) {
		dev_err(&intf->dev,
			"invalid rx_pool_size=%u (expected 0 or %u..%u)\n",
			rx_pool_size, eff_rx_urbs, DBC_MAX_RX_POOL_SIZE);
		return -EINVAL;
	}
	if (!dbc_rx_urb_batch_valid(rx_urb_batch, eff_rx_urbs)) {
		dev_err(&intf->dev,
			"invalid rx_urb_batch=%u (expected 0 or 1..min(%u,%u))\n",
			rx_urb_batch, DBC_MAX_RX_URB_BATCH, eff_rx_urbs);
		return -EINVAL;
	}
	if (!dbc_tx_coalesce_bytes_valid(tx_coalesce_bytes)) {
		dev_err(&intf->dev,
			"invalid tx_coalesce_bytes=%u (expected 0 or %u..%u)\n",
			tx_coalesce_bytes, DBC_MIN_TX_COALESCE_BYTES,
			DBC_NET_V5_MAX_SF);
		return -EINVAL;
	}
	if (!dbc_adaptive_coalesce_valid(dbc_adaptive_coalesce)) {
		dev_err(&intf->dev,
			"invalid dbc_adaptive_coalesce=%u (expected 0 or 1)\n",
			dbc_adaptive_coalesce);
		return -EINVAL;
	}
	if (!dbc_rx_zerocopy_valid(dbc_rx_zerocopy)) {
		dev_err(&intf->dev,
			"invalid dbc_rx_zerocopy=%u (expected 0 or 1)\n",
			dbc_rx_zerocopy);
		return -EINVAL;
	}
	if (!dbc_tx_ring_depth_valid(dbc_tx_ring_depth)) {
		dev_err(&intf->dev,
			"invalid dbc_tx_ring_depth=%u (expected 0 or power-of-2 in %u..%u)\n",
			dbc_tx_ring_depth, DBC_TX_RING_DEPTH_MIN, DBC_MAX_URBS);
		return -EINVAL;
	}

	ret = usb_find_common_endpoints(intf->cur_altsetting,
					&bulk_in, &bulk_out, NULL, NULL);
	if (ret < 0 || !bulk_in || !bulk_out) {
		dev_err(&intf->dev, "missing bulk IN/OUT endpoints\n");
		return -ENODEV;
	}

	netdev = alloc_netdev(sizeof(*priv), "dbc%d", NET_NAME_UNKNOWN,
			      usb_dbc_net_setup);
	if (!netdev)
		return -ENOMEM;

	SET_NETDEV_DEV(netdev, &intf->dev);
	priv = netdev_priv(netdev);
	priv->udev = usb_get_dev(udev);
	priv->intf = intf;
	priv->netdev = netdev;
	priv->ep_in = bulk_in->bEndpointAddress;
	priv->ep_out = bulk_out->bEndpointAddress;
	priv->is_v4 = use_v4;
	priv->is_v5 = use_v5;
	priv->xdp_capable = xdp_ndo_xmit;
	priv->v5_crc_mode = (u8)crc_mode;
	priv->tx_spsc_on = tx_spsc;
	/* SG URBs need an HCD that takes arbitrary SG element lengths (xHCI) */
	priv->tx_sg_on = tx_sg && use_v5 && crc_mode == DBC_NET_V5_CRC_FULL &&
			 udev->bus->sg_tablesize >= DBC_TX_SG_ENTS &&
			 udev->bus->no_sg_constraint;
	if (tx_sg && !priv->tx_sg_on)
		dev_info(&intf->dev, "tx_sg: needs proto_mode=v5, v5_crc_mode=full and an SG-capable HCD; staging copy kept\n");
	/*
	 * p0-integrity: no NETIF_F_HW_CSUM in v3 or v4 (features or hw_features, so
	 * ethtool -K cannot turn it back on). The sender's final L4 checksum is
	 * the only end-to-end check on bytes that cross the USB link.
	 *
	 * v5 advertises HW_CSUM only because the core requires a checksum
	 * feature for TSO (netdev_fix_features()): usb_dbc_v5_start_xmit()
	 * finishes every non-GSO checksum before the copy, and a TSO skb travels
	 * as one F_GSO subframe whose bytes the superframe CRC32C protects.
	 */
	/* p4a: only v5_crc_mode=full covers the payload TSO rebuilds */
	if (use_v5 && crc_mode == DBC_NET_V5_CRC_FULL) {
		netdev->features |= NETIF_F_HW_CSUM | DBC_NET_V5_GSO_FEATURES;
		netdev->hw_features |= NETIF_F_HW_CSUM | DBC_NET_V5_GSO_FEATURES;
	}
	if (priv->xdp_capable) {
		netdev->netdev_ops = &usb_dbc_netdev_xdp_ops;
		netdev->xdp_features = NETDEV_XDP_ACT_BASIC | NETDEV_XDP_ACT_REDIRECT |
				       NETDEV_XDP_ACT_NDO_XMIT;
		/*
		 * hard_header_len stays 0 (usb_dbc_net_setup). It is NOT headroom:
		 * GRO's gro_list_prepare() memcmp()s hard_header_len bytes at the
		 * MAC header, which on this ARPHRD_NONE port is the IP header, so
		 * any non-zero value compares the per-segment IPv4 ID + checksum
		 * and no IPv4 segment ever coalesces.
		 *
		 * Consequence for DEVMAP egress: xdp_ok_fwd_dev() admits an
		 * Ethernet-framed redirect only if len <= mtu + 0 + VLAN_HLEN, i.e.
		 * L3 <= mtu - ETH_HLEN + VLAN_HLEN. The safe bound is therefore
		 * this port's mtu >= every transit ingress mtu + ETH_HLEN;
		 * bd-xdp-ring-transit-ctl.py refuses attach otherwise, and
		 * usb_dbc_xdp_xmit() drops any frame whose L3 exceeds mtu.
		 */
	}
	priv->rx_urb_count = eff_rx_urbs;
	priv->tx_ring_depth = dbc_tx_ring_depth;
	priv->tx_urb_count = dbc_tx_ring_depth ? dbc_tx_ring_depth :
			     clamp_t(unsigned int, tx_urbs,
				     DBC_MIN_URBS, DBC_MAX_URBS);
	priv->rx_urb_batch = rx_urb_batch;
	priv->tx_coalesce_bytes = tx_coalesce_bytes;
	priv->adaptive_coalesce = READ_ONCE(dbc_adaptive_coalesce);
	priv->rx_zerocopy = READ_ONCE(dbc_rx_zerocopy);
	priv->b7 = kzalloc(sizeof(*priv->b7), GFP_KERNEL);
	if (!priv->b7) {
		usb_put_dev(priv->udev);
		free_netdev(netdev);
		return -ENOMEM;
	}
	priv->b7->pcpu_stats = alloc_percpu(struct dbc_pcpu_stats);
	if (!priv->b7->pcpu_stats) {
		kfree(priv->b7);
		priv->b7 = NULL;
		usb_put_dev(priv->udev);
		free_netdev(netdev);
		return -ENOMEM;
	}
	{
		int cpu;

		for_each_possible_cpu(cpu) {
			struct dbc_pcpu_stats *s =
				per_cpu_ptr(priv->b7->pcpu_stats, cpu);

			u64_stats_init(&s->rx_syncp);
			u64_stats_init(&s->tx_syncp);
		}
	}
	priv->deliver_sf_zc = usb_dbc_v5_deliver_sf_zc;
	priv->adapt_tick_fn = usb_dbc_b7_adapt_tick;
	priv->b7_stat_fn = usb_dbc_b7_stat_inc;
	/*
	 * p4a: a whole number of 1024 B bulk packets. An IN URB whose
	 * length is not a wMaxPacketSize multiple ends in a partial packet
	 * slot: a full packet landing there is babble (-EOVERFLOW), and a
	 * full URB could never be told from a TD end.
	 */
	clamped_urb_sz = rounddown(clamp_t(unsigned int, urb_size,
					   DBC_MIN_URB_SIZE, DBC_MAX_URB_SIZE),
				   DBC_MAX_PACKET);
	priv->urb_buf_size = clamped_urb_sz;
	/*
	 * v5 tuning: tunable v5 TX superframe cap (default 63488 B, up to
	 * 65536 B full 64 KiB superframes; bounded and 4-byte aligned).
	 */
	priv->v5_tx_sf_max = max_superframe_bytes ?
			     rounddown(clamp_t(unsigned int,
					       max_superframe_bytes,
					       DBC_MIN_URB_SIZE,
					       DBC_NET_V5_MAX_SF),
				       DBC_NET_V5_ALIGN) :
			     DBC_V5_TX_SF_MAX;

	hdr_sz = dbc_hdr_len(priv);
	if (clamped_urb_sz <= hdr_sz + DBC_MIN_MTU)
		priv->urb_buf_size = DBC_DEFAULT_URB_SIZE;
	netdev->max_mtu = min_t(unsigned int, DBC_MAX_MTU,
				priv->urb_buf_size - hdr_sz);
	if (use_v5) {
		/* Every v5 superframe (TSO included) fits usb_dbc_v5_tx_cap() */
		netdev->max_mtu = min_t(unsigned int, netdev->max_mtu,
					usb_dbc_v5_tx_cap(priv) - hdr_sz);
		netif_set_tso_max_size(netdev, usb_dbc_v5_tx_cap(priv) - hdr_sz);
	}
	if (netdev->mtu > netdev->max_mtu)
		netdev->mtu = netdev->max_mtu;

	init_usb_anchor(&priv->rx_anchor);
	init_usb_anchor(&priv->tx_anchor);
	spin_lock_init(&priv->rx_lock);
	spin_lock_init(&priv->tx_lock);
	INIT_LIST_HEAD(&priv->rx_done_list);
	INIT_LIST_HEAD(&priv->rx_parked_list);
	INIT_LIST_HEAD(&priv->tx_free_list);
	hrtimer_setup(&priv->tx_coalesce_timer, usb_dbc_tx_timer_fn,
		      CLOCK_MONOTONIC, HRTIMER_MODE_REL);
	INIT_WORK(&priv->rx_halt_work, usb_dbc_rx_halt_work);
	INIT_WORK(&priv->tx_halt_work, usb_dbc_tx_halt_work);
	INIT_DELAYED_WORK(&priv->rx_resubmit_work, usb_dbc_rx_resubmit_work);
	netif_napi_add(netdev, &priv->napi, usb_dbc_napi_poll);

	netif_carrier_off(netdev);
	usb_set_intfdata(intf, netdev);

	ret = register_netdev(netdev);
	if (ret < 0) {
		usb_set_intfdata(intf, NULL);
		netif_napi_del(&priv->napi);
		if (priv->b7) {
			free_percpu(priv->b7->pcpu_stats);
			kfree(priv->b7);
			priv->b7 = NULL;
		}
		usb_put_dev(priv->udev);
		free_netdev(netdev);
		return ret;
	}
	if (sysfs_create_group(&netdev->dev.kobj, &dbc_b7_attr_group) == 0)
		priv->b7->sysfs_created = true;
	else
		dev_warn(&intf->dev, "failed to register boylenet7 sysfs group\n");

	dev_info(&intf->dev,
		 "usb_dbc_net %s registered %s (proto=%s mtu=%u max_mtu=%u "
		 "rx_urbs=%u tx_urbs=%u urb_size=%u sf_max=%u rx_batch=%u tx_coal_b=%u ep_in=0x%02x ep_out=0x%02x)\n",
		 USB_DBC_NET_VERSION, netdev->name,
		 priv->is_v5 ? "v5" : priv->is_v4 ? "v4" : "v3",
		 netdev->mtu, netdev->max_mtu,
		 priv->rx_urb_count, priv->tx_urb_count, priv->urb_buf_size,
		 priv->v5_tx_sf_max, priv->rx_urb_batch, priv->tx_coalesce_bytes,
		 priv->ep_in, priv->ep_out);
	return 0;
}

static void usb_dbc_disconnect(struct usb_interface *intf)
{
	struct net_device *netdev = usb_get_intfdata(intf);
	struct usb_dbc_net *priv;
	struct usb_device *udev;

	usb_set_intfdata(intf, NULL);
	if (!netdev)
		return;

	priv = netdev_priv(netdev);
	udev = priv->udev;

	WRITE_ONCE(priv->dead, true);
	netif_carrier_off(netdev);
	if (priv->b7 && priv->b7->sysfs_created) {
		sysfs_remove_group(&netdev->dev.kobj, &dbc_b7_attr_group);
		priv->b7->sysfs_created = false;
	}
	unregister_netdev(netdev);
	usb_dbc_xdp_release(priv);
	cancel_work_sync(&priv->rx_halt_work);
	cancel_work_sync(&priv->tx_halt_work);
	cancel_delayed_work_sync(&priv->rx_resubmit_work);
	netif_napi_del(&priv->napi);
	if (priv->b7) {
		struct dbc_b7_state *b7 = priv->b7;

		priv->b7 = NULL;
		free_percpu(b7->pcpu_stats);
		kfree(b7);
	}
	free_netdev(netdev);
	usb_put_dev(udev);
}

static const struct usb_device_id usb_dbc_id_table[] = {
	{ USB_DEVICE_AND_INTERFACE_INFO(USB_DBC_VID, USB_DBC_PID,
					USB_DBC_IF_CLASS,
					USB_DBC_IF_SUBCLASS,
					USB_DBC_IF_PROTO) },
	{ }
};
MODULE_DEVICE_TABLE(usb, usb_dbc_id_table);

static struct usb_driver usb_dbc_net_driver = {
	.name = "usb_dbc_net",
	.id_table = usb_dbc_id_table,
	.probe = usb_dbc_probe,
	.disconnect = usb_dbc_disconnect,
	.disable_hub_initiated_lpm = 1,
};

module_usb_driver(usb_dbc_net_driver);

MODULE_AUTHOR("Boylenet Infrastructure");
MODULE_DESCRIPTION("Host USB L3 Network Driver for Linux xHCI Debug Capability (1d6b:0010)");
MODULE_LICENSE("GPL");
MODULE_VERSION(USB_DBC_NET_VERSION);
