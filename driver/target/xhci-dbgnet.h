/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * xhci-dbgnet.h - Zero-copy network frontend definitions for xHCI DbC
 *
 * Designed for Linux 7.0.0-48 (Ubuntu 26.04) in drivers/usb/host/.
 * Provides v3 (0x55 0x42 <be16>), v4 (14-byte dbc_net_v4_hdr) and v5
 * (superframe aggregation + TSO, wire_mode=2) wire framing, all
 * byte-identical to host usb_dbc_net, multi-segment DbC transfer ring
 * constants, adaptive hrtimer + NAPI polling, and exclusive tty|net frontend
 * selection.
 */
#ifndef __LINUX_XHCI_DBGNET_H
#define __LINUX_XHCI_DBGNET_H

#include <linux/types.h>
#include <linux/mutex.h>
#include <linux/netdevice.h>
#include <linux/hrtimer.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>
#include <net/xdp.h>

#ifdef XHCI_DBGNET_STANDALONE
#include <linux/io.h>
#include <linux/list.h>
#include <linux/scatterlist.h>

/*
 * BTF-verified standalone shadow structures for out-of-tree compile checks
 * against Ubuntu 7.0.0-48-generic kernel headers (drivers/usb/host/xhci*.h
 * are internal to full kernel source trees). Offsets are verified by
 * BUILD_BUG_ON() in xhci-dbgnet.c.
 */
#define TRB_MAX_BUFF_SHIFT		16
#define TRB_MAX_BUFF_SIZE		(1U << TRB_MAX_BUFF_SHIFT)
#define TRBS_PER_SEGMENT		256U
#define TRB_SEGMENT_SIZE		(TRBS_PER_SEGMENT * 16U)

#define TRB_CYCLE			BIT(0)
#define LINK_TOGGLE			BIT(1)
#define TRB_ISP				BIT(2)
#define TRB_CHAIN			BIT(4)
#define TRB_IOC				BIT(5)
#define TRB_NORMAL			1U
#define TRB_LINK			6U
#define TRB_TR_NOOP			8U
#define TRB_TRANSFER			32U
#define TRB_PORT_STATUS			34U
#define TRB_TYPE(p)			((u32)(p) << 10)
#define TRB_TYPE_BITMASK		0xfc00U
#define TRB_TYPE_LINK_LE32(x)		(((x) & cpu_to_le32(TRB_TYPE_BITMASK)) == cpu_to_le32(TRB_TYPE(TRB_LINK)))
#define TRB_FIELD_TO_TYPE(p)		(((p) >> 10) & 0x3fU)
#define TRB_LEN(p)			((p) & 0x1ffffU)
#define EVENT_TRB_LEN(p)		((p) & 0xffffffU)
#define GET_COMP_CODE(p)		(((p) >> 24) & 0xffU)
#define COMP_SUCCESS			1U
#define COMP_TRB_ERROR			5U
#define COMP_STALL_ERROR		6U
#define COMP_BABBLE_DETECTED_ERROR	3U
#define COMP_USB_TRANSACTION_ERROR	4U
#define COMP_SHORT_PACKET		13U
#define TRB_TO_EP_ID(p)			(((p) & (0x1fU << 16)) >> 16)
#define EPID_OUT			2
#define EPID_IN				3

#define DBC_DOOR_BELL_TARGET(p)		(((u32)(p) & 0xffU) << 8)
#define DBC_CTRL_DBC_ENABLE		BIT(31)
#define DBC_CTRL_HALT_OUT_TR		BIT(2)
#define DBC_CTRL_HALT_IN_TR		BIT(3)
#define ERST_DESI_MASK			0x7U
#define DBC_MAX_PACKET			1024
#define DBC_CONTEXT_SIZE		64U
#define BULK_OUT			0U
#define BULK_IN				1U

enum dbc_state {
	DS_DISABLED = 0,
	DS_INITIALIZED = 1,
	DS_ENABLED = 2,
	DS_CONNECTED = 3,
	DS_CONFIGURED = 4,
	DS_MAX = 5,
};

enum xhci_ring_type {
	TYPE_CTRL = 0,
	TYPE_ISOC = 1,
	TYPE_BULK = 2,
	TYPE_INTR = 3,
	TYPE_STREAM = 4,
	TYPE_COMMAND = 5,
	TYPE_EVENT = 6,
};

struct xhci_link_trb {
	__le64 segment_ptr;
	__le32 intr_target;
	__le32 control;
};

struct xhci_transfer_event {
	__le64 buffer;
	__le32 transfer_len;
	__le32 flags;
};

struct xhci_event_cmd {
	__le64 cmd_trb;
	__le32 status;
	__le32 flags;
};

struct xhci_generic_trb {
	__le32 field[4];
};

union xhci_trb {
	struct xhci_link_trb link;
	struct xhci_transfer_event trans_event;
	struct xhci_event_cmd event_cmd;
	struct xhci_generic_trb generic;
};

struct xhci_segment {
	union xhci_trb *trbs;
	struct xhci_segment *next;
	unsigned int num;
	dma_addr_t dma;
	dma_addr_t bounce_dma;
	void *bounce_buf;
	unsigned int bounce_offs;
	unsigned int bounce_len;
};

struct xhci_ring {
	struct xhci_segment *first_seg;
	struct xhci_segment *last_seg;
	union xhci_trb *enqueue;
	struct xhci_segment *enq_seg;
	union xhci_trb *dequeue;
	struct xhci_segment *deq_seg;
	struct list_head td_list;
	u32 cycle_state;
	unsigned int stream_id;
	unsigned int num_segs;
	unsigned int bounce_buf_len;
	enum xhci_ring_type type;
	u32 old_trb_comp_code;
	void *trb_address_map;
};

struct xhci_erst_entry {
	__le64 seg_addr;
	__le32 seg_size;
	__le32 rsvd;
};

struct xhci_erst {
	struct xhci_erst_entry *entries;
	unsigned int num_entries;
	dma_addr_t erst_dma_addr;
};

struct xhci_ep_ctx {
	__le32 ep_info;
	__le32 ep_info2;
	__le64 deq;
	__le32 tx_info;
	__le32 reserved[3];
};

struct xhci_container_ctx {
	unsigned int type;
	int size;
	u8 *bytes;
	dma_addr_t dma;
};

struct dbc_regs {
	__le32 capability;
	__le32 doorbell;
	__le32 ersts;
	__le32 __reserved_0;
	__le64 erstba;
	__le64 erdp;
	__le32 control;
	__le32 status;
	__le32 portsc;
	__le32 __reserved_1;
	__le64 dccp;
	__le32 devinfo1;
	__le32 devinfo2;
};

struct xhci_dbc;
struct xhci_hcd;

struct dbc_driver {
	int (*configure)(struct xhci_dbc *dbc);
	void (*disconnect)(struct xhci_dbc *dbc);
};

struct dbc_ep {
	struct xhci_dbc *dbc;
	struct list_head list_pending;
	struct xhci_ring *ring;
	unsigned int direction:1;
	unsigned int halted:1;
};

struct dbc_request {
	void *buf;
	unsigned int length;
	dma_addr_t dma;
	void (*complete)(struct xhci_dbc *dbc, struct dbc_request *req);
	struct list_head list_pool;
	int status;
	unsigned int actual;
	struct xhci_dbc *dbc;
	struct list_head list_pending;
	dma_addr_t trb_dma;
	union xhci_trb *trb;
	unsigned int direction:1;
};

struct dbc_str_descs {
	char string0[254];
	char manufacturer[254];
	char product[254];
	char serial[254];
};

struct dbc_str {
	char manufacturer[127];
	char product[127];
	char serial[127];
};

struct xhci_dbc {
	spinlock_t lock;
	struct device *dev;
	struct xhci_hcd *xhci;
	struct dbc_regs __iomem *regs;
	struct xhci_ring *ring_evt;
	struct xhci_ring *ring_in;
	struct xhci_ring *ring_out;
	struct xhci_erst erst;
	struct xhci_container_ctx *ctx;
	struct dbc_str_descs *str_descs;
	dma_addr_t str_descs_dma;
	size_t str_descs_size;
	struct dbc_str str;
	u16 idVendor;
	u16 idProduct;
	u16 bcdDevice;
	u8 bInterfaceProtocol;
	enum dbc_state state;
	struct delayed_work event_work;
	unsigned int poll_interval;
	unsigned long xfer_timestamp;
	unsigned int resume_required:1;
	struct dbc_ep eps[2];
	const struct dbc_driver *driver;
	void *priv;
};

#define dbc_bulkout_ctx(d) \
	((struct xhci_ep_ctx *)((d)->ctx->bytes + DBC_CONTEXT_SIZE))
#define dbc_bulkin_ctx(d) \
	((struct xhci_ep_ctx *)((d)->ctx->bytes + DBC_CONTEXT_SIZE * 2))
#endif /* XHCI_DBGNET_STANDALONE */

/* Selectable frontend modes via /sys/bus/pci/devices/.../dbc_mode */
#ifdef XHCI_DBGNET_STANDALONE
enum dbc_frontend_mode {
	DBC_MODE_TTY = 0,
	DBC_MODE_NET = 1,
};
#endif

/*
 * Wire framing: legacy v3 (0x55 0x42 <be16>), native v4 (0x55 0x43 <be32>)
 * and v5 superframes (0x55 0x44: one USB transfer carries 1..64 subframes or
 * one TSO superframe). Latched per link at ifup; both peers must match.
 */
enum dbc_net_wire_mode {
	DBC_NET_WIRE_V3 = 0,
	DBC_NET_WIRE_V4 = 1,
	DBC_NET_WIRE_V5 = 2,
};

#define DBC_NET_V3_MAGIC0		0x55U
#define DBC_NET_V3_MAGIC1		0x42U
#define DBC_NET_V3_MAGIC		0x5542U

#define DBC_NET_V4_MAGIC0		0x55U
#define DBC_NET_V4_MAGIC1		0x43U
#define DBC_NET_V4_MAGIC		0x5543U

#define DBC_NET_V4_F_NEEDS_CSUM		BIT(0)

struct dbc_net_v3_hdr {
	__be16 magic;	/* 0x55 0x42 */
	__be16 len;	/* raw L3 IP packet length */
} __packed;

/*
 * 14-byte v4 header matches ETH_HLEN, allowing in-place conversion between
 * wire header and synthetic Ethernet header for zero-copy XDP DEVMAP transit.
 * Byte-identical to struct dbc_net_v4_hdr in host usb_dbc_net.c.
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
 * v5 superframe (wire_mode=2; host usb_dbc_net proto_mode=v5). One USB bulk
 * transfer (one target TD / one host URB, ZLP-terminated on a MaxPacket
 * multiple) carries exactly one superframe:
 *
 *   [dbc_net_v5_sf_hdr 16 B][sub 0][pad][sub 1][pad]...[sub nr-1]
 *   sub i = [dbc_net_v5_sub_hdr 12 B][L3 packet, len bytes]
 *
 * Every subframe header starts 4-byte aligned (pad bytes are zero) and the
 * last subframe ends exactly at total_len.
 *
 * Integrity (v5-r2, version 2): crc32c is the CRC-32C (Castagnoli,
 * crc32c(), SSE4.2 on x86) of EVERY byte of the superframe: the body
 * [hdr_len, total_len) (all subframe headers, pad bytes and L3/L4 payload)
 * first, then the 16 header bytes with crc32c itself zeroed; stored inverted
 * (~crc), big endian. The sender computes it before the buffer is handed to
 * DMA; the receiver verifies it before it trusts ANY subframe (offload
 * metadata, XDP, GRO), so a single flipped bit or a spliced 1 KiB anywhere
 * drops the whole superframe (rx_v5_crc_err). Exactly one superframe per
 * USB transfer: a receiver only checks a superframe at a proven transfer
 * end and never completes a truncated one from the next transfer
 * (rx_v5_short_trunc_drops), and never searches payload for magic.
 *
 * Checksums: a non-GSO subframe always carries a finished L4 checksum
 * (flags 0, delivered CHECKSUM_NONE so the receiving stack verifies it on
 * top of the CRC32C). Only a TSO subframe (F_GSO) carries F_NEEDS_CSUM:
 * its partial checksum is rebuilt (CHECKSUM_PARTIAL + GSO) only after the
 * CRC32C passed, so no corrupted byte reaches TCP or GSO. A receiver
 * validates the whole superframe before delivering any subframe and drops
 * it whole on any violation (fail closed). Both structures are
 * byte-identical to host usb_dbc_net.c (BUILD_BUG_ON in both + test diff).
 */
#define DBC_NET_V5_MAGIC0		0x55U
#define DBC_NET_V5_MAGIC1		0x44U
#define DBC_NET_V5_MAGIC		0x5544U
#define DBC_NET_V5_VERSION		2U
#define DBC_NET_V5_ALIGN		4U
#define DBC_NET_V5_PAD(x)		(((x) + DBC_NET_V5_ALIGN - 1U) & ~(DBC_NET_V5_ALIGN - 1U))
/* One 64 KiB TRB / host URB; one NAPI budget unit per superframe */
#define DBC_NET_V5_MAX_SF		65536U
#define DBC_NET_V5_MAX_SUBFRAMES	64U
/* Subframe flags: bit 0 shares the v4 F_NEEDS_CSUM meaning (F_GSO only) */
#define DBC_NET_V5_F_NEEDS_CSUM		BIT(0)
#define DBC_NET_V5_F_GSO		BIT(1)
#define DBC_NET_V5_F_GSO_ECN		BIT(2)
#define DBC_NET_V5_F_MASK		0x07U
/* gso_type (only with F_GSO); TCP only, checksum must be partial */
#define DBC_NET_V5_GSO_TCPV4		1U
#define DBC_NET_V5_GSO_TCPV6		2U
/* Smallest MSS accepted from the wire (TCP_MIN_MSS): bounds segment count */
#define DBC_NET_V5_MIN_GSO_SIZE		88U
#define DBC_NET_V5_TCP_CSUM_OFF		16U

/*
 * p4a v5_crc_mode: what sf_hdr.crc32c covers, carried in every
 * superframe's version byte so sender and receiver agree per frame:
 *
 *   version 2 (FULL, default): every superframe byte, exactly as above.
 *   version 3 (HDR): the header and, for each subframe, its pad bytes and
 *            its 12-byte subframe header (body walked in order), NOT the
 *            L3 bytes.
 *   version 4 (OFF): no CRC; crc32c must be 0.
 *
 * A receiver accepts version 2 always and a weaker version only when its
 * own v5_crc_mode is at least that weak (full < hdr < off); anything else
 * is dropped whole (rx_v5_crc_mode_drops), never silently trusted. HDR and
 * OFF superframes never carry TSO: every subframe must have flags 0 and
 * zero GSO/checksum fields (the sender strips TSO, the receiver rejects
 * F_GSO), so each packet keeps its finished L4 checksum and the receiving
 * stack still verifies it (CHECKSUM_NONE). Only FULL may carry TSO, since
 * only FULL covers the payload a GSO rebuild would checksum (framing-splice).
 */
#define DBC_NET_V5_VERSION_CRC_HDR	3U
#define DBC_NET_V5_VERSION_CRC_OFF	4U
#define DBC_NET_V5_CRC_FULL		0U
#define DBC_NET_V5_CRC_HDR		1U
#define DBC_NET_V5_CRC_OFF		2U

struct dbc_net_v5_sf_hdr {
	__be16 magic;		/* 0x55 0x44 */
	u8 version;		/* DBC_NET_V5_VERSION */
	u8 hdr_len;		/* sizeof(struct dbc_net_v5_sf_hdr) */
	__be16 nr_frames;	/* 1..DBC_NET_V5_MAX_SUBFRAMES */
	__be16 seq;		/* per-link TX superframe counter (rx_v5_seq_gaps) */
	__be32 total_len;	/* superframe bytes incl. this header */
	__be32 crc32c;		/* ~CRC-32C of the whole superframe (see above) */
} __packed;

struct dbc_net_v5_sub_hdr {
	__be32 len;		/* L3 packet length */
	u8 flags;		/* DBC_NET_V5_F_* */
	u8 gso_type;		/* DBC_NET_V5_GSO_* with F_GSO, else 0 */
	__be16 gso_size;	/* MSS with F_GSO, else 0 */
	__be16 csum_start;	/* L3-relative, with F_NEEDS_CSUM (F_GSO only) */
	__be16 csum_offset;
} __packed;

#define DBC_NET_V5_HDRS_LEN		(sizeof(struct dbc_net_v5_sf_hdr) + \
					 sizeof(struct dbc_net_v5_sub_hdr))
/* Largest L3 a single-subframe (TSO) superframe can carry */
#define DBC_NET_V5_MAX_L3		(DBC_NET_V5_MAX_SF - DBC_NET_V5_HDRS_LEN)
/* TSO feature set advertised (and latched on) only while v5 is latched */
#define DBC_NET_V5_GSO_FEATURES		(NETIF_F_TSO | NETIF_F_TSO6 | \
					 NETIF_F_TSO_ECN | NETIF_F_TSO_MANGLEID | \
					 NETIF_F_GSO_ROBUST)

/*
 * RX per-frame metadata: dbc_net_deliver_frame() takes the v4 header itself
 * or a v5 subframe header converted to this layout (dbc_net_v5_sub_meta()):
 * flags = v5 sub flags, reserved = v5 gso_type, gso_size = MSS. The GSO
 * fields are only read while wire_mode == v5, so v4 frames keep ignoring
 * their reserved/gso_size bytes exactly as before.
 */

#define DBC_NET_DEFAULT_RING_SEGS	4U
#define DBC_NET_MAX_RING_SEGS		8U
#define DBC_NET_EVT_TRBS		4096U

#define DBC_NET_MIN_MTU			68U
#define DBC_NET_DEFAULT_MTU		16384U
#define DBC_NET_MAX_MTU			65500U

/*
 * 1024-byte-multiple RX TRB payload sizes preserve USB SuperSpeedPlus
 * bulk short-packet termination semantics while leaving headroom + tailroom
 * inside order-4 (64 KiB -> 63488 B) and order-2 (16 KiB -> 15360 B) pages.
 */
#define DBC_NET_RX_CHUNK_ORDER4		63488U	/* 62 * 1024 B */
#define DBC_NET_RX_CHUNK_ORDER2		15360U	/* 15 * 1024 B */
#define DBC_NET_CARRY_CAP		(2U * (sizeof(struct dbc_net_v4_hdr) + DBC_NET_MAX_MTU))

#define DBC_NET_RX_POOL_SIZE		256U
#define DBC_NET_TX_POOL_SIZE		256U
#define DBC_NET_TX_STAGING_SIZE		65536U
#define DBC_NET_RX_HEADROOM		(XDP_PACKET_HEADROOM + 32U)
#define DBC_NET_MAX_SEG_PER_TD		(MAX_SKB_FRAGS + 4U)
#define DBC_NET_MAX_TRBS_PER_TD		(DBC_NET_MAX_SEG_PER_TD * 2U + 1U)
#define DBC_NET_TX_WAKE_TRBS		64U

/*
 * p4a packet-aligned TX TD (dbc_net_plan_td()): one bounced packet,
 * copied from TD stream offset src_off into the slot's coherent buffer at
 * dst_off, so no USB packet of the TD spans a TRB boundary.
 */
struct dbc_net_td_bounce {
	u32 src_off;
	u32 dst_off;
	u32 len;
};

/* How a TX slot's dma[i] was mapped; pairs every unmap with its map call */
#define DBC_NET_MAP_NONE		0U	/* coherent buffer: never unmapped */
#define DBC_NET_MAP_SINGLE		1U	/* dma_map_single() -> dma_unmap_single() */
#define DBC_NET_MAP_PAGE		2U	/* skb_frag_dma_map() -> dma_unmap_page() */

#define DBC_NET_POLL_MIN_US		20U
#define DBC_NET_POLL_STEP1_US		100U
#define DBC_NET_POLL_STEP2_US		500U
#define DBC_NET_POLL_MAX_US		1000U
/* Consecutive event-less 20 us timer polls tolerated while only TX is in flight */
#define DBC_NET_TX_IDLE_POLLS		50U
/* Frames up to this L3 length are copied out so the order-4 page is recycled */
#define DBC_NET_RX_COPYBREAK		1024U
/* Hard cap for the opt-in dbc_mwait_budget_us post-burst event-ring watch */
#define DBC_NET_MWAIT_MAX_US		50U
/* Boylenet6 opt-in tuning bounds (default 0 = exact boylenet5 behavior) */
#define DBC_NET_RX_DB_BATCH_MAX		64U
#define DBC_NET_ERDP_BATCH_MAX		64U
/* Retired TDs searched when a TX completion names no in-flight terminal TRB */
#define DBC_NET_TX_HIST_SLOTS		16U

/* Classes of a TX completion that matched no in-flight terminal TRB */
enum dbc_net_tx_evt_class {
	DBC_NET_TX_EVT_UNKNOWN = 0,
	DBC_NET_TX_EVT_INTERMEDIATE = 1,
	DBC_NET_TX_EVT_STALE = 2,
};

struct page_pool;

struct dbc_net_rx_slot {
	struct page *page;
	dma_addr_t dma;
	union xhci_trb *trb;
	struct xhci_segment *seg;
	u32 buf_len;
	bool queued;
	bool stalled_spurious;
};

struct dbc_net_tx_slot {
	struct sk_buff *skb;
	struct xdp_frame *xdpf;
	void *coherent_buf;
	dma_addr_t coherent_dma;
	dma_addr_t dma[DBC_NET_MAX_SEG_PER_TD];
	u32 len[DBC_NET_MAX_SEG_PER_TD];
	u8 map_kind[DBC_NET_MAX_SEG_PER_TD];
	/* +1: trailing zero-length-packet TD when the payload is a MaxPacket multiple */
	union xhci_trb *trbs[DBC_NET_MAX_TRBS_PER_TD];
	struct xhci_segment *segs[DBC_NET_MAX_TRBS_PER_TD];
	dma_addr_t first_dma;
	dma_addr_t last_dma;
	u32 payload_bytes;
	u32 total_bytes;
	u8 nr_trbs;
	u8 nr_maps;
	/* TRBs of the TD last retired from this slot (0 = none / reused) */
	u8 retired_nr_trbs;
	/* v5 aggregated superframe: subframes, and the BQL-accounted skbs among them */
	u16 nr_sub;
	u16 nr_pkts;
	bool is_xdp;
	bool active;
	bool stalled_spurious;
	/*
	 * p0-integrity: TD failed with a TRB/transaction/babble error. Its TRBs are
	 * no-ops but the xHC may still sit on (or have cached) them, so the DMA
	 * maps and the skb/xdpf stay owned until the xHC proves it moved past
	 * the TD or the endpoint is quiesced (dbc_net_drain_slots_locked()).
	 */
	bool err_held;
	/*
	 * p4a: packet-aligned TRB plan of an SG TD (dbc_net_plan_td()).
	 * td_nr != 0: dbc_net_emit_trb_chain() emits these entries (each inside
	 * one 64 KiB window, every one but the last ending on a DBC_MAX_PACKET
	 * multiple of the TD) instead of one TRB run per DMA map. The DMA maps
	 * themselves stay in dma[]/len[]/map_kind[] for unmapping.
	 */
	dma_addr_t td_dma[DBC_NET_MAX_TRBS_PER_TD];
	u32 td_len[DBC_NET_MAX_TRBS_PER_TD];
	u8 td_nr;
};

struct xhci_dbc_net {
	struct net_device *ndev;
	struct xhci_dbc *dbc;
	struct napi_struct napi;
	struct hrtimer poll_tmr;
	struct page_pool *rx_pool;
	struct xdp_rxq_info xdp_rxq;
	struct bpf_prog __rcu *xdp_prog;

	struct mutex state_lock;
	spinlock_t timer_lock;
	spinlock_t tx_lock;

	struct dbc_net_rx_slot *rx_slots;
	struct dbc_net_tx_slot *tx_slots;
	u16 rx_count;
	u16 rx_prod;
	u16 rx_cons;
	u16 rx_order;
	u32 rx_chunk_size;

	u16 tx_count;
	u16 tx_prod;
	u16 tx_cons;
	u16 tx_inflight;
	/* TX slots held by err_held; no new TD is queued while non-zero */
	u16 tx_err_held;

	/* Bounded carry reassembly buffer for frames spanning RX TRBs/URBs */
	u8 *rx_carry_buf;
	u32 rx_carry_len;
	/* Set on RX TRB error: NAPI drops the now-discontinuous carry before the next buffer */
	bool rx_resync;

	u32 poll_us;
	u32 tx_idle_polls;
	u8 wire_mode;
	bool carrier_up;
	bool napi_enabled;
	bool stopping;

	struct u64_stats_sync syncp;
	u64 rx_packets;
	u64 rx_bytes;
	u64 rx_dropped;
	u64 rx_errors;
	u64 tx_packets;
	u64 tx_bytes;
	u64 tx_dropped;
	u64 tx_errors;
	u64 xdp_redirect;
	u64 xdp_pass;
	u64 xdp_drop;
	u64 xdp_xmit;
	u64 xdp_xmit_err;
	u64 ring_full_stops;
	/* tx_lock: surplus TX completions (see dbc_net_classify_unmatched_tx) */
	u64 tx_evt_intermediate;
	u64 tx_evt_stale;
	u64 tx_evt_unmatched;
	/* tx_lock: p0-integrity TX completions that reported untransferred bytes */
	u64 tx_evt_short_residual;
	/* NAPI: p0-integrity v4 RX headers rejected for a non-zero flags byte */
	u64 rx_v4_flag_drops;

	/*
	 * v5 TX aggregation (tx_lock): the superframe being filled in the
	 * coherent buffer of tx_slots[tx_prod] (not yet active/in flight).
	 */
	struct dbc_net_tx_slot *tx_open;
	u32 tx_open_len;
	u16 tx_sf_seq;
	/* v5 counters: tx_* under tx_lock, rx_* NAPI-only */
	u64 tx_superframes;
	u64 tx_subframes;
	u64 rx_superframes;
	u64 rx_subframes;
	u64 rx_superframe_errors;
	/* v5-r2 v5 RX integrity (NAPI-only) */
	u64 rx_v5_crc_err;
	u64 rx_v5_seq_gaps;
	u64 rx_v5_short_trunc_drops;
	/* NAPI: v5 drops RX data through the end of the current transfer */
	bool rx_v5_desync;
	bool rx_v5_seq_valid;
	u16 rx_v5_next_seq;

	/* p4a: v5_crc_mode latched with wire_mode at ifup (DBC_NET_V5_CRC_*) */
	u8 v5_crc_mode;
	/* NAPI: superframes dropped for a CRC mode weaker than v5_crc_mode */
	u64 rx_v5_crc_mode_drops;
	/* tx_lock: packet-aligned SG TDs (dbc_net_plan_td()) */
	u64 tx_td_bounce_pkts;
	u64 tx_td_align_copies;
	u64 tx_td_unaligned;
	/* tx_lock: bounce plan scratch of the TD being built */
	struct dbc_net_td_bounce tx_bops[DBC_NET_MAX_TRBS_PER_TD];
	/* Boylenet6: opt-in RX doorbell & ERDP batching (0 = boylenet5) */
	u16 rx_db_batch;
	u16 rx_db_pending;
	u16 erdp_batch;
	u32 erdp_pending;
};

#if defined(CONFIG_USB_XHCI_DBGCAP_NET) || defined(XHCI_DBGNET_STANDALONE)
extern const struct dbc_driver dbc_net_driver;

int xhci_dbc_net_init(void);
void xhci_dbc_net_exit(void);
int xhci_dbc_net_probe(struct xhci_dbc *dbc);
void xhci_dbc_net_remove(struct xhci_dbc *dbc);
void xhci_dbc_net_quiesce_producers(struct xhci_dbc *dbc);
void xhci_dbc_net_drain_after_halt(struct xhci_dbc *dbc);
bool xhci_dbc_net_ep_has_pending(struct xhci_dbc *dbc, unsigned int direction);
#else
static const struct dbc_driver dbc_net_driver __maybe_unused = { };

static inline int xhci_dbc_net_init(void) { return 0; }
static inline void xhci_dbc_net_exit(void) { }
static inline int xhci_dbc_net_probe(struct xhci_dbc *dbc) { return -EOPNOTSUPP; }
static inline void xhci_dbc_net_remove(struct xhci_dbc *dbc) { }
static inline void xhci_dbc_net_quiesce_producers(struct xhci_dbc *dbc) { }
static inline void xhci_dbc_net_drain_after_halt(struct xhci_dbc *dbc) { }
static inline bool xhci_dbc_net_ep_has_pending(struct xhci_dbc *dbc,
					       unsigned int direction)
{
	return false;
}
#endif

#endif /* __LINUX_XHCI_DBGNET_H */
