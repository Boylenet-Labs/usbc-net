// SPDX-License-Identifier: GPL-2.0-only
/*
 * xhci-dbgnet.c - Zero-copy network frontend for Intel/Linux xHCI DbC
 *
 * Replaces /dev/ttyDBC0 + n_tty flip-buffer + userspace TUN bridge on
 * Target xHCI DbC controllers with an in-kernel net_device supporting:
 *   - Exclusive event-ring ownership in net mode (NAPI owns ring_evt/erdp)
 *   - Multi-segment DbC transfer rings (4..8 segments = 1,020..2,039 TRBs)
 *     and 4,096-TRB ERST, with cross-segment Link TRB TD chaining
 *   - page_pool pre-mapped 1024-aligned RX buffers (63488 B order-4 / 15360 B
 *     order-2 fallback) + bounded carry reassembly up to MTU 65500
 *   - Adaptive 20 us - 1 ms hrtimer + NAPI completion polling with ZERO
 *     readl(portsc)/readl(control) MMIO reads inside the TRB drain loop
 *   - Native XDP (ndo_bpf + ndo_xdp_xmit + DEVMAP redirect batching)
 *   - Wire framing: legacy v3 (0x55 0x42 <be16>), native v4 (14-byte
 *     dbc_net_v4_hdr, byte-identical to host usb_dbc_net, flags always 0:
 *     no L4 checksum offload across DbC, p0-integrity) and v5 superframes
 *     (wire_mode=2: up to 64 subframes or one TSO superframe per 64 KiB
 *     TD, fail-closed validation, TSO/TSO6 latched on only with v5,
 *     page_pool zero-copy delivery of the last subframe)
 *   - Opt-in bounded post-burst event-ring watch (dbc_mwait_budget_us)
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/etherdevice.h>
#include <linux/ethtool.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/if_vlan.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <linux/dma-mapping.h>
#include <linux/io-64-nonatomic-lo-hi.h>
#include <linux/iopoll.h>
#include <linux/netdevice.h>
#include <linux/skbuff.h>
#include <linux/bpf.h>
#include <linux/crc32c.h>
#include <linux/filter.h>
#include <linux/sched.h>
#include <linux/sched/clock.h>
#include <linux/unaligned.h>
#include <net/checksum.h>
#include <net/xdp.h>
#include <net/page_pool/helpers.h>

#ifndef XHCI_DBGNET_STANDALONE
#include "xhci.h"
#include "xhci-dbgcap.h"
#endif
#include "xhci-dbgnet.h"

static unsigned int dbc_net_wire_mode_param = DBC_NET_WIRE_V3;

/* Only 0 (v3), 1 (v4) or 2 (v5) is ever stored; anything else is -EINVAL. */
static int dbc_net_wire_mode_set(const char *val, const struct kernel_param *kp)
{
	unsigned int mode;
	int ret;

	ret = kstrtouint(val, 0, &mode);
	if (ret)
		return ret;
	if (mode != DBC_NET_WIRE_V3 && mode != DBC_NET_WIRE_V4 &&
	    mode != DBC_NET_WIRE_V5)
		return -EINVAL;
	WRITE_ONCE(*(unsigned int *)kp->arg, mode);
	return 0;
}

static const struct kernel_param_ops dbc_net_wire_mode_ops = {
	.set	= dbc_net_wire_mode_set,
	.get	= param_get_uint,
};

/*
 * v3 stays the default. v4 (1) frames the 14-byte dbc_net_v4_hdr (flags 0,
 * one record per TD), which host usb_dbc_net proto_mode=v4 parses byte-for-byte;
 * v5 (2) frames superframes (struct dbc_net_v5_sf_hdr) that host usb_dbc_net
 * proto_mode=v5 parses byte-for-byte; both link peers must switch together.
 * Boot: xhci_hcd.wire_mode=1 (or 2) on the kernel command line (xhci_hcd is
 * built in). Runtime: write the parameter while the netdev is
 * administratively DOWN; dbc_net_open() latches it on the next UP. A running
 * link never changes framing underneath its peer.
 */
module_param_cb(wire_mode, &dbc_net_wire_mode_ops, &dbc_net_wire_mode_param, 0644);
MODULE_PARM_DESC(wire_mode, "Wire framing latched at probe and at each ifup: 0=v3 (0x5542+be16, default); 1=v4 (14B dbc_net_v4_hdr, flags 0; peer usb_dbc_net must run proto_mode=v4); 2=v5 (superframes + TSO; peer usb_dbc_net must run proto_mode=v5). Write only while the netdev is DOWN.");

static unsigned int dbc_net_v5_crc_mode_param = DBC_NET_V5_CRC_FULL;

/* "full" / "hdr" / "off" (or 0 / 1 / 2); anything else is -EINVAL */
static int dbc_net_v5_crc_mode_set(const char *val,
				   const struct kernel_param *kp)
{
	static const char * const names[] = { "full", "hdr", "off" };
	unsigned int mode;

	for (mode = 0; mode < ARRAY_SIZE(names); mode++) {
		if (sysfs_streq(val, names[mode]))
			goto ok;
	}
	if (kstrtouint(val, 0, &mode) || mode > DBC_NET_V5_CRC_OFF)
		return -EINVAL;
ok:
	WRITE_ONCE(*(unsigned int *)kp->arg, mode);
	return 0;
}

static int dbc_net_v5_crc_mode_get(char *buf, const struct kernel_param *kp)
{
	unsigned int mode = READ_ONCE(*(unsigned int *)kp->arg);

	return sysfs_emit(buf, "%s\n", mode == DBC_NET_V5_CRC_OFF ? "off" :
			  mode == DBC_NET_V5_CRC_HDR ? "hdr" : "full");
}

static const struct kernel_param_ops dbc_net_v5_crc_mode_ops = {
	.set	= dbc_net_v5_crc_mode_set,
	.get	= dbc_net_v5_crc_mode_get,
};

/*
 * p4a: what each v5 superframe's CRC32C covers (xhci-dbgnet.h). full
 * (default) keeps every byte covered; hdr / off trade payload coverage for
 * CPU and turn TSO off (only full may carry it). Latched with wire_mode at
 * the next ifup; the peer usb_dbc_net v5_crc_mode must be at least as weak
 * or it drops these superframes (rx_v5_crc_mode_drops).
 */
module_param_cb(v5_crc_mode, &dbc_net_v5_crc_mode_ops,
		&dbc_net_v5_crc_mode_param, 0644);
MODULE_PARM_DESC(v5_crc_mode, "v5 superframe CRC32C coverage, latched at ifup: full (default, every byte; TSO allowed) | hdr (headers only, no TSO) | off (no CRC, no TSO). The receiver drops superframes weaker than its own mode.");

static bool dbc_net_tx_td_align = true;
/*
 * p4a: lay out every SG TX TD so that no USB packet spans a TRB
 * boundary (dbc_net_plan_td()). Default on; off restores the one-TRB-run-
 * per-DMA-map layout (A/B control: tx_td_unaligned then counts the TDs
 * that would have had a packet straddling a TRB boundary).
 */
module_param_named(tx_td_align, dbc_net_tx_td_align, bool, 0644);
MODULE_PARM_DESC(tx_td_align, "Packet-align SG TX TDs: every TRB but the last ends on a 1024 B multiple (default Y)");

static unsigned int dbc_mwait_budget_us;
/*
 * Opt-in (default 0 = disabled, behaviour unchanged). After a NAPI poll that
 * drained events, watch the event-ring cycle bit for up to this many us
 * (hard cap DBC_NET_MWAIT_MAX_US) with cpu_relax(), so the reply to a burst is
 * picked up without waiting for the next hrtimer tick. Breaks on
 * need_resched(), stop or carrier loss; never runs while idle.
 */
module_param(dbc_mwait_budget_us, uint, 0644);
MODULE_PARM_DESC(dbc_mwait_budget_us, "Post-burst bounded event-ring watch window in us (0=off default, capped at 50)");

static unsigned int dbc_net_rx_db_batch_param;
static unsigned int dbc_net_erdp_batch_param;

static int dbc_net_bounded_uint_set(const char *val,
				    const struct kernel_param *kp,
				    unsigned int max_val)
{
	unsigned int v;
	int ret;

	ret = kstrtouint(val, 0, &v);
	if (ret)
		return ret;
	if (v > max_val)
		return -EINVAL;
	WRITE_ONCE(*(unsigned int *)kp->arg, v);
	return 0;
}

static int dbc_net_rx_db_batch_set(const char *val,
				   const struct kernel_param *kp)
{
	return dbc_net_bounded_uint_set(val, kp, DBC_NET_RX_DB_BATCH_MAX);
}

static const struct kernel_param_ops dbc_net_rx_db_batch_ops = {
	.set	= dbc_net_rx_db_batch_set,
	.get	= param_get_uint,
};

/*
 * Boylenet6 opt-in RX BULK_IN doorbell batching (0..64, default 0 = exact
 * boylenet5 behavior: ring on every refill that posted >= 1 TRB). Latched at
 * ifup; anti-starvation always rings if armed slots drop to <= rx_count / 2.
 */
module_param_cb(dbc_rx_db_batch, &dbc_net_rx_db_batch_ops,
		&dbc_net_rx_db_batch_param, 0644);
MODULE_PARM_DESC(dbc_rx_db_batch, "Opt-in RX BULK_IN doorbell batch size (0=boylenet5 default, 1..64; latched at ifup)");

static int dbc_net_erdp_batch_set(const char *val,
				  const struct kernel_param *kp)
{
	return dbc_net_bounded_uint_set(val, kp, DBC_NET_ERDP_BATCH_MAX);
}

static const struct kernel_param_ops dbc_net_erdp_batch_ops = {
	.set	= dbc_net_erdp_batch_set,
	.get	= param_get_uint,
};

/*
 * Boylenet6 opt-in Event Ring Dequeue Pointer (ERDP) MMIO batching (0..64,
 * default 0 = exact boylenet5 behavior: write ERDP after every poll that
 * drained events). Latched at ifup; always flushes on idle poll, full NAPI
 * budget, or zero-budget netpoll.
 */
module_param_cb(dbc_erdp_batch, &dbc_net_erdp_batch_ops,
		&dbc_net_erdp_batch_param, 0644);
MODULE_PARM_DESC(dbc_erdp_batch, "Opt-in DbC ERDP MMIO write batch size in events (0=boylenet5 default, 1..64; latched at ifup)");

#define DBC_NET_TX_ZCOPY_THRESH	2048U

#ifndef TRB_SEGMENT_SIZE_BYTES_GUARD
#define TRB_SEGMENT_SIZE_BYTES_GUARD	(TRBS_PER_SEGMENT * sizeof(union xhci_trb))
#endif

static inline dma_addr_t dbc_net_trb_dma(struct xhci_segment *seg,
					 union xhci_trb *trb)
{
#ifndef XHCI_DBGNET_STANDALONE
	return xhci_trb_virt_to_dma(seg, trb);
#else
	unsigned long offset;

	if (!seg || !trb || trb < seg->trbs)
		return 0;

	offset = (unsigned long)trb - (unsigned long)seg->trbs;
	if (offset >= TRB_SEGMENT_SIZE_BYTES_GUARD)
		return 0;

	return seg->dma + offset;
#endif
}

static inline void dbc_net_trb_to_noop(union xhci_trb *trb)
{
	trb->generic.field[0] = 0;
	trb->generic.field[1] = 0;
	trb->generic.field[2] = 0;
	trb->generic.field[3] &= cpu_to_le32(TRB_CYCLE);
	trb->generic.field[3] |= cpu_to_le32(TRB_TYPE(TRB_TR_NOOP));
}

static inline unsigned int dbc_net_num_trbs_free(const struct xhci_ring *ring)
{
	union xhci_trb *enq = ring->enqueue;
	struct xhci_segment *enq_seg = ring->enq_seg;
	struct xhci_segment *deq_seg = ring->deq_seg;
	union xhci_trb *deq = ring->dequeue;
	unsigned int free = 0;
	unsigned int i;

	if (TRB_TYPE_LINK_LE32(enq->link.control)) {
		enq_seg = enq_seg->next;
		enq = enq_seg->trbs;
	}

	if (enq == deq)
		return ring->num_segs * (TRBS_PER_SEGMENT - 1U);

	for (i = 0; i <= ring->num_segs; i++) {
		if (enq_seg == deq_seg && deq >= enq) {
			free += (unsigned int)(deq - enq);
			break;
		}
		free += (unsigned int)(&enq_seg->trbs[TRBS_PER_SEGMENT - 1U] - enq);
		enq_seg = enq_seg->next;
		enq = enq_seg->trbs;
	}

	return free;
}

static inline void dbc_net_inc_enq(struct xhci_ring *ring, bool chain)
{
	union xhci_trb *next = ++ring->enqueue;

	if (TRB_TYPE_LINK_LE32(next->link.control)) {
		bool toggle = !!(next->link.control & cpu_to_le32(LINK_TOGGLE));

		/* Preserve/clear TRB_CHAIN on Link TRB across multi-TRB TDs */
		if (chain)
			next->link.control |= cpu_to_le32(TRB_CHAIN);
		else
			next->link.control &= cpu_to_le32(~TRB_CHAIN);

		dma_wmb();
		if (ring->cycle_state)
			next->link.control |= cpu_to_le32(TRB_CYCLE);
		else
			next->link.control &= cpu_to_le32(~TRB_CYCLE);

		ring->enq_seg = ring->enq_seg->next;
		ring->enqueue = ring->enq_seg->trbs;
		if (toggle)
			ring->cycle_state ^= 1U;
	}
}

static inline void dbc_net_inc_deq(struct xhci_ring *ring)
{
	union xhci_trb *next = ++ring->dequeue;

	if (TRB_TYPE_LINK_LE32(next->link.control)) {
		ring->deq_seg = ring->deq_seg->next;
		ring->dequeue = ring->deq_seg->trbs;
	}
}

static inline void dbc_net_inc_evt_deq(struct xhci_ring *ring)
{
	union xhci_trb *last_trb = &ring->deq_seg->trbs[TRBS_PER_SEGMENT - 1U];

	if (ring->dequeue == last_trb) {
		if (ring->deq_seg == ring->last_seg)
			ring->cycle_state ^= 1U;
		ring->deq_seg = ring->deq_seg->next;
		ring->dequeue = ring->deq_seg->trbs;
	} else {
		ring->dequeue++;
	}
}

/*
 * p0-integrity fail-closed v4 header gate, identical in body to host usb_dbc_net
 * dbc_v4_hdr_check(). 0 = acceptable; -EPROTO = a flag bit is set
 * (F_NEEDS_CSUM or unknown: never install peer checksum state, never
 * fabricate a checksum over received bytes); -EINVAL = a reserved,
 * gso_size or checksum field is non-zero; -EMSGSIZE = length out of range;
 * -EBADMSG = wrong magic.
 */
static int dbc_net_v4_hdr_check(const struct dbc_net_v4_hdr *h, u32 max_len)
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
 * ---- v5 superframe codec (pure; byte-identical rules in host usb_dbc_net) ----
 */

/*
 * CRC-32C of one superframe (xhci-dbgnet.h): body_crc = crc32c(~0U, body
 * [hdr_len, total_len)), then the header with crc32c zeroed. Returns the
 * value stored (big endian) in sf_hdr.crc32c. Same rule as host usb_dbc_net
 * dbc_v5_crc_finish().
 */
static u32 dbc_net_v5_crc_finish(u32 body_crc,
				 const struct dbc_net_v5_sf_hdr *h)
{
	struct dbc_net_v5_sf_hdr z = *h;

	z.crc32c = 0;
	return ~crc32c(body_crc, &z, sizeof(z));
}

/*
 * Superframe header. body_crc covers what crc_mode says (xhci-dbgnet.h):
 * every byte after the header (FULL), the pad + subframe headers
 * (HDR, dbc_net_v5_hdr_crc()), or nothing (OFF: crc32c is written 0).
 * The version byte carries crc_mode. Same rule as host dbc_v5_put_sf_hdr().
 */
static void dbc_net_v5_put_sf_hdr(u8 *dst, u16 nr_frames, u32 total_len,
				  u16 seq, u32 body_crc, u8 crc_mode)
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
		h.crc32c = cpu_to_be32(dbc_net_v5_crc_finish(body_crc, &h));
	memcpy(dst, &h, sizeof(h));
}

/*
 * HDR-mode body CRC: crc32c(~0U, ...) over each subframe's pad bytes and
 * 12-byte header, in order, walking nr subframes of a superframe of total
 * bytes at buf (L3 bytes skipped). -EBADMSG if the walk leaves the
 * superframe. The sender runs it over the superframe it built, the receiver
 * before it trusts any subframe. Same rule as host dbc_v5_hdr_crc().
 */
static int dbc_net_v5_hdr_crc(const u8 *buf, u32 total, u16 nr, u32 *crc)
{
	u32 c = ~0U, off = sizeof(struct dbc_net_v5_sf_hdr), end;
	u16 i;

	for (i = 0; i < nr; i++) {
		u32 plen;

		end = DBC_NET_V5_PAD(off) + sizeof(struct dbc_net_v5_sub_hdr);
		if (end > total)
			return -EBADMSG;
		c = crc32c(c, buf + off, end - off);
		plen = get_unaligned_be32(buf + end - sizeof(struct dbc_net_v5_sub_hdr));
		if (plen > total - end)
			return -EBADMSG;
		off = end + plen;
	}
	*crc = c;
	return 0;
}

/* Wire version byte -> DBC_NET_V5_CRC_*; -1 for any other version */
static int dbc_net_v5_crc_mode_of(u8 version)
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

static void dbc_net_v5_put_sub_hdr(u8 *dst, u32 len, u8 flags, u8 gso_type,
				   u16 gso_size, u16 csum_start,
				   u16 csum_offset)
{
	struct dbc_net_v5_sub_hdr *s = (struct dbc_net_v5_sub_hdr *)dst;

	s->len = cpu_to_be32(len);
	s->flags = flags;
	s->gso_type = gso_type;
	s->gso_size = cpu_to_be16(gso_size);
	s->csum_start = cpu_to_be16(csum_start);
	s->csum_offset = cpu_to_be16(csum_offset);
}

/*
 * TSO metadata of one v5 subframe: TCP over IPv4 (any IHL) or IPv6 (no
 * extension headers), F_NEEDS_CSUM on the TCP checksum at csum_start == L4
 * offset, a whole TCP header plus at least one payload byte inside the
 * packet, and an MSS of at least DBC_NET_V5_MIN_GSO_SIZE (bounds the segment
 * count). Same rule as host usb_dbc_net dbc_v5_gso_ok().
 */
static bool dbc_net_v5_gso_ok(const u8 *l3, u32 plen, u8 flags, u8 gso_type,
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
 * The IP header must describe the subframe: IPv4 IHL >= 5 and IHL*4 <=
 * tot_len, IPv6 payload_len != 0 (no jumbograms) unless the packet is a
 * bare 40-byte header. A TSO subframe is exactly its IP length; a single
 * packet may carry trailing bytes (an Ethernet-padded runt forwarded by
 * XDP) that the IP layer trims, but never fewer bytes than its IP length.
 * Same rule as host usb_dbc_net dbc_v5_ip_len_ok().
 */
static bool dbc_net_v5_ip_len_ok(const u8 *l3, u32 plen, bool gso)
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

/*
 * One v5 subframe: known flags only; an IPv4/IPv6 packet whose IP length
 * matches the subframe (dbc_net_v5_ip_len_ok()); F_GSO per
 * dbc_net_v5_gso_ok() (otherwise the GSO fields are zero and the packet fits
 * DBC_NET_MAX_MTU); F_NEEDS_CSUM only with F_GSO (otherwise the checksum
 * fields are zero). Same rule as host usb_dbc_net dbc_v5_sub_ok().
 */
static bool dbc_net_v5_sub_ok(const struct dbc_net_v5_sub_hdr *sh,
			      const u8 *l3, u32 plen)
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
	if (!dbc_net_v5_ip_len_ok(l3, plen, flags & DBC_NET_V5_F_GSO))
		return false;

	if (flags & DBC_NET_V5_F_GSO) {
		if (plen > DBC_NET_V5_MAX_L3 ||
		    !dbc_net_v5_gso_ok(l3, plen, flags, sh->gso_type, gso_size,
				       csum_start, csum_offset))
			return false;
	} else if ((flags & DBC_NET_V5_F_GSO_ECN) || sh->gso_type || gso_size ||
		   plen > DBC_NET_MAX_MTU) {
		return false;
	}

	/*
	 * p0-integrity: F_NEEDS_CSUM only rides with F_GSO (checked above by
	 * dbc_net_v5_gso_ok()); a non-GSO subframe carries a finished L4
	 * checksum and all-zero checksum fields.
	 */
	if (flags & DBC_NET_V5_F_GSO)
		return true;
	return !(flags & DBC_NET_V5_F_NEEDS_CSUM) && !csum_start &&
	       !csum_offset;
}

/*
 * Validate the whole v5 superframe at buf before any of it is delivered.
 * Returns total_len when buf holds one complete superframe at its start
 * whose CRC32C and structure are valid; 0 when it is incomplete (header
 * short, or total_len exceeds avail: truncated at a transfer end);
 * -EILSEQ on a CRC32C mismatch; -EPROTO when its CRC mode (version byte) is
 * weaker than crc_accept, this end's v5_crc_mode; -EBADMSG on any other
 * violation (HDR/OFF superframes carrying TSO included). The caller drops
 * the superframe whole on anything but total_len. Never reads past
 * min(avail, total_len).
 */
static int dbc_net_v5_sf_check(const u8 *buf, u32 avail, u8 crc_accept)
{
	struct dbc_net_v5_sf_hdr h;
	u32 total, off, end, c;
	int mode;
	u16 nr, i;

	if (avail < sizeof(h))
		return 0;
	memcpy(&h, buf, sizeof(h));
	mode = dbc_net_v5_crc_mode_of(h.version);
	if (be16_to_cpu(h.magic) != DBC_NET_V5_MAGIC || mode < 0 ||
	    h.hdr_len != sizeof(h))
		return -EBADMSG;

	nr = be16_to_cpu(h.nr_frames);
	total = be32_to_cpu(h.total_len);
	if (!nr || nr > DBC_NET_V5_MAX_SUBFRAMES ||
	    total < DBC_NET_V5_HDRS_LEN + sizeof(struct iphdr) ||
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
		    dbc_net_v5_crc_finish(crc32c(~0U, buf + sizeof(h),
						 total - sizeof(h)), &h))
			return -EILSEQ;
	} else if (mode == DBC_NET_V5_CRC_HDR) {
		if (dbc_net_v5_hdr_crc(buf, total, nr, &c))
			return -EBADMSG;
		if (be32_to_cpu(h.crc32c) != dbc_net_v5_crc_finish(c, &h))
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
		if (plen > total - off ||
		    !dbc_net_v5_sub_ok(&sh, buf + off, plen) ||
		    (mode != DBC_NET_V5_CRC_FULL && sh.flags))
			return -EBADMSG;
		off += plen;
	}

	return off == total ? (int)total : -EBADMSG;
}

/* Carry a validated v5 subframe header in the dbc_net_v4_hdr RX metadata layout */
static void dbc_net_v5_sub_meta(const struct dbc_net_v5_sub_hdr *sh,
				struct dbc_net_v4_hdr *m)
{
	memset(m, 0, sizeof(*m));
	m->magic = cpu_to_be16(DBC_NET_V5_MAGIC);
	m->len = sh->len;
	m->flags = sh->flags;
	m->reserved = sh->gso_type;
	m->gso_size = sh->gso_size;
	m->csum_start = sh->csum_start;
	m->csum_offset = sh->csum_offset;
}

/* Event pending at the software dequeue pointer (host-RAM read, no MMIO) */
static inline bool dbc_net_evt_pending(const struct xhci_ring *evt_ring)
{
	const union xhci_trb *evt = evt_ring->dequeue;

	return (le32_to_cpu(READ_ONCE(evt->event_cmd.flags)) & TRB_CYCLE) ==
	       evt_ring->cycle_state;
}

static inline u32 dbc_net_mwait_budget(void)
{
	return min_t(u32, READ_ONCE(dbc_mwait_budget_us), DBC_NET_MWAIT_MAX_US);
}

/*
 * Bounded post-burst watch (NAPI/softirq context): spin on the event-ring
 * cycle bit with cpu_relax() for at most budget_us (<= 50 us). Returns true
 * as soon as an event lands. Gives the CPU back on need_resched(), stop or
 * carrier loss; budget_us == 0 returns immediately (feature off).
 */
static bool dbc_net_mwait_event(struct xhci_dbc_net *p, u32 budget_us)
{
	struct xhci_ring *evt_ring = p->dbc ? p->dbc->ring_evt : NULL;
	u64 deadline;

	if (!budget_us || !evt_ring || !evt_ring->dequeue)
		return false;

	budget_us = min_t(u32, budget_us, DBC_NET_MWAIT_MAX_US);
	deadline = local_clock() + (u64)budget_us * NSEC_PER_USEC;
	for (;;) {
		if (dbc_net_evt_pending(evt_ring))
			return true;
		if (need_resched() || READ_ONCE(p->stopping) ||
		    !READ_ONCE(p->carrier_up) || local_clock() >= deadline)
			return false;
		cpu_relax();
	}
}

static void dbc_net_arm_timer(struct xhci_dbc_net *p, u32 delay_us)
{
	struct hrtimer *t = &p->poll_tmr;
	unsigned long flags;
	u32 us = clamp_t(u32, delay_us, DBC_NET_POLL_MIN_US, DBC_NET_POLL_MAX_US);
	ktime_t delay = ns_to_ktime((u64)us * NSEC_PER_USEC);

	spin_lock_irqsave(&p->timer_lock, flags);
	if (us == DBC_NET_POLL_MIN_US)
		p->tx_idle_polls = 0;
	/*
	 * Start an idle timer, or pull an armed one in when the new deadline is
	 * sooner (an idle 1 ms backoff must not delay fresh TX/RX completions).
	 * Never touch a running callback: it re-decides under timer_lock, and
	 * restarting it here would trip hrtimer_forward() expectations.
	 */
	if (!READ_ONCE(p->stopping) && READ_ONCE(p->carrier_up) &&
	    !hrtimer_callback_running(t) &&
	    (!hrtimer_is_queued(t) ||
	     ktime_compare(hrtimer_get_remaining(t), delay) > 0)) {
		p->poll_us = us;
		hrtimer_start(t, delay, HRTIMER_MODE_REL_PINNED);
	}
	spin_unlock_irqrestore(&p->timer_lock, flags);
}

/* Exponential idle backoff 20us -> 100us -> 500us -> 1ms; caller holds timer_lock */
static void dbc_net_poll_backoff_locked(struct xhci_dbc_net *p)
{
	if (p->poll_us < DBC_NET_POLL_STEP1_US)
		p->poll_us = DBC_NET_POLL_STEP1_US;
	else if (p->poll_us < DBC_NET_POLL_STEP2_US)
		p->poll_us = DBC_NET_POLL_STEP2_US;
	else
		p->poll_us = DBC_NET_POLL_MAX_US;
}

static enum hrtimer_restart dbc_net_poll_timer(struct hrtimer *t)
{
	struct xhci_dbc_net *p = container_of(t, struct xhci_dbc_net, poll_tmr);
	struct xhci_ring *evt_ring;
	union xhci_trb *evt;
	unsigned long flags;
	bool has_work = false;
	bool rx_low;
	u32 next_us;

	spin_lock_irqsave(&p->timer_lock, flags);
	if (READ_ONCE(p->stopping) || !READ_ONCE(p->carrier_up)) {
		spin_unlock_irqrestore(&p->timer_lock, flags);
		return HRTIMER_NORESTART;
	}

	/*
	 * Zero MMIO reads in the polling check: inspect only the cached
	 * host-RAM Event Ring TRB cycle bit (eliminates the 52.8% PCIe stall).
	 */
	evt_ring = p->dbc ? p->dbc->ring_evt : NULL;
	if (evt_ring && evt_ring->dequeue) {
		evt = evt_ring->dequeue;
		if ((le32_to_cpu(evt->event_cmd.flags) & TRB_CYCLE) ==
		    evt_ring->cycle_state)
			has_work = true;
	}

	/*
	 * v5: a superframe left open (xmit_more burst cut short) with nothing
	 * in flight has no completion to flush it; NAPI does. With TDs in
	 * flight their completion poll flushes it instead.
	 */
	if (READ_ONCE(p->tx_open) && !READ_ONCE(p->tx_inflight))
		has_work = true;

	if (has_work) {
		p->poll_us = DBC_NET_POLL_MIN_US;
		p->tx_idle_polls = 0;
		spin_unlock_irqrestore(&p->timer_lock, flags);
		napi_schedule(&p->napi);
		return HRTIMER_NORESTART;
	}

	/*
	 * RX refill only runs inside NAPI. If page_pool allocation failed and
	 * the RX ring drained, no RX event will ever arrive to retry it, so
	 * schedule NAPI for a refill attempt with idle backoff (never a 20 us
	 * spin under sustained memory pressure).
	 */
	rx_low = (u16)(READ_ONCE(p->rx_prod) - READ_ONCE(p->rx_cons)) <
		 p->rx_count / 2U;
	if (rx_low) {
		dbc_net_poll_backoff_locked(p);
		spin_unlock_irqrestore(&p->timer_lock, flags);
		napi_schedule(&p->napi);
		return HRTIMER_NORESTART;
	}

	/*
	 * TX in flight but no event yet: keep 20 us polling for a bounded
	 * window, then back off so a stalled/unbound host does not keep the
	 * timer firing every 20 us forever. NAPI is only scheduled for events.
	 */
	if (READ_ONCE(p->tx_inflight) > 0 &&
	    p->tx_idle_polls < DBC_NET_TX_IDLE_POLLS) {
		p->tx_idle_polls++;
		p->poll_us = DBC_NET_POLL_MIN_US;
	} else {
		dbc_net_poll_backoff_locked(p);
	}

	next_us = p->poll_us;
	hrtimer_forward_now(t, ns_to_ktime((u64)next_us * NSEC_PER_USEC));
	spin_unlock_irqrestore(&p->timer_lock, flags);
	return HRTIMER_RESTART;
}

static unsigned int dbc_net_count_64k_trbs(dma_addr_t dma, u32 len)
{
	u32 offset = (u32)(dma & (TRB_MAX_BUFF_SIZE - 1U));

	if (!len)
		return 1U;
	return DIV_ROUND_UP(offset + len, TRB_MAX_BUFF_SIZE);
}

/* TRBs left in the enqueue segment before its Link TRB */
static inline unsigned int dbc_net_trbs_before_link(const struct xhci_ring *ring)
{
	return (unsigned int)(&ring->enq_seg->trbs[TRBS_PER_SEGMENT - 1U] -
			      ring->enqueue);
}

/*
 * A bulk transfer whose length is a non-zero multiple of wMaxPacketSize
 * ends without a short packet, so the peer's larger open TRB/URB would
 * never complete. Terminate such TDs with a zero-length packet.
 */
static inline bool dbc_net_needs_zlp(u32 total_len)
{
	return total_len > 0 && (total_len % DBC_MAX_PACKET) == 0;
}

/*
 * p4a root cause of rx_v5_short_trunc_drops on the host behind a
 * target with TSO on: a TSO superframe is an SG TD (header + skb head +
 * page frags, plus 64 KiB splits), so its TRB boundaries fall at arbitrary
 * byte offsets (the 28 B headers + ~66 B of IP/TCP head alone end the
 * first TRB at ~94 B). The DbC builds 1024 B bulk packets from those TRBs;
 * whenever it closes a packet at such a TRB boundary instead of filling it
 * from the next TRB, the host sees a short packet mid-TD, completes its
 * URB there (a TD end) and drops the superframe as truncated, then drops
 * the headerless remainder (rx_superframe_errors). The DbC itself reports
 * the TD complete (tx_evt_short_residual stays 0) and no byte is corrupted
 * (rx_v5_crc_err stays 0): exactly the live counters. Copy-path,
 * aggregated and host TDs are one linear TRB and never hit it.
 *
 * The fix makes the hazard unrepresentable: every TRB of a TD but the
 * last ends on a DBC_MAX_PACKET multiple of the TD, so every packet the
 * DbC builds before the TD's end is a full 1024 B packet whatever it does
 * at TRB boundaries. Runs of whole packets inside one DMA map and one
 * 64 KiB window go out zero-copy; each packet that straddles a map or
 * 64 KiB boundary is bounced (copied) into the slot's coherent buffer,
 * consecutive bounced packets sharing one TRB. Pure: no I/O, no locking.
 *
 * In:  the TD's DMA maps in stream order; bounce_dma (DBC_MAX_PACKET
 *      aligned) / bounce_cap: the coherent buffer.
 * Out: td_dma/td_len (<= max_td entries, each inside one 64 KiB window),
 *      bops (<= max_bops copies: TD stream offset -> bounce offset).
 * Returns the TRB count, -E2BIG when the plan exceeds max_td, max_bops or
 * bounce_cap (the caller copies the whole TD instead), -EINVAL on bad input.
 */
static int dbc_net_plan_td(const dma_addr_t *map_dma, const u32 *map_len,
			   unsigned int nr_maps, dma_addr_t bounce_dma,
			   u32 bounce_cap, dma_addr_t *td_dma, u32 *td_len,
			   unsigned int max_td, struct dbc_net_td_bounce *bops,
			   unsigned int max_bops, unsigned int *nr_bops)
{
	const u32 pkt = DBC_MAX_PACKET;
	u32 total = 0, cur = 0, moff = 0, boff = 0;
	unsigned int mi = 0, nt = 0, nb = 0, i;
	bool last_bounce = false;

	if (!nr_maps || (bounce_dma & (pkt - 1U)))
		return -EINVAL;
	for (i = 0; i < nr_maps; i++) {
		if (map_len[i] > U32_MAX - total)
			return -EINVAL;
		total += map_len[i];
	}
	if (!total)
		return -EINVAL;

	while (cur < total) {
		dma_addr_t dma;
		u32 prem, n;

		while (mi < nr_maps && moff == map_len[mi]) {
			mi++;
			moff = 0;
		}
		if (mi >= nr_maps)
			return -EINVAL;
		dma = map_dma[mi] + moff;
		/* bytes left in this map AND in this 64 KiB window */
		prem = min_t(u32, map_len[mi] - moff,
			     TRB_MAX_BUFF_SIZE -
			     (u32)(dma & (TRB_MAX_BUFF_SIZE - 1U)));

		if (cur + prem == total || prem >= pkt) {
			/* whole packets in place (the TD's tail: everything left) */
			n = cur + prem == total ? prem : prem - prem % pkt;
			if (nt >= max_td)
				return -E2BIG;
			td_dma[nt] = dma;
			td_len[nt] = n;
			nt++;
			last_bounce = false;
			cur += n;
			moff += n;
			continue;
		}

		/* the packet at cur straddles a map or 64 KiB boundary: bounce it */
		n = min_t(u32, pkt, total - cur);
		if (n > bounce_cap - boff)
			return -E2BIG;
		if (nb && bops[nb - 1U].src_off + bops[nb - 1U].len == cur &&
		    bops[nb - 1U].dst_off + bops[nb - 1U].len == boff) {
			bops[nb - 1U].len += n;
		} else {
			if (nb >= max_bops)
				return -E2BIG;
			bops[nb].src_off = cur;
			bops[nb].dst_off = boff;
			bops[nb].len = n;
			nb++;
		}
		dma = bounce_dma + boff;
		/* bounced packets are pkt-aligned, so they never cross 64 KiB */
		if (last_bounce && td_dma[nt - 1U] + td_len[nt - 1U] == dma &&
		    (dma & (TRB_MAX_BUFF_SIZE - 1U))) {
			td_len[nt - 1U] += n;
		} else {
			if (nt >= max_td)
				return -E2BIG;
			td_dma[nt] = dma;
			td_len[nt] = n;
			nt++;
		}
		last_bounce = true;
		boff += n;
		cur += n;
		while (n) {
			u32 t = min_t(u32, map_len[mi] - moff, n);

			moff += t;
			n -= t;
			if (n) {
				if (++mi >= nr_maps)
					return -EINVAL;
				moff = 0;
			}
		}
	}
	*nr_bops = nb;
	return (int)nt;
}

/*
 * How many TRBs of the legacy layout (one TRB run per DMA map, split at
 * 64 KiB) end before the TD's end on a byte that is not a DBC_MAX_PACKET
 * multiple: each one a place where the DbC may end a packet short
 * (tx_td_unaligned with tx_td_align=0; also the tests' positive control).
 */
static unsigned int dbc_net_td_unaligned_ends(const dma_addr_t *dma,
					      const u32 *len,
					      unsigned int nr)
{
	u32 total = 0, cum = 0;
	unsigned int i, bad = 0;

	for (i = 0; i < nr; i++)
		total += len[i];
	for (i = 0; i < nr; i++) {
		dma_addr_t d = dma[i];
		u32 rem = len[i];

		while (rem) {
			u32 part = min_t(u32, rem, TRB_MAX_BUFF_SIZE -
					 (u32)(d & (TRB_MAX_BUFF_SIZE - 1U)));

			cum += part;
			d += part;
			rem -= part;
			if (cum < total && (cum % DBC_MAX_PACKET))
				bad++;
		}
	}
	return bad;
}

static int dbc_net_emit_trb_chain(struct xhci_ring *ring,
				  struct dbc_net_tx_slot *slot)
{
	/* p4a: a packet-aligned plan (dbc_net_plan_td()) wins over the maps */
	const dma_addr_t *src_dma = slot->td_nr ? slot->td_dma : slot->dma;
	const u32 *src_len = slot->td_nr ? slot->td_len : slot->len;
	u8 nr_src = slot->td_nr ? slot->td_nr : slot->nr_maps;
	union xhci_trb *first_trb = NULL;
	u32 first_cycle = 0;
	unsigned int total_trbs = 0;
	u32 total_len = 0;
	bool zlp;
	u8 trb_idx = 0;
	u8 i;

	for (i = 0; i < nr_src; i++) {
		total_trbs += dbc_net_count_64k_trbs(src_dma[i], src_len[i]);
		total_len += src_len[i];
	}

	/* The ZLP is its own 1-TRB TD; reserve its slot up front */
	zlp = dbc_net_needs_zlp(total_len);
	total_trbs += zlp ? 1U : 0U;

	if (total_trbs == 0 || total_trbs > ARRAY_SIZE(slot->trbs) ||
	    dbc_net_num_trbs_free(ring) <= total_trbs)
		return -EBUSY;

	for (i = 0; i < nr_src; i++) {
		dma_addr_t cur_dma = src_dma[i];
		u32 rem = src_len[i];

		do {
			u32 max_seg = TRB_MAX_BUFF_SIZE -
				      (u32)(cur_dma & (TRB_MAX_BUFF_SIZE - 1U));
			u32 part = min(rem, max_seg);
			bool is_first = (first_trb == NULL);
			bool is_last = (i == (u8)(nr_src - 1U)) && (rem == part);
			u32 cycle = ring->cycle_state;
			u32 ctrl = TRB_TYPE(TRB_NORMAL);
			union xhci_trb *trb = ring->enqueue;

			/* With a trailing ZLP TD, IOC moves to the ZLP TRB */
			if (!is_last)
				ctrl |= TRB_CHAIN;
			else if (!zlp)
				ctrl |= TRB_IOC;

			if (is_first) {
				first_trb = trb;
				first_cycle = cycle;
				if (!cycle)
					ctrl |= TRB_CYCLE;
			} else if (cycle) {
				ctrl |= TRB_CYCLE;
			}

			trb->generic.field[0] = cpu_to_le32(lower_32_bits(cur_dma));
			trb->generic.field[1] = cpu_to_le32(upper_32_bits(cur_dma));
			trb->generic.field[2] = cpu_to_le32(TRB_LEN(part));
			trb->generic.field[3] = cpu_to_le32(ctrl);

			slot->trbs[trb_idx] = trb;
			slot->segs[trb_idx] = ring->enq_seg;
			if (is_first)
				slot->first_dma = dbc_net_trb_dma(ring->enq_seg, trb);
			if (is_last)
				slot->last_dma = dbc_net_trb_dma(ring->enq_seg, trb);
			trb_idx++;

			dbc_net_inc_enq(ring, !is_last);

			cur_dma += part;
			rem -= part;
		} while (rem > 0);
	}

	/*
	 * Separate 1-TRB ZLP TD (upstream xhci_queue_bulk_tx pattern). HW is
	 * still parked at first_trb (its cycle bit is flipped last), so this
	 * TRB may carry the live cycle bit immediately.
	 *
	 * The ZLP buffer pointer is the slot's own IOMMU-mapped coherent
	 * buffer, never 0x0: this is a DMA-read (DbC OUT) endpoint and under
	 * VT-d a controller that touches the pointer of a 0-length TRB would
	 * fault on IOVA 0 ("DMAR: [DMA Read] ... fault addr 0x0").
	 */
	if (zlp) {
		union xhci_trb *z = ring->enqueue;
		u32 ctrl = TRB_TYPE(TRB_NORMAL) | TRB_IOC;

		if (ring->cycle_state)
			ctrl |= TRB_CYCLE;
		z->generic.field[0] = cpu_to_le32(lower_32_bits(slot->coherent_dma));
		z->generic.field[1] = cpu_to_le32(upper_32_bits(slot->coherent_dma));
		z->generic.field[2] = cpu_to_le32(TRB_LEN(0));
		z->generic.field[3] = cpu_to_le32(ctrl);

		slot->trbs[trb_idx] = z;
		slot->segs[trb_idx] = ring->enq_seg;
		slot->last_dma = dbc_net_trb_dma(ring->enq_seg, z);
		trb_idx++;
		dbc_net_inc_enq(ring, false);
	}

	/* Publish the entire multi-TRB TD atomically by flipping first_trb cycle. */
	wmb();
	if (first_cycle)
		first_trb->generic.field[3] |= cpu_to_le32(TRB_CYCLE);
	else
		first_trb->generic.field[3] &= cpu_to_le32(~TRB_CYCLE);

	slot->nr_trbs = trb_idx;
	return 0;
}

static size_t dbc_net_wire_hdr_len(const struct xhci_dbc_net *p)
{
	if (p->wire_mode == DBC_NET_WIRE_V5)
		return DBC_NET_V5_HDRS_LEN;
	return (p->wire_mode == DBC_NET_WIRE_V4) ?
	       sizeof(struct dbc_net_v4_hdr) : sizeof(struct dbc_net_v3_hdr);
}

/* v4 flags, reserved, gso_size and checksum fields are always 0 (p0-integrity) */
static void dbc_net_fill_wire_hdr(const struct xhci_dbc_net *p,
				    void *dst, u32 payload_len)
{
	if (p->wire_mode == DBC_NET_WIRE_V4) {
		struct dbc_net_v4_hdr *h = dst;

		h->magic = cpu_to_be16(DBC_NET_V4_MAGIC);
		h->len = cpu_to_be32(payload_len);
		h->flags = 0;
		h->reserved = 0;
		h->gso_size = 0;
		h->csum_start = 0;
		h->csum_offset = 0;
	} else {
		struct dbc_net_v3_hdr *h = dst;

		h->magic = cpu_to_be16(DBC_NET_V3_MAGIC);
		h->len = cpu_to_be16((u16)payload_len);
	}
}

static void dbc_net_unmap_tx_slot(struct xhci_dbc_net *p,
				  struct dbc_net_tx_slot *slot)
{
	struct device *dev = p->dbc ? p->dbc->dev : NULL;
	u8 i;

	/*
	 * p0-integrity: unmap by the recorded map kind, never by dma != 0 (0 is
	 * a valid IOVA) and never a frag page map with dma_unmap_single().
	 * The coherent buffer is DBC_NET_MAP_NONE and never unmapped.
	 */
	for (i = 0; i < slot->nr_maps && i < DBC_NET_MAX_SEG_PER_TD; i++) {
		if (dev && slot->map_kind[i] == DBC_NET_MAP_SINGLE)
			dma_unmap_single(dev, slot->dma[i], slot->len[i],
					 DMA_TO_DEVICE);
		else if (dev && slot->map_kind[i] == DBC_NET_MAP_PAGE)
			dma_unmap_page(dev, slot->dma[i], slot->len[i],
				       DMA_TO_DEVICE);
		slot->map_kind[i] = DBC_NET_MAP_NONE;
		slot->dma[i] = 0;
		slot->len[i] = 0;
	}
	slot->nr_maps = 0;
}

static void dbc_net_clear_tx_slot_meta(struct dbc_net_tx_slot *slot)
{
	slot->retired_nr_trbs = 0;
	slot->skb = NULL;
	slot->xdpf = NULL;
	slot->payload_bytes = 0;
	slot->total_bytes = 0;
	slot->nr_trbs = 0;
	slot->nr_maps = 0;
	slot->first_dma = 0;
	slot->last_dma = 0;
	slot->nr_sub = 0;
	slot->nr_pkts = 0;
	slot->is_xdp = false;
	slot->active = false;
	slot->stalled_spurious = false;
	slot->err_held = false;
	slot->td_nr = 0;
	memset(slot->map_kind, 0, sizeof(slot->map_kind));
}

/* Only IP travels on the wire. Both versions omit the local EtherType. */
static u16 dbc_net_ip_type(const u8 *ip, u32 len)
{
	if (len >= sizeof(struct iphdr) && (ip[0] >> 4) == 4)
		return ETH_P_IP;
	if (len >= sizeof(struct ipv6hdr) && (ip[0] >> 4) == 6)
		return ETH_P_IPV6;
	return 0;
}

static bool dbc_net_ip_frame(const u8 *data, u32 len)
{
	u16 type;

	if (len <= ETH_HLEN)
		return false;
	type = dbc_net_ip_type(data + ETH_HLEN, len - ETH_HLEN);
	return type && get_unaligned_be16(data + 2 * ETH_ALEN) == type;
}

/* skb GSO types a v5 TSO subframe carries; anything else is segmented by the stack */
#define DBC_NET_V5_SKB_GSO_OK	(SKB_GSO_TCPV4 | SKB_GSO_TCPV6 | SKB_GSO_TCP_ECN | \
				 SKB_GSO_TCP_FIXEDID | SKB_GSO_DODGY)

/*
 * Caller holds tx_lock. Wire header(s) of a single-frame TD: v3/v4 exactly as
 * before (dbc_net_fill_wire_hdr), v5 a one-subframe superframe (the TSO and
 * zero-copy SG path), DBC_NET_V5_HDRS_LEN bytes. Does NOT advance
 * p->tx_sf_seq: the caller increments it once after dbc_net_emit_trb_chain()
 * succeeds (matching dbc_net_v5_tx_flush_locked()) so an SG->copy fallback or
 * mapping/emit failure never skips a sequence number.
 */
static void dbc_net_fill_tx_hdr(struct xhci_dbc_net *p, u8 *dst, u32 l3_len,
				u8 flags, u16 csum_start, u16 csum_offset,
				u8 gso_type, u16 gso_size, u32 v5_body_crc)
{
	if (p->wire_mode != DBC_NET_WIRE_V5) {
		dbc_net_fill_wire_hdr(p, dst, l3_len);
		return;
	}
	dbc_net_v5_put_sub_hdr(dst + sizeof(struct dbc_net_v5_sf_hdr), l3_len,
			       flags, gso_type, gso_size, csum_start,
			       csum_offset);
	dbc_net_v5_put_sf_hdr(dst, 1, (u32)DBC_NET_V5_HDRS_LEN + l3_len,
			      p->tx_sf_seq, v5_body_crc, p->v5_crc_mode);
}

/*
 * v5 single-subframe TD (TSO or zero-copy SG): CRC32C of the superframe body
 * (the subframe header the TD will carry, then the L3 bytes straight from
 * the skb), computed once, before the skb is DMA-mapped or copied. HDR mode
 * covers the subframe header only (the one subframe has no pad); OFF none.
 */
static u32 dbc_net_v5_skb_body_crc(const struct sk_buff *skb, u32 l3_len,
				   u8 flags, u16 csum_start, u16 csum_offset,
				   u8 gso_type, u16 gso_size, u8 crc_mode)
{
	u8 sub[sizeof(struct dbc_net_v5_sub_hdr)];
	u32 crc;

	if (crc_mode == DBC_NET_V5_CRC_OFF)
		return 0;
	dbc_net_v5_put_sub_hdr(sub, l3_len, flags, gso_type, gso_size,
			       csum_start, csum_offset);
	crc = crc32c(~0U, sub, sizeof(sub));
	if (crc_mode == DBC_NET_V5_CRC_HDR)
		return crc;
	return skb_crc32c(skb, ETH_HLEN, (int)l3_len, crc);
}

/*
 * v5 TSO: map a GSO skb (checksum metadata already accepted as
 * F_NEEDS_CSUM) to subframe GSO fields. dbc_net_features_check() keeps every
 * other GSO type in software, so failure here is only a backstop.
 */
static int dbc_net_v5_gso_wire(const struct sk_buff *skb, u8 *flags,
			       u8 *gso_type, u16 *gso_size)
{
	const struct skb_shared_info *si = skb_shinfo(skb);
	unsigned int t = si->gso_type;

	if (!(*flags & DBC_NET_V5_F_NEEDS_CSUM) ||
	    (t & ~DBC_NET_V5_SKB_GSO_OK) ||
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
 * A v5 TSO skb the peer's dbc_net_v5_gso_ok() will accept: TCPv4, or TCPv6
 * with TCP right behind the fixed 40-byte header (no extension headers), and
 * an MSS of at least DBC_NET_V5_MIN_GSO_SIZE. Anything else is segmented by
 * the stack (dbc_net_features_check()), never sent as a superframe the peer
 * would drop whole. Same rule as host usb_dbc_net dbc_v5_gso_skb_ok().
 */
static bool dbc_net_v5_gso_skb_ok(const struct sk_buff *skb)
{
	const struct skb_shared_info *si = skb_shinfo(skb);

	if ((si->gso_type & ~DBC_NET_V5_SKB_GSO_OK) ||
	    !(si->gso_type & (SKB_GSO_TCPV4 | SKB_GSO_TCPV6)) ||
	    si->gso_size < DBC_NET_V5_MIN_GSO_SIZE)
		return false;
	return !(si->gso_type & SKB_GSO_TCPV6) ||
	       skb_transport_offset(skb) - skb_network_offset(skb) ==
	       (int)sizeof(struct ipv6hdr);
}

/*
 * Caller holds tx_lock. Close the open v5 superframe: finalize its header,
 * publish it as one TD and ring the doorbell. -EBUSY (ring full) leaves it
 * open; a TX completion's NAPI poll retries (dbc_net_v5_tx_flush()).
 */
static int dbc_net_v5_tx_flush_locked(struct xhci_dbc_net *p)
{
	struct dbc_net_tx_slot *slot = p->tx_open;
	struct xhci_ring *ring_out = p->dbc ? p->dbc->ring_out : NULL;
	u32 body_crc = 0;

	if (!slot)
		return 0;
	if (!ring_out || READ_ONCE(p->stopping) || !READ_ONCE(p->carrier_up))
		return -ENETDOWN;
	/* p0-integrity: no new TD behind a failed TD the xHC may still own */
	if (p->tx_err_held)
		return -EBUSY;

	/*
	 * CRC32C over the finished superframe, once, before the xHC owns it
	 * (p4a: coverage per v5_crc_mode; FULL = every body byte)
	 */
	if (p->v5_crc_mode == DBC_NET_V5_CRC_FULL)
		body_crc = crc32c(~0U, (u8 *)slot->coherent_buf +
				  sizeof(struct dbc_net_v5_sf_hdr),
				  p->tx_open_len -
				  sizeof(struct dbc_net_v5_sf_hdr));
	else if (p->v5_crc_mode == DBC_NET_V5_CRC_HDR &&
		 dbc_net_v5_hdr_crc(slot->coherent_buf, p->tx_open_len,
				    slot->nr_sub, &body_crc))
		return -EINVAL;	/* unreachable: this end built the superframe */
	dbc_net_v5_put_sf_hdr(slot->coherent_buf, slot->nr_sub, p->tx_open_len,
			      p->tx_sf_seq, body_crc, p->v5_crc_mode);
	slot->dma[0] = slot->coherent_dma;
	slot->len[0] = p->tx_open_len;
	slot->nr_maps = 1;
	if (dbc_net_emit_trb_chain(ring_out, slot)) {
		slot->nr_maps = 0;
		return -EBUSY;
	}

	slot->total_bytes = p->tx_open_len;
	slot->active = true;
	p->tx_open = NULL;
	p->tx_open_len = 0;
	p->tx_sf_seq++;
	p->tx_prod++;
	p->tx_inflight++;
	p->tx_superframes++;
	p->tx_subframes += slot->nr_sub;
	writel(DBC_DOOR_BELL_TARGET(BULK_OUT), &p->dbc->regs->doorbell);
	return 0;
}

/* Caller holds tx_lock: drop an open superframe (stop/teardown), BQL-symmetric */
static void dbc_net_v5_tx_discard_locked(struct xhci_dbc_net *p)
{
	struct dbc_net_tx_slot *slot = p->tx_open;

	if (!slot)
		return;
	if (slot->nr_pkts && p->ndev) {
		netdev_completed_queue(p->ndev, slot->nr_pkts,
				       slot->payload_bytes);
		u64_stats_update_begin(&p->syncp);
		p->tx_dropped += slot->nr_pkts;
		u64_stats_update_end(&p->syncp);
	}
	dbc_net_clear_tx_slot_meta(slot);
	p->tx_open = NULL;
	p->tx_open_len = 0;
}

/*
 * Caller holds tx_lock. Reserve room for one subframe of l3_len in the open
 * superframe, flushing a full one or opening tx_slots[tx_prod] first. Returns
 * where the subframe header goes (pad bytes before it already zeroed), or
 * NULL when no slot/ring space is free.
 */
static u8 *dbc_net_v5_tx_agg_reserve_locked(struct xhci_dbc_net *p, u32 l3_len)
{
	struct xhci_ring *ring_out = p->dbc->ring_out;
	struct dbc_net_tx_slot *slot = p->tx_open;
	u32 off;

	if (slot &&
	    (DBC_NET_V5_PAD(p->tx_open_len) + sizeof(struct dbc_net_v5_sub_hdr) +
	     l3_len > DBC_NET_V5_MAX_SF ||
	     slot->nr_sub >= DBC_NET_V5_MAX_SUBFRAMES)) {
		if (dbc_net_v5_tx_flush_locked(p))
			return NULL;
		slot = NULL;
	}

	if (!slot) {
		if (p->tx_inflight >= p->tx_count - 1U ||
		    dbc_net_num_trbs_free(ring_out) <= 2U)
			return NULL;
		slot = &p->tx_slots[p->tx_prod & (p->tx_count - 1U)];
		dbc_net_clear_tx_slot_meta(slot);
		p->tx_open = slot;
		p->tx_open_len = sizeof(struct dbc_net_v5_sf_hdr);
	}

	off = DBC_NET_V5_PAD(p->tx_open_len);
	memset((u8 *)slot->coherent_buf + p->tx_open_len, 0,
	       off - p->tx_open_len);
	return (u8 *)slot->coherent_buf + off;
}

/*
 * Caller holds tx_lock and copied l3_len bytes behind sub. bql: an skb
 * (BQL + tx_packets accounted on completion); XDP frames are counted in
 * xdp_xmit only, like the per-frame XDP path.
 */
static void dbc_net_v5_tx_agg_commit_locked(struct xhci_dbc_net *p, u8 *sub,
					    u32 l3_len, u8 flags,
					    u16 csum_start, u16 csum_offset,
					    bool bql)
{
	struct dbc_net_tx_slot *slot = p->tx_open;

	dbc_net_v5_put_sub_hdr(sub, l3_len, flags, 0, 0, csum_start,
			       csum_offset);
	p->tx_open_len = (u32)(sub - (u8 *)slot->coherent_buf) +
			 sizeof(struct dbc_net_v5_sub_hdr) + l3_len;
	slot->nr_sub++;
	if (bql) {
		slot->nr_pkts++;
		slot->payload_bytes += l3_len;
		netdev_sent_queue(p->ndev, l3_len);
	}
}

/*
 * v5 small-frame aggregation: copy the frame into the open superframe and
 * consume the skb. The superframe goes out as one TD when the stack ends the
 * burst (!xmit_more) or BQL/the stack stops the queue, when it is full (64
 * subframes / 64 KiB), or before any TD that must stay behind it (SG frame,
 * XDP batch). Anything else still open is flushed by the next NAPI poll: a
 * TX completion's, or the poll timer's (armed 20 us out here, never later
 * than its 1 ms idle backoff).
 */
static int dbc_net_v5_tx_agg_skb(struct xhci_dbc_net *p, struct sk_buff *skb,
				 u32 l3_len, u8 flags, u16 csum_start,
				 u16 csum_offset, bool xmit_more)
{
	struct xhci_ring *ring_out = p->dbc ? p->dbc->ring_out : NULL;
	struct dbc_net_tx_slot *slot;
	unsigned long irq_flags;
	u8 *sub;

	spin_lock_irqsave(&p->tx_lock, irq_flags);
	if (READ_ONCE(p->stopping) || !READ_ONCE(p->carrier_up) || !ring_out) {
		spin_unlock_irqrestore(&p->tx_lock, irq_flags);
		return -ENETDOWN;
	}

	sub = dbc_net_v5_tx_agg_reserve_locked(p, l3_len);
	if (!sub) {
		netif_stop_queue(p->ndev);
		p->ring_full_stops++;
		spin_unlock_irqrestore(&p->tx_lock, irq_flags);
		return -EBUSY;
	}
	slot = p->tx_open;
	if (skb_copy_bits(skb, ETH_HLEN, sub + sizeof(struct dbc_net_v5_sub_hdr),
			  l3_len)) {
		if (!slot->nr_sub) {
			dbc_net_clear_tx_slot_meta(slot);
			p->tx_open = NULL;
			p->tx_open_len = 0;
		}
		spin_unlock_irqrestore(&p->tx_lock, irq_flags);
		return -EFAULT;
	}
	dbc_net_v5_tx_agg_commit_locked(p, sub, l3_len, flags, csum_start,
					csum_offset, true);

	/*
	 * BQL (netdev_sent_queue() above) or the stack may have stopped the
	 * queue with xmit_more still set: no further xmit is coming, so close
	 * the superframe now instead of waiting for the poll timer.
	 */
	if ((!xmit_more ||
	     netif_xmit_stopped(netdev_get_tx_queue(p->ndev, 0)) ||
	     slot->nr_sub >= DBC_NET_V5_MAX_SUBFRAMES ||
	     p->tx_inflight >= p->tx_count - 4U) &&
	    dbc_net_v5_tx_flush_locked(p)) {
		/* Ring full: in-flight TDs complete, their NAPI poll flushes */
		netif_stop_queue(p->ndev);
		p->ring_full_stops++;
	}
	if (p->tx_inflight >= p->tx_count - 2U ||
	    dbc_net_num_trbs_free(ring_out) <= DBC_NET_MAX_SEG_PER_TD * 2U)
		netif_stop_queue(p->ndev);
	spin_unlock_irqrestore(&p->tx_lock, irq_flags);

	dev_consume_skb_any(skb);
	dbc_net_arm_timer(p, DBC_NET_POLL_MIN_US);
	return 0;
}

/* NAPI: flush an open superframe left by xmit_more or XDP_TX */
static void dbc_net_v5_tx_flush(struct xhci_dbc_net *p)
{
	unsigned long irq_flags;

	if (!READ_ONCE(p->tx_open))
		return;
	spin_lock_irqsave(&p->tx_lock, irq_flags);
	dbc_net_v5_tx_flush_locked(p);
	spin_unlock_irqrestore(&p->tx_lock, irq_flags);
}

/*
 * v5 only: keep TSO in hardware for TCP superframes that fit one 64 KiB TD;
 * everything else (other GSO types, oversize, a non-v5 latch) is segmented
 * by the stack. v3/v4 never enable TSO, so their skbs pass unchanged.
 */
static netdev_features_t dbc_net_features_check(struct sk_buff *skb,
						struct net_device *ndev,
						netdev_features_t features)
{
	struct xhci_dbc_net *p = netdev_priv(ndev);

	features = vlan_features_check(skb, features);
	if (skb_is_gso(skb) &&
	    (p->wire_mode != DBC_NET_WIRE_V5 ||
	     p->v5_crc_mode != DBC_NET_V5_CRC_FULL ||
	     !dbc_net_v5_gso_skb_ok(skb) ||
	     skb->len < ETH_HLEN || skb->len - ETH_HLEN > DBC_NET_V5_MAX_L3))
		features &= ~NETIF_F_GSO_MASK;
	return features;
}

/*
 * Caller holds tx_lock; skb->data is the TD's first byte (wire header
 * pushed) and slot->dma/len hold its maps. Plan a packet-aligned TD
 * (dbc_net_plan_td()) into slot->td_dma/td_len and copy its straddling
 * packets into the slot's coherent buffer. false: no plan fits (or a copy
 * failed), slot->td_nr is 0 and the caller copies the whole TD.
 */
static bool dbc_net_tx_align_td(struct xhci_dbc_net *p, struct sk_buff *skb,
				struct dbc_net_tx_slot *slot)
{
	unsigned int nb = 0, i;
	u64 pkts = 0;
	int nt;

	nt = dbc_net_plan_td(slot->dma, slot->len, slot->nr_maps,
			     slot->coherent_dma, DBC_NET_TX_STAGING_SIZE,
			     slot->td_dma, slot->td_len,
			     DBC_NET_MAX_TRBS_PER_TD - 1U, p->tx_bops,
			     ARRAY_SIZE(p->tx_bops), &nb);
	if (nt <= 0)
		goto fallback;
	for (i = 0; i < nb; i++) {
		const struct dbc_net_td_bounce *b = &p->tx_bops[i];

		if (skb_copy_bits(skb, (int)b->src_off,
				  (u8 *)slot->coherent_buf + b->dst_off,
				  (int)b->len))
			goto fallback;
		pkts += DIV_ROUND_UP(b->len, DBC_MAX_PACKET);
	}
	slot->td_nr = (u8)nt;
	p->tx_td_bounce_pkts += pkts;
	return true;

fallback:
	slot->td_nr = 0;
	p->tx_td_align_copies++;
	return false;
}

/*
 * Directions are local to the DbC controller, just like dbgtty:
 * OUT (EPID 2) reads TX data from memory for the host's IN pipe.
 * IN (EPID 3) writes RX data to memory from the host's OUT pipe.
 * See dbc_ep_dma_direction() in xhci-dbgcap.h.
 */
static int dbc_net_tx_enqueue_skb(struct xhci_dbc_net *p, struct sk_buff *skb,
				  bool xmit_more)
{
	struct xhci_ring *ring_out = p->dbc ? p->dbc->ring_out : NULL;
	struct device *dev = p->dbc ? p->dbc->dev : NULL;
	struct dbc_net_tx_slot *slot;
	size_t hdr_sz = dbc_net_wire_hdr_len(p);
	u8 v4_flags = 0;
	u16 csum_start = 0, csum_offset = 0;
	u8 gso_type = 0;
	u16 gso_size = 0;
	u32 v5_crc = 0;
	unsigned int worst_trbs;
	u32 mapped;
	bool use_copy;
	u32 l3_len;
	unsigned long irq_flags;
	int rc;

	/* Raw sockets can still submit ARP and other non-IP frames. */
	if (unlikely(!pskb_may_pull(skb, ETH_HLEN + 1) ||
		     !dbc_net_ip_frame(skb->data, skb->len)))
		return -EINVAL;

	l3_len = skb->len - ETH_HLEN;
	/* Only a v5 TSO skb (dbc_net_features_check) may exceed the MTU bound */
	if (unlikely(l3_len > (skb_is_gso(skb) ? DBC_NET_V5_MAX_L3 :
					       DBC_NET_MAX_MTU)))
		return -EMSGSIZE;

	/*
	 * p0-integrity: never defer an L4 checksum across DbC for a single packet,
	 * in v3, v4 or v5. v3/v4 advertise no NETIF_F_HW_CSUM or GSO feature;
	 * v5 advertises them for TSO only (dbc_net_fix_features()), so every
	 * non-GSO CHECKSUM_PARTIAL skb is finished here before any header
	 * mutation or DMA mapping: v4 headers and non-GSO v5 subframes always
	 * carry flags 0 (every RX parser rejects F_NEEDS_CSUM there).
	 * skb_csum_hwoffload_help() with no features resolves a csum_not_inet
	 * (SCTP CRC32c) skb with CRC32c, never an Internet checksum. A v5 TSO
	 * skb keeps its partial checksum as GSO metadata (the receiving stack
	 * finishes it per segment); the superframe CRC32C, verified before any
	 * delivery, is what protects its bytes across the wire.
	 */
	if (skb_is_gso(skb)) {
		int start_off = skb_checksum_start_offset(skb);

		/* p4a: only a FULL-CRC superframe may carry TSO */
		if (p->wire_mode != DBC_NET_WIRE_V5 ||
		    p->v5_crc_mode != DBC_NET_V5_CRC_FULL ||
		    skb->ip_summed != CHECKSUM_PARTIAL ||
		    start_off < (int)ETH_HLEN ||
		    start_off - (int)ETH_HLEN > (int)U16_MAX)
			return -EINVAL;
		v4_flags = DBC_NET_V5_F_NEEDS_CSUM;
		csum_start = (u16)(start_off - ETH_HLEN);
		csum_offset = skb->csum_offset;
	} else if (skb->ip_summed == CHECKSUM_PARTIAL &&
		   skb_csum_hwoffload_help(skb, 0)) {
		return -EINVAL;
	}

	if (p->wire_mode == DBC_NET_WIRE_V5) {
		if (skb_is_gso(skb)) {
			if (dbc_net_v5_gso_wire(skb, &v4_flags, &gso_type,
						&gso_size))
				return -EINVAL;
		} else if (l3_len + hdr_sz <= DBC_NET_TX_ZCOPY_THRESH) {
			/* Copy-path frames share one superframe TD */
			return dbc_net_v5_tx_agg_skb(p, skb, l3_len, v4_flags,
						     csum_start, csum_offset,
						     xmit_more);
		}
		/* Outside tx_lock: a 64 KiB TSO body costs a few us of CRC32C */
		v5_crc = dbc_net_v5_skb_body_crc(skb, l3_len, v4_flags,
						 csum_start, csum_offset,
						 gso_type, gso_size,
						 p->v5_crc_mode);
	} else if (unlikely(skb_is_gso(skb))) {
		return -EINVAL;
	}

	worst_trbs = (skb_shinfo(skb)->nr_frags + 2U) * 2U + 1U;

	spin_lock_irqsave(&p->tx_lock, irq_flags);

	if (READ_ONCE(p->stopping) || !READ_ONCE(p->carrier_up) ||
	    !ring_out || !dev) {
		spin_unlock_irqrestore(&p->tx_lock, irq_flags);
		return -ENETDOWN;
	}

	/* p0-integrity: no new TD behind a failed TD the xHC may still own */
	if (unlikely(p->tx_err_held)) {
		netif_stop_queue(p->ndev);
		spin_unlock_irqrestore(&p->tx_lock, irq_flags);
		return -EBUSY;
	}

	/* v5: an open superframe goes out ahead of this TD (frame order) */
	if (p->tx_open && dbc_net_v5_tx_flush_locked(p)) {
		netif_stop_queue(p->ndev);
		p->ring_full_stops++;
		spin_unlock_irqrestore(&p->tx_lock, irq_flags);
		return -EBUSY;
	}
	if (p->tx_inflight >= p->tx_count - 1U ||
	    dbc_net_num_trbs_free(ring_out) <= worst_trbs) {
		netif_stop_queue(p->ndev);
		p->ring_full_stops++;
		spin_unlock_irqrestore(&p->tx_lock, irq_flags);
		return -EBUSY;
	}

	slot = &p->tx_slots[p->tx_prod & (p->tx_count - 1U)];
	/*
	 * p0-integrity: a slot still owned by an in-flight TD (DMA mapped, TRBs
	 * not yet completed) is never reused; that would hand the controller
	 * a buffer whose bytes change under it. Unreachable while tx_inflight
	 * accounting holds; fail closed if it ever does not.
	 */
	if (unlikely(slot->active)) {
		netif_stop_queue(p->ndev);
		p->ring_full_stops++;
		spin_unlock_irqrestore(&p->tx_lock, irq_flags);
		net_warn_ratelimited("%s: TX slot %u still active at reuse (inflight=%u)\n",
				     p->ndev->name,
				     (unsigned int)(p->tx_prod & (p->tx_count - 1U)),
				     p->tx_inflight);
		return -EBUSY;
	}
	dbc_net_clear_tx_slot_meta(slot);

	/* Only pull synthetic L2 header after slot & ring space are verified */
	skb_pull(skb, ETH_HLEN);

	/* frag_list bytes are not covered by the head + frags[] SG maps */
	use_copy = l3_len + hdr_sz <= DBC_NET_TX_ZCOPY_THRESH ||
		   skb_shinfo(skb)->nr_frags + 1U > DBC_NET_MAX_SEG_PER_TD ||
		   skb_has_frag_list(skb) ||
		   skb_headroom(skb) < hdr_sz || skb_header_cloned(skb);

	if (!use_copy) {
		u8 *hdr_ptr = skb_push(skb, hdr_sz);
		u32 headlen = skb_headlen(skb);
		unsigned int sg_trbs = 0;
		bool sg_ok;
		u8 f;

		dbc_net_fill_tx_hdr(p, hdr_ptr, l3_len, v4_flags, csum_start,
				    csum_offset, gso_type, gso_size, v5_crc);
		slot->dma[0] = dma_map_single(dev, skb->data, headlen, DMA_TO_DEVICE);
		if (dma_mapping_error(dev, slot->dma[0])) {
			skb_pull(skb, hdr_sz);
			skb_push(skb, ETH_HLEN);
			dbc_net_clear_tx_slot_meta(slot);
			spin_unlock_irqrestore(&p->tx_lock, irq_flags);
			return -EIO;
		}
		slot->len[0] = headlen;
		slot->map_kind[0] = DBC_NET_MAP_SINGLE;
		slot->nr_maps = 1;

		for (f = 0; f < skb_shinfo(skb)->nr_frags; f++) {
			const skb_frag_t *frag = &skb_shinfo(skb)->frags[f];
			dma_addr_t fdma;

			fdma = skb_frag_dma_map(dev, frag, 0, skb_frag_size(frag),
						DMA_TO_DEVICE);
			if (dma_mapping_error(dev, fdma)) {
				dbc_net_unmap_tx_slot(p, slot);
				skb_pull(skb, hdr_sz);
				skb_push(skb, ETH_HLEN);
				dbc_net_clear_tx_slot_meta(slot);
				spin_unlock_irqrestore(&p->tx_lock, irq_flags);
				return -EIO;
			}
			slot->dma[slot->nr_maps] = fdma;
			slot->len[slot->nr_maps] = skb_frag_size(frag);
			slot->map_kind[slot->nr_maps] = DBC_NET_MAP_PAGE;
			slot->nr_maps++;
		}

		/*
		 * xHCI 1.1 4.11.7.1: a multi-TRB TD may only cross a Link TRB on a
		 * MaxPacket boundary. Rather than align fragments, copy into the
		 * 64 KiB-aligned coherent buffer (always one TRB) when the SG TD
		 * would not fit before the Link TRB.
		 */
		/*
		 * p0-integrity: the TD must carry exactly the bytes the wire header
		 * announces. A shortfall would put a truncated record on the wire
		 * that the host could only splice or drop; copy instead.
		 */
		mapped = 0;
		for (f = 0; f < slot->nr_maps; f++) {
			sg_trbs += dbc_net_count_64k_trbs(slot->dma[f], slot->len[f]);
			mapped += slot->len[f];
		}
		sg_ok = likely(mapped == hdr_sz + l3_len);
		/*
		 * p4a: lay the TD out so no USB packet spans a TRB
		 * boundary (dbc_net_plan_td()); a plan that does not fit the
		 * slot copies the whole TD instead (tx_td_align_copies).
		 */
		if (sg_ok && READ_ONCE(dbc_net_tx_td_align)) {
			sg_ok = dbc_net_tx_align_td(p, skb, slot);
			if (sg_ok)
				sg_trbs = slot->td_nr;
		} else if (sg_ok && dbc_net_td_unaligned_ends(slot->dma, slot->len,
							      slot->nr_maps)) {
			p->tx_td_unaligned++;
		}
		if (!sg_ok ||
		    (sg_trbs > 1U && sg_trbs > dbc_net_trbs_before_link(ring_out))) {
			dbc_net_unmap_tx_slot(p, slot);
			slot->td_nr = 0;
			skb_pull(skb, hdr_sz);
			use_copy = true;
		}
	}

	if (use_copy) {
		dbc_net_fill_tx_hdr(p, slot->coherent_buf, l3_len, v4_flags,
				    csum_start, csum_offset, gso_type, gso_size,
				    v5_crc);
		if (skb_copy_bits(skb, 0, (u8 *)slot->coherent_buf + hdr_sz, l3_len)) {
			skb_push(skb, ETH_HLEN);
			dbc_net_clear_tx_slot_meta(slot);
			spin_unlock_irqrestore(&p->tx_lock, irq_flags);
			return -EFAULT;
		}
		slot->dma[0] = slot->coherent_dma;
		slot->len[0] = (u32)(hdr_sz + l3_len);
		slot->nr_maps = 1;
	}

	rc = dbc_net_emit_trb_chain(ring_out, slot);
	if (rc) {
		bool was_sg = (slot->dma[0] != slot->coherent_dma);

		dbc_net_unmap_tx_slot(p, slot);
		if (was_sg)
			skb_pull(skb, hdr_sz);
		skb_push(skb, ETH_HLEN);
		dbc_net_clear_tx_slot_meta(slot);
		netif_stop_queue(p->ndev);
		p->ring_full_stops++;
		spin_unlock_irqrestore(&p->tx_lock, irq_flags);
		return -EBUSY;
	}

	/* Publish ownership ONLY after hardware TRBs succeeded */
	slot->skb = skb;
	slot->payload_bytes = l3_len;
	slot->total_bytes = (u32)(hdr_sz + l3_len);
	slot->active = true;
	p->tx_prod++;
	p->tx_inflight++;
	netdev_sent_queue(p->ndev, l3_len);
	if (p->wire_mode == DBC_NET_WIRE_V5) {
		p->tx_sf_seq++;
		p->tx_superframes++;
		p->tx_subframes++;
	}

	if (p->tx_inflight >= p->tx_count - 2U ||
	    dbc_net_num_trbs_free(ring_out) <= DBC_NET_MAX_SEG_PER_TD * 2U)
		netif_stop_queue(p->ndev);

	if (!xmit_more || netif_queue_stopped(p->ndev) ||
	    p->tx_inflight >= p->tx_count - 4U)
		writel(DBC_DOOR_BELL_TARGET(BULK_OUT), &p->dbc->regs->doorbell);

	spin_unlock_irqrestore(&p->tx_lock, irq_flags);
	dbc_net_arm_timer(p, DBC_NET_POLL_MIN_US);
	return 0;
}

static netdev_tx_t dbc_net_start_xmit(struct sk_buff *skb,
				      struct net_device *ndev)
{
	struct xhci_dbc_net *p = netdev_priv(ndev);
	int rc;

	rc = dbc_net_tx_enqueue_skb(p, skb, netdev_xmit_more());
	if (rc == -EBUSY)
		return NETDEV_TX_BUSY;
	if (rc < 0) {
		dev_kfree_skb_any(skb);
		u64_stats_update_begin(&p->syncp);
		p->tx_dropped++;
		u64_stats_update_end(&p->syncp);
		return NETDEV_TX_OK;
	}

	return NETDEV_TX_OK;
}

static int dbc_net_xdp_xmit_one(struct xhci_dbc_net *p, struct xdp_frame *xdpf)
{
	struct xhci_ring *ring_out = p->dbc ? p->dbc->ring_out : NULL;
	struct dbc_net_tx_slot *slot;
	size_t hdr_sz = dbc_net_wire_hdr_len(p);
	u32 l3_len;

	if (unlikely(xdp_frame_has_frags(xdpf)))
		return -EOPNOTSUPP;
	if (unlikely(!dbc_net_ip_frame(xdpf->data, xdpf->len)))
		return -EINVAL;

	l3_len = xdpf->len - ETH_HLEN;
	if (unlikely(l3_len > READ_ONCE(p->ndev->mtu)))
		return -EMSGSIZE;

	/*
	 * v5: XDP frames are copied anyway, so they join the open superframe
	 * (closed at the end of each ndo_xdp_xmit batch / of our NAPI poll for
	 * XDP_TX) and the frame is returned at once, not on TD completion.
	 */
	if (p->wire_mode == DBC_NET_WIRE_V5) {
		u8 *sub;

		if (!ring_out)
			return -EBUSY;
		sub = dbc_net_v5_tx_agg_reserve_locked(p, l3_len);
		if (!sub)
			return -EBUSY;
		memcpy(sub + sizeof(struct dbc_net_v5_sub_hdr),
		       (const u8 *)xdpf->data + ETH_HLEN, l3_len);
		dbc_net_v5_tx_agg_commit_locked(p, sub, l3_len, 0, 0, 0, false);
		p->xdp_xmit++;
		xdp_return_frame(xdpf);
		return 0;
	}

	if (p->tx_inflight >= p->tx_count - 1U || p->tx_err_held ||
	    !ring_out || dbc_net_num_trbs_free(ring_out) <= 2U)
		return -EBUSY;

	slot = &p->tx_slots[p->tx_prod & (p->tx_count - 1U)];
	/* p0-integrity: never reuse a slot an in-flight TD still owns */
	if (unlikely(slot->active))
		return -EBUSY;
	dbc_net_clear_tx_slot_meta(slot);
	dbc_net_fill_wire_hdr(p, slot->coherent_buf, l3_len);
	memcpy((u8 *)slot->coherent_buf + hdr_sz,
	       (const u8 *)xdpf->data + ETH_HLEN, l3_len);

	slot->dma[0] = slot->coherent_dma;
	slot->len[0] = (u32)(hdr_sz + l3_len);
	slot->nr_maps = 1;

	if (dbc_net_emit_trb_chain(ring_out, slot)) {
		dbc_net_clear_tx_slot_meta(slot);
		return -EBUSY;
	}

	slot->xdpf = xdpf;
	slot->is_xdp = true;
	slot->payload_bytes = l3_len;
	slot->total_bytes = (u32)(hdr_sz + l3_len);
	slot->active = true;
	p->tx_prod++;
	p->tx_inflight++;
	p->xdp_xmit++;
	return 0;
}

static int dbc_net_xdp_xmit(struct net_device *ndev, int n,
			    struct xdp_frame **frames, u32 flags)
{
	struct xhci_dbc_net *p = netdev_priv(ndev);
	unsigned long irq_flags;
	int nxmit = 0;
	int i;

	if (unlikely(flags & ~XDP_XMIT_FLAGS_MASK))
		return -EINVAL;

	if (unlikely(READ_ONCE(p->stopping) || !READ_ONCE(p->carrier_up))) {
		spin_lock_irqsave(&p->tx_lock, irq_flags);
		p->xdp_xmit_err += n;
		spin_unlock_irqrestore(&p->tx_lock, irq_flags);
		return -ENETDOWN;
	}

	spin_lock_irqsave(&p->tx_lock, irq_flags);
	if (!READ_ONCE(p->stopping) && READ_ONCE(p->carrier_up)) {
		for (i = 0; i < n; i++) {
			if (dbc_net_xdp_xmit_one(p, frames[i]))
				break;
			nxmit++;
		}
		/*
		 * A full DEVMAP batch can arrive without a final flush: ring for
		 * every non-empty batch, and (v5) close the superframe it filled.
		 */
		if (nxmit > 0) {
			dbc_net_v5_tx_flush_locked(p);
			writel(DBC_DOOR_BELL_TARGET(BULK_OUT),
			       &p->dbc->regs->doorbell);
		}
	}
	p->xdp_xmit_err += n - nxmit;
	spin_unlock_irqrestore(&p->tx_lock, irq_flags);

	if (nxmit > 0)
		dbc_net_arm_timer(p, DBC_NET_POLL_MIN_US);

	return nxmit;
}

static int dbc_net_setup_xdp(struct xhci_dbc_net *p, struct netdev_bpf *bpf)
{
	struct bpf_prog *old_prog;

	if (bpf->prog && READ_ONCE(p->ndev->mtu) > p->rx_chunk_size)
		return -EMSGSIZE;
	if (bpf->prog && bpf->prog->aux->xdp_has_frags)
		return -EOPNOTSUPP;

	old_prog = rcu_replace_pointer(p->xdp_prog, bpf->prog,
				       lockdep_rtnl_is_held());
	if (old_prog)
		bpf_prog_put(old_prog);

	return 0;
}

static int dbc_net_ndo_bpf(struct net_device *ndev, struct netdev_bpf *bpf)
{
	struct xhci_dbc_net *p = netdev_priv(ndev);

	switch (bpf->command) {
	case XDP_SETUP_PROG:
		return dbc_net_setup_xdp(p, bpf);
	default:
		return -EINVAL;
	}
}

static int dbc_net_post_rx_slot(struct xhci_dbc_net *p,
				struct dbc_net_rx_slot *slot)
{
	struct xhci_ring *ring_in = p->dbc ? p->dbc->ring_in : NULL;
	struct page *page;
	dma_addr_t dma;
	u32 buf_len = p->rx_chunk_size;
	u32 max_seg;
	u32 trb_len;
	u32 cycle;
	u32 ctrl;
	union xhci_trb *trb;

	if (!ring_in || dbc_net_num_trbs_free(ring_in) <= 2U)
		return -EBUSY;

	page = page_pool_dev_alloc_pages(p->rx_pool);
	if (!page)
		return -ENOMEM;

	dma = page_pool_get_dma_addr(page) + DBC_NET_RX_HEADROOM;
	max_seg = TRB_MAX_BUFF_SIZE - (u32)(dma & (TRB_MAX_BUFF_SIZE - 1U));
	trb_len = min_t(u32, buf_len, max_seg);
	/* Keep RX TRB length a 1024-byte multiple when possible */
	if (trb_len >= 1024U)
		trb_len &= ~1023U;

	cycle = ring_in->cycle_state;
	trb = ring_in->enqueue;
	ctrl = TRB_TYPE(TRB_NORMAL) | TRB_IOC | TRB_ISP;
	if (cycle)
		ctrl |= TRB_CYCLE;

	slot->page = page;
	slot->dma = dma;
	slot->trb = trb;
	slot->seg = ring_in->enq_seg;
	slot->buf_len = trb_len;
	slot->queued = true;
	slot->stalled_spurious = false;

	trb->generic.field[0] = cpu_to_le32(lower_32_bits(dma));
	trb->generic.field[1] = cpu_to_le32(upper_32_bits(dma));
	trb->generic.field[2] = cpu_to_le32(TRB_LEN(trb_len));
	dma_wmb();
	trb->generic.field[3] = cpu_to_le32(ctrl);

	dbc_net_inc_enq(ring_in, false);
	return 0;
}

/*
 * Boylenet6 opt-in RX doorbell batching: return true when pending posted RX
 * slots should be announced via DBC_DOOR_BELL_TARGET(BULK_IN). batch == 0
 * preserves exact boylenet5 behavior (ring whenever pending > 0); anti-
 * starvation always rings when queued slots known to the xHC drop to
 * rx_count / 2 or below.
 */
static inline bool dbc_net_should_ring_rx_db(u16 pending, u16 inflight_queued,
					     u16 rx_count, unsigned int batch)
{
	if (!pending)
		return false;
	if (batch == 0 || pending >= batch)
		return true;
	if (inflight_queued <= pending ||
	    (u16)(inflight_queued - pending) <= rx_count / 2U)
		return true;
	return false;
}

static void dbc_net_refill_rx(struct xhci_dbc_net *p)
{
	u16 mask = p->rx_count - 1U;
	u16 posted = 0;
	u16 inflight_queued;
	u16 batch;

	if (READ_ONCE(p->stopping) || !READ_ONCE(p->carrier_up))
		return;

	while ((u16)(p->rx_prod - p->rx_cons) < p->rx_count - 1U) {
		struct dbc_net_rx_slot *slot = &p->rx_slots[p->rx_prod & mask];

		if (slot->queued)
			break;
		if (dbc_net_post_rx_slot(p, slot))
			break;
		p->rx_prod++;
		posted++;
	}

	inflight_queued = (u16)(p->rx_prod - p->rx_cons);
	if (posted)
		p->rx_db_pending = (u16)min_t(u32,
					      (u32)p->rx_db_pending + posted,
					      inflight_queued);

	batch = min_t(u16, READ_ONCE(p->rx_db_batch), DBC_NET_RX_DB_BATCH_MAX);
	if (p->rx_db_pending &&
	    dbc_net_should_ring_rx_db(p->rx_db_pending, inflight_queued,
				      p->rx_count, batch) &&
	    p->dbc && p->dbc->regs && !READ_ONCE(p->stopping)) {
		writel(DBC_DOOR_BELL_TARGET(BULK_IN), &p->dbc->regs->doorbell);
		p->rx_db_pending = 0;
	}
}

static bool dbc_net_tx_slot_matches(const struct dbc_net_tx_slot *slot,
				    dma_addr_t trb_dma, bool terminal_only)
{
	u8 k;

	if (slot->last_dma == trb_dma)
		return true;
	if (terminal_only)
		return false;
	for (k = 0; k < slot->nr_trbs; k++) {
		if (dbc_net_trb_dma(slot->segs[k], slot->trbs[k]) == trb_dma)
			return true;
	}
	return false;
}

/*
 * Programmed TRB_LEN of the slot TRB at trb_dma. A STALL is spurious (host
 * ClearFeature(ENDPOINT_HALT), nothing moved) when the endpoint stopped on
 * that TRB with its whole length remaining; compare per TRB, not per slot,
 * so a stall on a ZLP or a later chained TRB is not taken as a real error.
 */
static bool dbc_net_tx_slot_trb_len(const struct dbc_net_tx_slot *slot,
				    dma_addr_t trb_dma, u32 *len)
{
	u8 k;

	for (k = 0; k < slot->nr_trbs; k++) {
		if (dbc_net_trb_dma(slot->segs[k], slot->trbs[k]) == trb_dma) {
			*len = TRB_LEN(le32_to_cpu(slot->trbs[k]->generic.field[2]));
			return true;
		}
	}
	return false;
}

/*
 * Verify hardware's endpoint dequeue pointer lies strictly past last_trb and
 * at/before ring->enqueue. Prevents premature DMA unmap on multi-TRB TDs when
 * an unrecognized completion occurs while HW still points inside the same TD.
 */
static bool dbc_net_hw_deq_past_trb(struct xhci_ring *ring,
				    struct xhci_segment *start_seg,
				    union xhci_trb *last_trb,
				    dma_addr_t hw_deq)
{
	struct xhci_segment *seg = start_seg;
	union xhci_trb *cur = last_trb;
	unsigned int steps;

	if (!ring || !start_seg || !last_trb || !hw_deq)
		return false;

	steps = ring->num_segs * TRBS_PER_SEGMENT + 2U;

	if (cur == &seg->trbs[TRBS_PER_SEGMENT - 1U]) {
		seg = seg->next;
		cur = seg->trbs;
	} else {
		cur++;
	}

	while (steps > 0 && TRB_TYPE_LINK_LE32(cur->link.control)) {
		steps--;
		seg = seg->next;
		cur = seg->trbs;
	}

	while (steps > 0) {
		steps--;
		if (dbc_net_trb_dma(seg, cur) == hw_deq)
			return true;
		if (cur == ring->enqueue && seg == ring->enq_seg)
			break;
		if (cur == &seg->trbs[TRBS_PER_SEGMENT - 1U]) {
			seg = seg->next;
			cur = seg->trbs;
		} else {
			cur++;
		}
		while (steps > 0 && TRB_TYPE_LINK_LE32(cur->link.control)) {
			steps--;
			seg = seg->next;
			cur = seg->trbs;
		}
	}

	return false;
}

static void dbc_net_retire_tx_slot(struct xhci_dbc_net *p,
				   struct dbc_net_tx_slot *slot,
				   int budget, bool error,
				   unsigned int *done_pkts,
				   unsigned int *done_bytes)
{
	struct xhci_ring *ring_out = p->dbc->ring_out;
	u8 nr_trbs = slot->nr_trbs;
	u8 i;

	for (i = 0; i < nr_trbs; i++)
		dbc_net_inc_deq(ring_out);

	dbc_net_unmap_tx_slot(p, slot);

	if (slot->is_xdp && slot->xdpf) {
		xdp_return_frame(slot->xdpf);
	} else if (slot->skb) {
		(*done_pkts)++;
		(*done_bytes) += slot->payload_bytes;
		if (error) {
			/* an err_held TD was counted when its error event came */
			if (!slot->err_held) {
				u64_stats_update_begin(&p->syncp);
				p->tx_errors++;
				u64_stats_update_end(&p->syncp);
			}
			if (budget == 0)
				dev_kfree_skb_irq(slot->skb);
			else
				dev_kfree_skb_any(slot->skb);
		} else {
			napi_consume_skb(slot->skb, budget);
		}
	} else if (slot->nr_pkts) {
		/* v5 aggregated superframe: its skbs were consumed at enqueue */
		(*done_pkts) += slot->nr_pkts;
		(*done_bytes) += slot->payload_bytes;
		if (error) {
			u64_stats_update_begin(&p->syncp);
			p->tx_errors++;
			u64_stats_update_end(&p->syncp);
		}
	}

	if (slot->err_held && p->tx_err_held)
		p->tx_err_held--;
	dbc_net_clear_tx_slot_meta(slot);
	/* trbs[]/segs[] stay valid until reuse: duplicate-completion history */
	slot->retired_nr_trbs = nr_trbs;
	p->tx_cons++;
	p->tx_inflight--;
}

/*
 * Classify a TX completion that names no in-flight TD's terminal TRB.
 *
 * Lab capture (target sl1 at 3.1 Gbps, host sl0 at 100 Mbps, comp=1): every
 * in-flight TD still retired in order (tx_errors=0, no out-of-order, no halt),
 * so these are surplus controller completions, never lost ones. Only
 * sustained multi-TD TCP bursts produced them; single-TD ping traffic of
 * every size (ZLP multiples included) produced none.
 *
 *  INTERMEDIATE - a non-terminal TRB of the head in-flight TD (chained
 *                 SG/frag TRB, or the data TRB ahead of a ZLP TD), or of a
 *                 later TD when every TD ahead of it already hit spurious
 *                 stall recovery; its IOC event follows.
 *  STALE        - a TRB of one of the last DBC_NET_TX_HIST_SLOTS retired TDs
 *                 (duplicate completion after the slot was given back).
 *  UNKNOWN      - anything else, including a non-terminal TRB of a TD queued
 *                 behind an uncompleted TD: the xHC runs TDs in order, so
 *                 that is an ordering anomaly and must stay visible.
 *
 * Read-only: never retires, unmaps or reorders a slot. Caller holds tx_lock.
 */
static enum dbc_net_tx_evt_class
dbc_net_classify_unmatched_tx(const struct xhci_dbc_net *p, dma_addr_t trb_dma)
{
	u16 mask = p->tx_count - 1U;
	u16 idle = p->tx_count - p->tx_inflight;
	bool pending_ahead = false;
	u16 scan;
	u8 k;

	for (scan = 0; scan < p->tx_inflight; scan++) {
		const struct dbc_net_tx_slot *slot =
			&p->tx_slots[(u16)(p->tx_cons + scan) & mask];

		if (!slot->active)
			break;
		if (dbc_net_tx_slot_matches(slot, trb_dma, false))
			return pending_ahead ? DBC_NET_TX_EVT_UNKNOWN :
					       DBC_NET_TX_EVT_INTERMEDIATE;
		if (!slot->stalled_spurious)
			pending_ahead = true;
	}

	for (scan = 1; scan <= DBC_NET_TX_HIST_SLOTS && scan <= idle; scan++) {
		const struct dbc_net_tx_slot *slot =
			&p->tx_slots[(u16)(p->tx_cons - scan) & mask];

		if (slot->active || !slot->retired_nr_trbs)
			break;
		for (k = 0; k < slot->retired_nr_trbs; k++) {
			if (dbc_net_trb_dma(slot->segs[k], slot->trbs[k]) == trb_dma)
				return DBC_NET_TX_EVT_STALE;
		}
	}

	return DBC_NET_TX_EVT_UNKNOWN;
}

/*
 * Returns true if the event was handled or ignored cleanly, or false when a
 * zero-budget netpoll caller encounters an XDP TX slot and must defer it to
 * regular softirq NAPI poll (avoiding xdp_return_frame() in netpoll context).
 */
static bool dbc_net_complete_tx_event(struct xhci_dbc_net *p, dma_addr_t trb_dma,
				      u32 comp_code, u32 remain_len, int budget)
{
	struct xhci_dbc *dbc = p->dbc;
	struct xhci_ring *ring_out = dbc->ring_out;
	struct dbc_ep *dep = &dbc->eps[BULK_OUT];
	struct xhci_ep_ctx *ep_ctx = dbc_bulkout_ctx(dbc);
	u16 mask = p->tx_count - 1U;
	u16 scan;
	u16 match_pos = 0;
	bool terminal_only;
	bool found = false;
	bool xfer_err = false;
	unsigned int done_pkts = 0;
	unsigned int done_bytes = 0;
	unsigned int held_pkts = 0;
	unsigned int held_bytes = 0;
	unsigned long irq_flags;

	terminal_only = (comp_code == COMP_SUCCESS ||
			 comp_code == COMP_SHORT_PACKET);

	spin_lock_irqsave(&p->tx_lock, irq_flags);

	/* 1. Locate matching outstanding TD BEFORE retiring or unmapping anything */
	for (scan = 0; scan < p->tx_inflight; scan++) {
		u16 idx = (p->tx_cons + scan) & mask;
		struct dbc_net_tx_slot *slot = &p->tx_slots[idx];

		if (!slot->active)
			break;
		if (dbc_net_tx_slot_matches(slot, trb_dma, terminal_only)) {
			match_pos = scan;
			found = true;
			break;
		}
	}

	if (!found) {
		enum dbc_net_tx_evt_class cls = terminal_only ?
			dbc_net_classify_unmatched_tx(p, trb_dma) :
			DBC_NET_TX_EVT_UNKNOWN;

		/* p0-integrity: a short TX transfer is never swallowed silently */
		if (comp_code == COMP_SHORT_PACKET && remain_len > 0) {
			p->tx_evt_short_residual++;
			net_warn_ratelimited("%s: short TX completion residual=%u on non-terminal trb=%llx\n",
					     p->ndev->name, remain_len,
					     (unsigned long long)trb_dma);
		}

		if (cls == DBC_NET_TX_EVT_INTERMEDIATE) {
			p->tx_evt_intermediate++;
			netdev_dbg(p->ndev, "intermediate TX completion trb=%llx comp=%u\n",
				   (unsigned long long)trb_dma, comp_code);
		} else if (cls == DBC_NET_TX_EVT_STALE) {
			p->tx_evt_stale++;
			netdev_dbg(p->ndev, "stale TX completion trb=%llx comp=%u\n",
				   (unsigned long long)trb_dma, comp_code);
		} else {
			p->tx_evt_unmatched++;
			net_warn_ratelimited("%s: unmatched TX event trb=%llx comp=%u inflight=%u\n",
					     p->ndev->name,
					     (unsigned long long)trb_dma,
					     comp_code, p->tx_inflight);
		}
		spin_unlock_irqrestore(&p->tx_lock, irq_flags);
		return true;
	}

	/*
	 * Verify every earlier pending slot in [0..match_pos-1] already hit
	 * spurious stall recovery, or failed and is err_held (the xHC runs TDs
	 * in order, so this completion proves it left that TD); never
	 * prematurely retire uncompleted TDs.
	 */
	for (scan = 0; scan < match_pos; scan++) {
		struct dbc_net_tx_slot *prior =
			&p->tx_slots[(p->tx_cons + scan) & mask];

		if (!prior->stalled_spurious && !prior->err_held) {
			u64_stats_update_begin(&p->syncp);
			p->tx_errors++;
			u64_stats_update_end(&p->syncp);
			net_warn_ratelimited("%s: out-of-order TX event trb=%llx comp=%u ahead of active slot\n",
					     p->ndev->name,
					     (unsigned long long)trb_dma,
					     comp_code);
			spin_unlock_irqrestore(&p->tx_lock, irq_flags);
			return true;
		}
	}

	/* Zero-budget poll must not retire XDP frames into page_pool/xdp_return_frame */
	if (budget == 0) {
		for (scan = 0; scan <= match_pos; scan++) {
			struct dbc_net_tx_slot *s =
				&p->tx_slots[(p->tx_cons + scan) & mask];
			if (s->is_xdp) {
				spin_unlock_irqrestore(&p->tx_lock, irq_flags);
				return false;
			}
		}
	}

	/* 2. Validate completion status & handle STALL / ClearFeature(HALT) */
	switch (comp_code) {
	case COMP_SUCCESS:
	case COMP_SHORT_PACKET:
		/*
		 * p0-integrity: the event names the TD's terminal TRB, so the xHC is
		 * done with every TRB of it, but a non-zero residual means fewer
		 * bytes left than the wire header announced. The host drops that
		 * truncated record (usb_dbc_rx_v4_xfer); count it and fail the
		 * TD here instead of reporting a sent packet. SUCCESS with a
		 * residual is the known XHCI_TRUST_TX_LENGTH controller quirk:
		 * counted and logged, still retired as sent.
		 */
		if (unlikely(remain_len > 0)) {
			p->tx_evt_short_residual++;
			net_warn_ratelimited("%s: TX completion comp=%u residual=%u trb=%llx len=%u\n",
					     p->ndev->name, comp_code, remain_len,
					     (unsigned long long)trb_dma,
					     p->tx_slots[(p->tx_cons + match_pos) & mask].total_bytes);
			if (comp_code == COMP_SHORT_PACKET)
				xfer_err = true;
		}
		/*
		 * The terminal TRB of a held TD completed: the xHC executed past
		 * it, so its buffers are free. Retire it as the error it was.
		 */
		if (p->tx_slots[(p->tx_cons + match_pos) & mask].err_held)
			xfer_err = true;
		break;
	case COMP_TRB_ERROR:
	case COMP_USB_TRANSACTION_ERROR:
	case COMP_BABBLE_DETECTED_ERROR:
		/*
		 * p0-integrity: these stop the endpoint on the failing TRB, which may
		 * be internal to the TD, and nothing proves the xHC is off it:
		 * it can resume there after the halt clears, or run TRBs it has
		 * already cached. So the TD is NOT retired here. Its TRBs become
		 * no-ops (the terminal one keeps IOC, so executing past the TD
		 * posts the completion that retires it), the slot keeps its DMA
		 * maps and skb/xdpf (err_held), the queue stops and no new TD is
		 * queued, and the DbC halt handling is kicked. The slot is
		 * reclaimed exactly once: by that terminal completion, by a
		 * later TD's completion (in-order proof), or by
		 * dbc_net_drain_slots_locked() once the endpoint is quiesced.
		 */
		{
			struct dbc_net_tx_slot *mslot =
				&p->tx_slots[(p->tx_cons + match_pos) & mask];

			if (mslot->err_held) {
				/* repeat error on a TD already held: counted once */
				spin_unlock_irqrestore(&p->tx_lock, irq_flags);
				return true;
			}
			for (scan = 0; scan < mslot->nr_trbs; scan++)
				dbc_net_trb_to_noop(mslot->trbs[scan]);
			if (mslot->nr_trbs)
				mslot->trbs[mslot->nr_trbs - 1U]->generic.field[3] |=
					cpu_to_le32(TRB_IOC);
			mslot->err_held = true;
			p->tx_err_held++;
			u64_stats_update_begin(&p->syncp);
			p->tx_errors++;
			u64_stats_update_end(&p->syncp);
			net_warn_ratelimited("%s: TX completion comp=%u trb=%llx: TD held until the endpoint moves past it\n",
					     p->ndev->name, comp_code,
					     (unsigned long long)trb_dma);
		}
		dep->halted = 1;
		netif_stop_queue(p->ndev);
		mod_delayed_work(system_percpu_wq, &dbc->event_work, 0);
		spin_unlock_irqrestore(&p->tx_lock, irq_flags);
		return true;
	case COMP_STALL_ERROR:
		dep->halted = 1;
		{
			struct dbc_net_tx_slot *mslot =
				&p->tx_slots[(p->tx_cons + match_pos) & mask];
			u32 stalled_len = 0;

			/*
			 * p0-integrity: a held TD's TRBs are already no-ops with
			 * zero length, so the spurious-stall length proof below
			 * can never match it. A stall on that TD does not prove
			 * the xHC left it either: keep its DMA maps and skb/xdpf,
			 * keep the queue stopped and leave reclamation to the
			 * paths listed under COMP_USB_TRANSACTION_ERROR.
			 */
			if (mslot->err_held) {
				netif_stop_queue(p->ndev);
				mod_delayed_work(system_percpu_wq, &dbc->event_work, 0);
				spin_unlock_irqrestore(&p->tx_lock, irq_flags);
				return true;
			}
			if (ep_ctx &&
			    (le64_to_cpu(ep_ctx->deq) & ~TRB_CYCLE) == trb_dma &&
			    dbc_net_tx_slot_trb_len(mslot, trb_dma, &stalled_len) &&
			    remain_len == stalled_len) {
				mslot->stalled_spurious = true;
				spin_unlock_irqrestore(&p->tx_lock, irq_flags);
				return true;
			}
			for (scan = 0; scan < mslot->nr_trbs; scan++)
				dbc_net_trb_to_noop(mslot->trbs[scan]);
		}
		xfer_err = true;
		break;
	default:
		{
			struct dbc_net_tx_slot *mslot =
				&p->tx_slots[(p->tx_cons + match_pos) & mask];
			dma_addr_t hw_deq = ep_ctx ?
				(dma_addr_t)(le64_to_cpu(ep_ctx->deq) & ~TRB_CYCLE) : 0;

			u64_stats_update_begin(&p->syncp);
			p->tx_errors++;
			u64_stats_update_end(&p->syncp);
			net_warn_ratelimited("%s: unrecognized TX completion code %u at trb=%llx hw_deq=%llx\n",
					     p->ndev->name, comp_code,
					     (unsigned long long)trb_dma,
					     (unsigned long long)hw_deq);

			/*
			 * Only retire if hardware dequeue pointer is proven
			 * strictly past the entire multi-TRB TD; otherwise hold
			 * DMA ownership and trigger DbC recovery polling.
			 */
			if (!mslot->nr_trbs ||
			    !dbc_net_hw_deq_past_trb(ring_out,
						     mslot->segs[mslot->nr_trbs - 1U],
						     mslot->trbs[mslot->nr_trbs - 1U],
						     hw_deq)) {
				dep->halted = 1;
				mod_delayed_work(system_percpu_wq, &dbc->event_work, 0);
				spin_unlock_irqrestore(&p->tx_lock, irq_flags);
				return true;
			}
			xfer_err = true;
		}
		break;
	}

	/* 3. Retire matched TD (and any prior stalled_spurious slots) */
	for (scan = 0; scan <= match_pos; scan++) {
		struct dbc_net_tx_slot *slot = &p->tx_slots[p->tx_cons & mask];
		bool slot_err = (scan == match_pos) ? xfer_err : slot->err_held;

		if (!slot->active)
			break;
		if (slot->err_held && !slot->is_xdp && slot->skb) {
			held_pkts++;
			held_bytes += slot->payload_bytes;
		}
		dbc_net_retire_tx_slot(p, slot, budget, slot_err,
				       &done_pkts, &done_bytes);
	}

	if (done_pkts > 0) {
		netdev_completed_queue(p->ndev, done_pkts, done_bytes);
		if (!xfer_err && done_pkts > held_pkts) {
			u64_stats_update_begin(&p->syncp);
			p->tx_packets += done_pkts - held_pkts;
			p->tx_bytes += done_bytes - held_bytes;
			u64_stats_update_end(&p->syncp);
		}
	}

	if (!READ_ONCE(p->stopping) && READ_ONCE(p->carrier_up) &&
	    !p->tx_err_held && netif_queue_stopped(p->ndev) &&
	    dbc_net_num_trbs_free(ring_out) >= DBC_NET_TX_WAKE_TRBS &&
	    p->tx_inflight < p->tx_count - 8U)
		netif_wake_queue(p->ndev);

	spin_unlock_irqrestore(&p->tx_lock, irq_flags);
	return true;
}

static void dbc_net_synthesize_eth(const struct net_device *ndev,
				   u8 *eth_buf, const u8 *ip_pkt)
{
	struct ethhdr *eth = (struct ethhdr *)eth_buf;
	u8 ver = ip_pkt[0] >> 4;

	/* Copy actual receiving device MAC so eth_type_trans -> PACKET_HOST */
	ether_addr_copy(eth->h_dest, ndev->dev_addr);
	eth->h_source[0] = 0x02;
	eth->h_source[1] = 0x42;
	eth->h_source[2] = 0xdb;
	eth->h_source[3] = 0xc0;
	eth->h_source[4] = 0x00;
	eth->h_source[5] = 0x01;
	eth->h_proto = (ver == 6) ? htons(ETH_P_IPV6) : htons(ETH_P_IP);
}

/*
 * v5 TSO subframe (validated by dbc_net_v5_sf_check): rebuild the GSO skb the
 * peer's stack handed its driver. DODGY makes the TCP GSO code recompute
 * gso_segs and re-validate the headers before any segmentation.
 */
static void dbc_net_v5_rx_set_gso(struct sk_buff *skb,
				  const struct dbc_net_v4_hdr *m)
{
	struct skb_shared_info *si = skb_shinfo(skb);

	si->gso_size = be16_to_cpu(m->gso_size);
	si->gso_type = (m->reserved == DBC_NET_V5_GSO_TCPV6 ? SKB_GSO_TCPV6 :
			SKB_GSO_TCPV4) | SKB_GSO_DODGY;
	if (m->flags & DBC_NET_V5_F_GSO_ECN)
		si->gso_type |= SKB_GSO_TCP_ECN;
	si->gso_segs = 0;
}
static int dbc_net_deliver_frame(struct xhci_dbc_net *p, struct page *page,
				 u8 *pkt_ptr, u32 pkt_len,
				 const struct dbc_net_v4_hdr *v4_hdr,
				 bool *xdp_redirected)
{
	struct bpf_prog *prog;
	struct xdp_buff xdp;
	u8 *eth_start;
	u32 frame_len;
	struct sk_buff *skb;
	u16 csum_start = 0;
	u16 csum_offset = 0;
	u8 gso_type = 0;
	u32 act;
	int rc;

	/*
	 * v5 subframe metadata (whole superframe already CRC32C- and
	 * structure-checked by dbc_net_v5_sf_check()) carries its gso_type in
	 * reserved (see header); only a TSO subframe has checksum metadata.
	 */
	if (v4_hdr && p->wire_mode == DBC_NET_WIRE_V5 &&
	    (v4_hdr->flags & DBC_NET_V5_F_GSO)) {
		gso_type = v4_hdr->reserved;
		csum_start = be16_to_cpu(v4_hdr->csum_start);
		csum_offset = be16_to_cpu(v4_hdr->csum_offset);
	}

	if (unlikely(pkt_len > (gso_type ? DBC_NET_V5_MAX_L3 : DBC_NET_MAX_MTU) ||
		     !dbc_net_ip_type(pkt_ptr, pkt_len))) {
		if (page)
			page_pool_recycle_direct(p->rx_pool, page);
		return -EINVAL;
	}

	/*
	 * p0-integrity: a v4 record must carry flags 0 and zero reserved, gso and
	 * checksum fields. F_NEEDS_CSUM (or any unknown flag) is dropped before
	 * XDP or GRO: no peer checksum state is ever installed and no checksum
	 * is ever computed over received bytes; the frame is delivered
	 * CHECKSUM_NONE so the stack verifies the sender's final L4 checksum.
	 */
	if (v4_hdr && p->wire_mode != DBC_NET_WIRE_V5) {
		rc = dbc_net_v4_hdr_check(v4_hdr, DBC_NET_MAX_MTU);
		if (unlikely(rc)) {
			if (page)
				page_pool_recycle_direct(p->rx_pool, page);
			u64_stats_update_begin(&p->syncp);
			if (rc == -EPROTO)
				p->rx_v4_flag_drops++;
			p->rx_errors++;
			u64_stats_update_end(&p->syncp);
			return -EINVAL;
		}
	}

	frame_len = ETH_HLEN + pkt_len;

	prog = rcu_dereference(p->xdp_prog);
	/* Coalesced and split transfers share the carry buffer. Give each
	 * reassembled packet independent storage before XDP takes ownership.
	 */
	if (prog && !page && !gso_type) {
		if (unlikely(pkt_len > p->rx_chunk_size))
			goto xdp_no_buffer;
		page = page_pool_dev_alloc_pages(p->rx_pool);
		if (unlikely(!page))
			goto xdp_no_buffer;
		pkt_ptr = memcpy((u8 *)page_address(page) + DBC_NET_RX_HEADROOM,
				 pkt_ptr, pkt_len);
	}

	if (page) {

		/*
		 * Copybreak: a zero-copy skb owns the whole order-4 page, so its
		 * truesize is ~64 KiB and a few BFD/OSPF frames fill sk_rcvbuf.
		 * Copy small frames out and recycle the page straight back.
		 */
		if (!prog && pkt_len <= DBC_NET_RX_COPYBREAK) {
			skb = napi_alloc_skb(&p->napi, frame_len);
			if (likely(skb)) {
				eth_start = skb_put(skb, frame_len);
				dbc_net_synthesize_eth(p->ndev, eth_start, pkt_ptr);
				memcpy(eth_start + ETH_HLEN, pkt_ptr, pkt_len);
				page_pool_recycle_direct(p->rx_pool, page);
				goto deliver;
			}
			/* Allocation failed: fall back to the zero-copy build */
		}

		eth_start = pkt_ptr - ETH_HLEN;
		dbc_net_synthesize_eth(p->ndev, eth_start, pkt_ptr);

		/* A TSO superframe is one skb for the stack, never an XDP frame */
		if (prog && !gso_type &&
		    (unsigned long)eth_start >= (unsigned long)page_address(page) + XDP_PACKET_HEADROOM) {
			/* Frames carry the sender's final L4 checksum (p0-integrity) */
			xdp_init_buff(&xdp, PAGE_SIZE << p->rx_order, &p->xdp_rxq);
			xdp_prepare_buff(&xdp, page_address(page),
					 (int)(eth_start - (u8 *)page_address(page)),
					 frame_len, false);

			act = bpf_prog_run_xdp(prog, &xdp);
			switch (act) {
			case XDP_PASS:
				p->xdp_pass++;
				eth_start = xdp.data;
				frame_len = (u32)(xdp.data_end - xdp.data);
				if (unlikely(frame_len < ETH_HLEN)) {
					page_pool_recycle_direct(p->rx_pool, page);
					p->rx_dropped++;
					return -EINVAL;
				}
				/* Preserve copybreak for BFD and OSPF after PASS. */
				if (frame_len <= ETH_HLEN + DBC_NET_RX_COPYBREAK) {
					skb = napi_alloc_skb(&p->napi, frame_len);
					if (skb) {
						skb_put_data(skb, eth_start, frame_len);
						page_pool_recycle_direct(p->rx_pool, page);
						goto deliver;
					}
				}
				break;
			case XDP_TX:
				{
					struct xdp_frame *xdpf =
						xdp_convert_buff_to_frame(&xdp);
					unsigned long flags;

					if (!xdpf) {
						spin_lock_irqsave(&p->tx_lock, flags);
						p->xdp_xmit_err++;
						spin_unlock_irqrestore(&p->tx_lock, flags);
						page_pool_recycle_direct(p->rx_pool, page);
						return 1;
					}
					spin_lock_irqsave(&p->tx_lock, flags);
					if (dbc_net_xdp_xmit_one(p, xdpf)) {
						p->xdp_xmit_err++;
						xdp_return_frame_rx_napi(xdpf);
					} else if (!p->tx_open) {
						writel(DBC_DOOR_BELL_TARGET(BULK_OUT),
						       &p->dbc->regs->doorbell);
					}
					spin_unlock_irqrestore(&p->tx_lock, flags);
				}
				return 1;
			case XDP_REDIRECT:
				if (!xdp_do_redirect(p->ndev, &xdp, prog)) {
					*xdp_redirected = true;
					p->xdp_redirect++;
					return 1;
				}
				p->xdp_drop++;
				page_pool_recycle_direct(p->rx_pool, page);
				return 1;
			default:
				bpf_warn_invalid_xdp_action(p->ndev, prog, act);
				fallthrough;
			case XDP_ABORTED:
			case XDP_DROP:
				p->xdp_drop++;
				page_pool_recycle_direct(p->rx_pool, page);
				return 1;
			}
		}

		skb = napi_build_skb(page_address(page),
				     PAGE_SIZE << p->rx_order);
		if (unlikely(!skb)) {
			page_pool_recycle_direct(p->rx_pool, page);
			u64_stats_update_begin(&p->syncp);
			p->rx_dropped++;
			u64_stats_update_end(&p->syncp);
			return -ENOMEM;
		}
		skb_reserve(skb, (int)(eth_start - (u8 *)page_address(page)));
		skb_put(skb, frame_len);
		skb_mark_for_recycle(skb);
	} else {
		skb = napi_alloc_skb(&p->napi, frame_len);
		if (unlikely(!skb)) {
			u64_stats_update_begin(&p->syncp);
			p->rx_dropped++;
			u64_stats_update_end(&p->syncp);
			return -ENOMEM;
		}
		eth_start = skb_put(skb, frame_len);
		dbc_net_synthesize_eth(p->ndev, eth_start, pkt_ptr);
		memcpy(eth_start + ETH_HLEN, pkt_ptr, pkt_len);
	}

deliver:
	skb->protocol = eth_type_trans(skb, p->ndev);
	skb->ip_summed = CHECKSUM_NONE;
	/*
	 * v5 TSO only: rebuild the sender's partial checksum and GSO state.
	 * The whole superframe passed its CRC32C before any delivery, so no
	 * corrupted byte reaches the GSO/TCP code (non-GSO frames stay
	 * CHECKSUM_NONE and are verified by the stack).
	 */
	if (gso_type) {
		if (unlikely(!skb_partial_csum_set(skb, csum_start,
						   csum_offset))) {
			kfree_skb(skb);
			u64_stats_update_begin(&p->syncp);
			p->rx_errors++;
			u64_stats_update_end(&p->syncp);
			return -EINVAL;
		}
		dbc_net_v5_rx_set_gso(skb, v4_hdr);
	}
	napi_gro_receive(&p->napi, skb);

	u64_stats_update_begin(&p->syncp);
	p->rx_packets++;
	p->rx_bytes += (frame_len > ETH_HLEN) ? (frame_len - ETH_HLEN) : 0;
	u64_stats_update_end(&p->syncp);
	return 1;

xdp_no_buffer:
	p->rx_dropped++;
	return -ENOMEM;
}

static bool dbc_net_is_frame_magic(const struct xhci_dbc_net *p, const u8 *buf)
{
	if (p->wire_mode == DBC_NET_WIRE_V5)
		return buf[0] == DBC_NET_V5_MAGIC0 && buf[1] == DBC_NET_V5_MAGIC1;
	if (p->wire_mode == DBC_NET_WIRE_V4)
		return buf[0] == DBC_NET_V4_MAGIC0 && buf[1] == DBC_NET_V4_MAGIC1;
	return buf[0] == DBC_NET_V3_MAGIC0 && buf[1] == DBC_NET_V3_MAGIC1;
}

static bool dbc_net_parse_hdr(const struct xhci_dbc_net *p,
			      const u8 *buf, u32 avail,
			      size_t *hdr_len, u32 *pkt_len,
			      struct dbc_net_v4_hdr *v4_copy, bool *is_v4)
{
	if (avail < sizeof(struct dbc_net_v3_hdr))
		return false;

	/*
	 * Accept only the framing latched at probe: a stray "55 43" inside a
	 * v3 payload must never be parsed as a v4 header whose garbage flags
	 * byte would mark the skb CHECKSUM_PARTIAL.
	 */
	if (!dbc_net_is_frame_magic(p, buf) || p->wire_mode == DBC_NET_WIRE_V5)
		return false;

	if (p->wire_mode == DBC_NET_WIRE_V4) {
		if (avail < sizeof(struct dbc_net_v4_hdr))
			return false;
		memcpy(v4_copy, buf, sizeof(*v4_copy));
		*hdr_len = sizeof(*v4_copy);
		*pkt_len = be32_to_cpu(v4_copy->len);
		*is_v4 = true;
		return true;
	}

	*hdr_len = sizeof(struct dbc_net_v3_hdr);
	*pkt_len = be16_to_cpu(((const struct dbc_net_v3_hdr *)buf)->len);
	*is_v4 = false;
	return true;
}

/* Drop a carry made discontinuous by an RX TRB error (consumed in stream order) */
static void dbc_net_rx_resync(struct xhci_dbc_net *p)
{
	if (likely(!p->rx_resync))
		return;
	p->rx_resync = false;
	p->rx_carry_len = 0;
	/*
	 * v5: the errored TRB may have ended mid-transfer, so the next TRB can
	 * be the tail of that damaged superframe. Discard through the next
	 * proven transfer end (dbc_net_v5_rx_xfer()).
	 */
	p->rx_v5_desync = p->wire_mode == DBC_NET_WIRE_V5;
}

/*
 * Deliver every subframe of a superframe that dbc_net_v5_sf_check() accepted.
 * Subframes 0..nr-2 are copied out (page NULL); the last one gets the RX page
 * (zero-copy or copybreak + recycle inside dbc_net_deliver_frame()), which may
 * overwrite the 14 bytes in front of it with the synthetic Ethernet header,
 * so it must go last. Copied subframes bypass XDP exactly as carry frames do.
 */
static void dbc_net_v5_deliver_sf(struct xhci_dbc_net *p, struct page *page,
				  u8 *buf, u32 total, bool *xdp_redirected)
{
	struct dbc_net_v5_sf_hdr h;
	u16 nr, i, seq;
	u32 off = sizeof(h);

	memcpy(&h, buf, sizeof(h));
	nr = be16_to_cpu(h.nr_frames);
	seq = be16_to_cpu(h.seq);
	/* Diagnostic: superframes lost or dropped since the last accepted one */
	if (p->rx_v5_seq_valid && seq != p->rx_v5_next_seq)
		p->rx_v5_seq_gaps++;
	p->rx_v5_next_seq = seq + 1U;
	p->rx_v5_seq_valid = true;
	for (i = 0; i < nr; i++) {
		struct dbc_net_v5_sub_hdr sh;
		struct dbc_net_v4_hdr m;
		u32 plen;

		off = DBC_NET_V5_PAD(off);
		memcpy(&sh, buf + off, sizeof(sh));
		off += sizeof(sh);
		plen = be32_to_cpu(sh.len);
		dbc_net_v5_sub_meta(&sh, &m);
		(void)dbc_net_deliver_frame(p, i + 1U == nr ? page : NULL,
					    buf + off, plen, &m,
					    xdp_redirected);
		off += plen;
	}
	p->rx_superframes++;
	p->rx_subframes += nr;
}

/*
 * v5-r2 v5 Host -> Target transfer contract (NAPI; called for the
 * matched RX TRB of every successful completion, zero-length included).
 *
 * Host usb_dbc_net submits exactly one superframe per bulk URB with
 * URB_ZERO_PACKET, and each RX TRB here is its own TD, so a completion
 * with actual < buf_len (COMP_SHORT_PACKET, or the ZLP after a transfer
 * that filled its TRBs exactly) ends the host's transfer (xfer_end); a full
 * TRB means the transfer goes on. A superframe is accepted only as one
 * whole transfer:
 *
 *  - full TRBs are gathered in rx_carry_buf until the xfer_end TRB; a
 *    transfer that is one short TRB is checked in place (its last subframe
 *    may keep the page_pool page);
 *  - at xfer_end the transfer must be exactly one superframe:
 *    dbc_net_v5_sf_check() verifies the CRC32C over the whole superframe
 *    (rx_v5_crc_err) and the structure before ANY subframe is delivered. A
 *    superframe still incomplete when its transfer ends was truncated in
 *    flight and is dropped (rx_v5_short_trunc_drops), never completed from
 *    the next transfer; bytes after it drop the transfer
 *    (rx_superframe_errors);
 *  - after a TRB error (dbc_net_rx_resync() latches rx_v5_desync) every TRB
 *    is discarded up to and including the next proven transfer end.
 *
 * Payload is never searched for magic, and at most one superframe (one NAPI
 * budget unit) is delivered per completion.
 */
static void dbc_net_v5_rx_xfer(struct xhci_dbc_net *p,
			       struct dbc_net_rx_slot *slot, u32 actual,
			       bool xfer_end, int *work, bool *xdp_redirected)
{
	u8 *buf = (u8 *)page_address(slot->page) + DBC_NET_RX_HEADROOM;
	struct page *zc_page = NULL;
	u8 *sf;
	u32 len;
	int total;

	dbc_net_rx_resync(p);

	if (p->rx_v5_desync) {
		if (xfer_end)
			p->rx_v5_desync = false;
		goto recycle;
	}

	if (unlikely(actual > DBC_NET_V5_MAX_SF ||
		     p->rx_carry_len > DBC_NET_V5_MAX_SF - actual)) {
		/* a transfer longer than any superframe: drop to its end */
		p->rx_superframe_errors++;
		p->rx_carry_len = 0;
		p->rx_v5_desync = !xfer_end;
		goto count_err;
	}

	if (!xfer_end) {
		memcpy(p->rx_carry_buf + p->rx_carry_len, buf, actual);
		p->rx_carry_len += actual;
		goto recycle;
	}

	if (p->rx_carry_len == 0) {
		if (actual == 0)
			goto recycle;	/* ZLP ending an empty transfer */
		sf = buf;
		len = actual;
		zc_page = slot->page;
	} else {
		memcpy(p->rx_carry_buf + p->rx_carry_len, buf, actual);
		len = p->rx_carry_len + actual;
		sf = p->rx_carry_buf;
	}
	p->rx_carry_len = 0;

	total = dbc_net_v5_sf_check(sf, len, p->v5_crc_mode);
	if (likely(total == (int)len)) {
		dbc_net_v5_deliver_sf(p, zc_page, sf, len, xdp_redirected);
		if (zc_page)
			slot->page = NULL;	/* owned by the last subframe */
		(*work)++;
		goto recycle;
	}
	if (total == 0)
		p->rx_v5_short_trunc_drops++;
	else if (total == -EILSEQ)
		p->rx_v5_crc_err++;
	else if (total == -EPROTO)
		p->rx_v5_crc_mode_drops++;
	else
		p->rx_superframe_errors++;

count_err:
	u64_stats_update_begin(&p->syncp);
	p->rx_errors++;
	u64_stats_update_end(&p->syncp);
recycle:
	if (slot->page) {
		page_pool_recycle_direct(p->rx_pool, slot->page);
		slot->page = NULL;
	}
}

static void dbc_net_drain_carry_stream(struct xhci_dbc_net *p,
				       int budget, int *work,
				       bool *xdp_redirected)
{
	u32 off = 0;

	while (off < p->rx_carry_len && *work < budget) {
		struct dbc_net_v4_hdr v4h;
		size_t hdr_len = 0;
		u32 pkt_len = 0;
		bool is_v4 = false;
		u32 avail = p->rx_carry_len - off;

		if (avail < sizeof(struct dbc_net_v3_hdr))
			break;

		if (!dbc_net_is_frame_magic(p, p->rx_carry_buf + off)) {
			off++;
			continue;
		}

		if (!dbc_net_parse_hdr(p, p->rx_carry_buf + off, avail,
				       &hdr_len, &pkt_len, &v4h, &is_v4))
			break;

		if (pkt_len == 0) {
			off += hdr_len;
			continue;
		}

		if (pkt_len > DBC_NET_MAX_MTU) {
			u64_stats_update_begin(&p->syncp);
			p->rx_errors++;
			u64_stats_update_end(&p->syncp);
			off += hdr_len;
			continue;
		}

		if (avail < hdr_len + pkt_len)
			break;

		/*
		 * Charge every consumed RX frame to the NAPI poll budget,
		 * including -ENOMEM delivery drops under memory pressure.
		 */
		(void)dbc_net_deliver_frame(p, NULL,
					    p->rx_carry_buf + off + hdr_len,
					    pkt_len, is_v4 ? &v4h : NULL,
					    xdp_redirected);
		(*work)++;

		off += hdr_len + pkt_len;
	}

	if (off > 0) {
		u32 rem = p->rx_carry_len - off;

		if (rem > 0)
			memmove(p->rx_carry_buf, p->rx_carry_buf + off, rem);
		p->rx_carry_len = rem;
	}
}

static void dbc_net_process_rx_buffer(struct xhci_dbc_net *p,
				      struct dbc_net_rx_slot *slot,
				      u32 actual, int budget, int *work,
				      bool *xdp_redirected)
{
	u8 *buf = (u8 *)page_address(slot->page) + DBC_NET_RX_HEADROOM;

	dbc_net_rx_resync(p);

	/* v3/v4 only: v5 transfers go through dbc_net_v5_rx_xfer() */
	if (p->rx_carry_len == 0 && *work < budget) {
		/*
		 * Zero-copy fast path: single complete frame with empty carry
		 * state. Moves page_pool page directly to XDP or
		 * napi_build_skb()+recycle.
		 */
		struct dbc_net_v4_hdr v4h;
		size_t hdr_len = 0;
		u32 pkt_len = 0;
		bool is_v4 = false;

		if (dbc_net_parse_hdr(p, buf, actual, &hdr_len, &pkt_len,
				      &v4h, &is_v4) &&
		    pkt_len > 0 && pkt_len <= DBC_NET_MAX_MTU &&
		    hdr_len + pkt_len == actual) {
			(void)dbc_net_deliver_frame(p, slot->page,
						    buf + hdr_len,
						    pkt_len,
						    is_v4 ? &v4h : NULL,
						    xdp_redirected);
			slot->page = NULL;
			(*work)++;
			return;
		}
	}

	/* Bounded stream carry reassembly across TRB/URB boundaries */
	{
		u32 pos = 0;

		while (pos < actual) {
			u32 space = DBC_NET_CARRY_CAP - p->rx_carry_len;
			u32 copy;

			if (space == 0) {
				p->rx_carry_len = 0;
				u64_stats_update_begin(&p->syncp);
				p->rx_errors++;
				u64_stats_update_end(&p->syncp);
				space = DBC_NET_CARRY_CAP;
			}
			copy = min(actual - pos, space);
			memcpy(p->rx_carry_buf + p->rx_carry_len,
			       buf + pos, copy);
			p->rx_carry_len += copy;
			pos += copy;
			if (*work < budget)
				dbc_net_drain_carry_stream(p, budget, work,
							   xdp_redirected);
		}
	}

	if (slot->page) {
		page_pool_recycle_direct(p->rx_pool, slot->page);
		slot->page = NULL;
	}
}

static void dbc_net_complete_rx_event(struct xhci_dbc_net *p, dma_addr_t trb_dma,
				      u32 comp_code, u32 remain_len,
				      int *work, int budget,
				      bool *xdp_redirected)
{
	struct xhci_dbc *dbc = p->dbc;
	struct xhci_ring *ring_in = dbc->ring_in;
	struct dbc_ep *dep = &dbc->eps[BULK_IN];
	struct xhci_ep_ctx *ep_ctx = dbc_bulkin_ctx(dbc);
	u16 mask = p->rx_count - 1U;
	u16 inflight = (u16)(p->rx_prod - p->rx_cons);
	u16 scan;
	u16 match_pos = 0;
	bool found = false;
	bool xfer_err = false;

	/* 1. Verify matching RX slot BEFORE advancing dequeue or recycling */
	for (scan = 0; scan < inflight; scan++) {
		struct dbc_net_rx_slot *slot =
			&p->rx_slots[(p->rx_cons + scan) & mask];

		if (!slot->queued)
			break;
		if (dbc_net_trb_dma(slot->seg, slot->trb) == trb_dma) {
			match_pos = scan;
			found = true;
			break;
		}
	}

	if (!found) {
		net_warn_ratelimited("%s: unmatched RX event trb=%llx comp=%u\n",
				     p->ndev->name, (unsigned long long)trb_dma,
				     comp_code);
		return;
	}

	/* Ensure any earlier RX slot before match_pos had hit stalled_spurious */
	for (scan = 0; scan < match_pos; scan++) {
		struct dbc_net_rx_slot *prior =
			&p->rx_slots[(p->rx_cons + scan) & mask];

		if (!prior->stalled_spurious) {
			u64_stats_update_begin(&p->syncp);
			p->rx_errors++;
			u64_stats_update_end(&p->syncp);
			net_warn_ratelimited("%s: out-of-order RX event trb=%llx comp=%u ahead of active slot\n",
					     p->ndev->name,
					     (unsigned long long)trb_dma,
					     comp_code);
			return;
		}
	}

	/* 2. Validate completion code & handle STALL / ClearFeature(HALT) */
	switch (comp_code) {
	case COMP_SUCCESS:
		remain_len = 0;
		break;
	case COMP_SHORT_PACKET:
		break;
	case COMP_TRB_ERROR:
	case COMP_USB_TRANSACTION_ERROR:
	case COMP_BABBLE_DETECTED_ERROR:
		xfer_err = true;
		break;
	case COMP_STALL_ERROR:
		dep->halted = 1;
		{
			struct dbc_net_rx_slot *mslot =
				&p->rx_slots[(p->rx_cons + match_pos) & mask];

			if (ep_ctx &&
			    (le64_to_cpu(ep_ctx->deq) & ~TRB_CYCLE) == trb_dma &&
			    remain_len == mslot->buf_len) {
				mslot->stalled_spurious = true;
				return;
			}
			dbc_net_trb_to_noop(mslot->trb);
		}
		xfer_err = true;
		break;
	default:
		{
			struct dbc_net_rx_slot *mslot =
				&p->rx_slots[(p->rx_cons + match_pos) & mask];
			dma_addr_t hw_deq = ep_ctx ?
				(dma_addr_t)(le64_to_cpu(ep_ctx->deq) & ~TRB_CYCLE) : 0;

			u64_stats_update_begin(&p->syncp);
			p->rx_errors++;
			u64_stats_update_end(&p->syncp);
			net_warn_ratelimited("%s: unrecognized RX completion code %u at trb=%llx hw_deq=%llx\n",
					     p->ndev->name, comp_code,
					     (unsigned long long)trb_dma,
					     (unsigned long long)hw_deq);

			if (!dbc_net_hw_deq_past_trb(ring_in, mslot->seg,
						     mslot->trb, hw_deq)) {
				dep->halted = 1;
				mod_delayed_work(system_percpu_wq, &dbc->event_work, 0);
				return;
			}
			xfer_err = true;
		}
		break;
	}

	/* 3. Retire matched RX slot and any earlier stalled_spurious slots */
	for (scan = 0; scan <= match_pos; scan++) {
		struct dbc_net_rx_slot *slot = &p->rx_slots[p->rx_cons & mask];
		u32 actual = 0;

		if (!slot->queued)
			break;

		dbc_net_inc_deq(ring_in);

		if (scan == match_pos && !xfer_err && slot->buf_len >= remain_len)
			actual = slot->buf_len - remain_len;
		else if (scan == match_pos && !xfer_err &&
			 p->wire_mode == DBC_NET_WIRE_V5)
			xfer_err = true;	/* residual beyond the TRB: untrusted */

		if (p->wire_mode == DBC_NET_WIRE_V5 && scan == match_pos &&
		    !xfer_err && slot->page) {
			/* a short (or zero-length) completion ends the transfer */
			if (actual > 0)
				dma_sync_single_for_cpu(dbc->dev, slot->dma, actual,
							DMA_FROM_DEVICE);
			dbc_net_v5_rx_xfer(p, slot, actual,
					   actual < slot->buf_len, work,
					   xdp_redirected);
		} else if (actual > 0 && slot->page) {
			dma_sync_single_for_cpu(dbc->dev, slot->dma, actual,
						DMA_FROM_DEVICE);
			dbc_net_process_rx_buffer(p, slot, actual, budget,
						  work, xdp_redirected);
		} else {
			if (scan == match_pos && xfer_err) {
				u64_stats_update_begin(&p->syncp);
				p->rx_errors++;
				u64_stats_update_end(&p->syncp);
				/* Partial/lost TRB data: the carry is no longer contiguous */
				p->rx_resync = true;
			}
			if (slot->page) {
				page_pool_recycle_direct(p->rx_pool, slot->page);
				slot->page = NULL;
			}
		}

		slot->queued = false;
		slot->stalled_spurious = false;
		slot->trb = NULL;
		slot->seg = NULL;
		p->rx_cons++;
	}
}

static int dbc_net_napi_poll(struct napi_struct *napi, int budget)
{
	struct xhci_dbc_net *p = container_of(napi, struct xhci_dbc_net, napi);
	struct xhci_dbc *dbc = p->dbc;
	struct xhci_ring *evt_ring;
	union xhci_trb *evt;
	bool update_erdp = false;
	bool xdp_redirected = false;
	u32 rearm_delay;
	unsigned int drained = 0;
	int work = 0;

	if (unlikely(!dbc || !dbc->ring_evt || READ_ONCE(p->stopping))) {
		if (budget > 0)
			napi_complete_done(napi, 0);
		return 0;
	}

	evt_ring = dbc->ring_evt;
	evt = evt_ring->dequeue;

	/*
	 * Netpoll / zero-budget contract: process SKB TX completions only;
	 * stop before any XDP TX slot, do not touch RX/page_pool, and never
	 * invoke napi_complete_done().
	 */
	if (budget == 0) {
		while ((le32_to_cpu(evt->event_cmd.flags) & TRB_CYCLE) ==
		       evt_ring->cycle_state) {
			u32 flags = le32_to_cpu(evt->generic.field[3]);
			u32 trb_type = TRB_FIELD_TO_TYPE(flags);
			u32 comp_code;
			u32 remain;
			dma_addr_t buf_dma;

			dma_rmb();
			if (trb_type != TRB_TRANSFER ||
			    TRB_TO_EP_ID(flags) != EPID_OUT)
				break;

			comp_code = GET_COMP_CODE(le32_to_cpu(evt->trans_event.transfer_len));
			remain = EVENT_TRB_LEN(le32_to_cpu(evt->trans_event.transfer_len));
			buf_dma = le64_to_cpu(evt->trans_event.buffer);
			if (!dbc_net_complete_tx_event(p, buf_dma, comp_code,
						       remain, 0))
				break;

			dbc_net_inc_evt_deq(evt_ring);
			evt = evt_ring->dequeue;
			update_erdp = true;
		}
		if (update_erdp && dbc->regs) {
			dma_addr_t deq = dbc_net_trb_dma(evt_ring->deq_seg, evt);

			p->erdp_pending = 0;
			lo_hi_writeq(deq | (evt_ring->deq_seg->num & ERST_DESI_MASK),
				     &dbc->regs->erdp);
		}
		return 0;
	}

	rcu_read_lock();
	dbc_net_rx_resync(p);
	/* a v5 carry only holds the full TRBs of an unfinished transfer */
	if (p->rx_carry_len > 0 && p->wire_mode != DBC_NET_WIRE_V5)
		dbc_net_drain_carry_stream(p, budget, &work, &xdp_redirected);

	while (work < budget &&
	       (le32_to_cpu(evt->event_cmd.flags) & TRB_CYCLE) ==
	       evt_ring->cycle_state) {
		u32 flags = le32_to_cpu(evt->generic.field[3]);
		u32 trb_type = TRB_FIELD_TO_TYPE(flags);

		dma_rmb();

		if (trb_type == TRB_TRANSFER) {
			u32 ep_id = TRB_TO_EP_ID(flags);
			u32 tlen_raw = le32_to_cpu(evt->trans_event.transfer_len);
			u32 comp_code = GET_COMP_CODE(tlen_raw);
			u32 remain = EVENT_TRB_LEN(tlen_raw);
			dma_addr_t buf_dma = le64_to_cpu(evt->trans_event.buffer);

			if (ep_id == EPID_OUT) {
				dbc_net_complete_tx_event(p, buf_dma, comp_code,
							  remain, budget);
			} else if (ep_id == EPID_IN) {
				dbc_net_complete_rx_event(p, buf_dma, comp_code,
							  remain, &work, budget,
							  &xdp_redirected);
			}
		} else if (trb_type == TRB_PORT_STATUS) {
			u32 portsc = readl(&dbc->regs->portsc);

			writel(portsc & ~BIT(21), &dbc->regs->portsc);
		}

		dbc_net_inc_evt_deq(evt_ring);
		evt = evt_ring->dequeue;
		update_erdp = true;
		drained++;
	}
	rcu_read_unlock();

	if (xdp_redirected)
		xdp_do_flush();

	/* v5: one TD for this poll's XDP_TX frames / a cut-short skb burst */
	dbc_net_v5_tx_flush(p);

	dbc_net_refill_rx(p);

	if (dbc->regs && (update_erdp || p->erdp_pending)) {
		u16 ebatch = READ_ONCE(p->erdp_batch);

		if (ebatch > DBC_NET_ERDP_BATCH_MAX)
			ebatch = DBC_NET_ERDP_BATCH_MAX;
		p->erdp_pending += drained;
		update_erdp = (!drained || !ebatch ||
			       p->erdp_pending >= ebatch || work >= budget);
	}
	if (update_erdp && dbc->regs) {
		dma_addr_t deq = dbc_net_trb_dma(evt_ring->deq_seg, evt);

		p->erdp_pending = 0;
		/* DCERDP: DESI in [2:0]; bit 3 is reserved (no EHB on the DbC) */
		lo_hi_writeq(deq | (evt_ring->deq_seg->num & ERST_DESI_MASK),
			     &dbc->regs->erdp);
	}

	/*
	 * Opt-in post-burst watch: this poll drained only TX completions (or
	 * port events) and delivered no RX frame, i.e. our burst just went out
	 * and a reply is likely within tens of us. work == 0 also means nothing
	 * from this poll sits in GRO/rx_list while we wait. If an event lands
	 * inside the bounded window, stay scheduled (return the full budget, no
	 * completion) and let the NAPI core repoll under its own softirq
	 * time/budget limits; otherwise fall through to the 20 us re-arm.
	 */
	if (work == 0 && drained &&
	    dbc_net_mwait_event(p, dbc_net_mwait_budget()))
		return budget;

	if (work < budget) {
		/*
		 * Arm timer BEFORE releasing NAPI poll ownership via napi_complete_done();
		 * once napi_complete_done() runs, napi_disable() + free_netdev() may
		 * tear down `p` concurrently, so `p` MUST NOT be touched afterward.
		 */
		rearm_delay = drained ? DBC_NET_POLL_MIN_US : READ_ONCE(p->poll_us);
		dbc_net_arm_timer(p, rearm_delay);
		napi_complete_done(napi, work);
	}

	return work;
}

static void dbc_net_drain_slots_locked(struct xhci_dbc_net *p)
{
	unsigned long irq_flags;
	unsigned int aborted_pkts = 0;
	unsigned int aborted_bytes = 0;
	u16 i;

	spin_lock_irqsave(&p->tx_lock, irq_flags);
	dbc_net_v5_tx_discard_locked(p);
	if (p->tx_slots) {
		for (i = 0; i < p->tx_count; i++) {
			struct dbc_net_tx_slot *slot = &p->tx_slots[i];

			/* Ring is about to be reinit: retired history is void */
			slot->retired_nr_trbs = 0;
			if (!slot->active)
				continue;
			dbc_net_unmap_tx_slot(p, slot);
			if (slot->is_xdp && slot->xdpf) {
				xdp_return_frame(slot->xdpf);
			} else if (slot->skb) {
				aborted_pkts++;
				aborted_bytes += slot->payload_bytes;
				dev_kfree_skb_any(slot->skb);
			} else if (slot->nr_pkts) {
				aborted_pkts += slot->nr_pkts;
				aborted_bytes += slot->payload_bytes;
			}
			dbc_net_clear_tx_slot_meta(slot);
		}
	}
	if (aborted_pkts > 0 && p->ndev)
		netdev_completed_queue(p->ndev, aborted_pkts, aborted_bytes);
	p->tx_prod = 0;
	p->tx_cons = 0;
	p->tx_inflight = 0;
	p->tx_err_held = 0;
	spin_unlock_irqrestore(&p->tx_lock, irq_flags);

	if (p->rx_slots) {
		for (i = 0; i < p->rx_count; i++) {
			struct dbc_net_rx_slot *rslot = &p->rx_slots[i];

			if (rslot->page && p->rx_pool) {
				page_pool_put_full_page(p->rx_pool, rslot->page, false);
				rslot->page = NULL;
			}
			rslot->queued = false;
			rslot->stalled_spurious = false;
			rslot->trb = NULL;
			rslot->seg = NULL;
			rslot->dma = 0;
		}
	}
	p->rx_prod = 0;
	p->rx_cons = 0;
	p->rx_db_pending = 0;
	p->erdp_pending = 0;
	p->rx_carry_len = 0;
	p->rx_resync = false;
	p->rx_v5_desync = false;
	p->rx_v5_seq_valid = false;
}

static void dbc_net_quiesce_locked(struct xhci_dbc_net *p)
{
	unsigned long tflags;

	spin_lock_irqsave(&p->timer_lock, tflags);
	WRITE_ONCE(p->stopping, true);
	spin_unlock_irqrestore(&p->timer_lock, tflags);

	netif_tx_stop_all_queues(p->ndev);
	if (p->napi_enabled) {
		napi_disable(&p->napi);
		p->napi_enabled = false;
	}
	hrtimer_cancel(&p->poll_tmr);
}

/*
 * Latch wire_mode on the DOWN -> UP edge only (rtnl held by dev_open()): the
 * netdev is down, NAPI is disabled and devmap refuses XDP to a down device,
 * so no TX/RX path reads p->wire_mode concurrently. A carry assembled under
 * the old framing is dropped; features are re-evaluated, and
 * dbc_net_fix_features() keeps checksum offload off in both modes.
 */
static void dbc_net_latch_wire_mode(struct xhci_dbc_net *p)
{
	unsigned int param = READ_ONCE(dbc_net_wire_mode_param);
	u8 mode = (param == DBC_NET_WIRE_V4 || param == DBC_NET_WIRE_V5) ?
		  (u8)param : DBC_NET_WIRE_V3;
	unsigned int crc_param = READ_ONCE(dbc_net_v5_crc_mode_param);
	u8 crc = crc_param <= DBC_NET_V5_CRC_OFF ? (u8)crc_param :
						   DBC_NET_V5_CRC_FULL;
	unsigned long irq_flags;

	if (p->napi_enabled ||
	    (mode == p->wire_mode && crc == p->v5_crc_mode))
		return;

	spin_lock_irqsave(&p->tx_lock, irq_flags);
	/* A superframe framed for the old mode never reaches the new peer */
	dbc_net_v5_tx_discard_locked(p);
	p->wire_mode = mode;
	/* p4a: CRC coverage changes only with the link down, like framing */
	p->v5_crc_mode = crc;
	spin_unlock_irqrestore(&p->tx_lock, irq_flags);
	p->rx_carry_len = 0;
	p->rx_resync = false;
	p->rx_v5_desync = false;
	p->rx_v5_seq_valid = false;
	netdev_update_features(p->ndev);
	netdev_info(p->ndev, "wire framing latched: %s (v5 crc %s)\n",
		    mode == DBC_NET_WIRE_V5 ? "v5" :
		    mode == DBC_NET_WIRE_V4 ? "v4" : "v3",
		    crc == DBC_NET_V5_CRC_OFF ? "off" :
		    crc == DBC_NET_V5_CRC_HDR ? "hdr" : "full");
}

/*
 * p0-integrity: NETIF_F_HW_CSUM is never advertised (probe features and
 * hw_features omit it) and is masked here on every feature update, so no
 * reopen, wire_mode latch or ethtool -K can restore deferred checksums.
 */
static netdev_features_t dbc_net_fix_features(struct net_device *ndev,
					      netdev_features_t features)
{
	struct xhci_dbc_net *p = netdev_priv(ndev);

	/*
	 * p0-integrity: v3/v4 never defer an L4 checksum across DbC. v5 keeps
	 * NETIF_F_HW_CSUM only because the core requires a checksum feature
	 * for TSO; dbc_net_tx_enqueue_skb() still finishes every non-GSO
	 * checksum before DMA.
	 */
	if (p->wire_mode != DBC_NET_WIRE_V5)
		features &= ~(NETIF_F_HW_CSUM | DBC_NET_V5_GSO_FEATURES);
	/* p4a: HDR/OFF CRC coverage never carries TSO (xhci-dbgnet.h) */
	else if (p->v5_crc_mode != DBC_NET_V5_CRC_FULL)
		features &= ~(NETIF_F_HW_CSUM | DBC_NET_V5_GSO_FEATURES);
	return features;
}

static int dbc_net_open(struct net_device *ndev)
{
	struct xhci_dbc_net *p = netdev_priv(ndev);
	unsigned long tflags;

	mutex_lock(&p->state_lock);
	dbc_net_latch_wire_mode(p);
	p->rx_db_batch = (u16)min_t(unsigned int,
				    READ_ONCE(dbc_net_rx_db_batch_param),
				    DBC_NET_RX_DB_BATCH_MAX);
	p->erdp_batch = (u16)min_t(unsigned int,
				   READ_ONCE(dbc_net_erdp_batch_param),
				   DBC_NET_ERDP_BATCH_MAX);
	spin_lock_irqsave(&p->timer_lock, tflags);
	WRITE_ONCE(p->stopping, false);
	spin_unlock_irqrestore(&p->timer_lock, tflags);

	if (READ_ONCE(p->tx_inflight) == 0)
		netdev_reset_queue(ndev);

	if (!p->napi_enabled) {
		napi_enable(&p->napi);
		p->napi_enabled = true;
	}
	if (READ_ONCE(p->carrier_up)) {
		dbc_net_refill_rx(p);
		netif_start_queue(ndev);
		dbc_net_arm_timer(p, DBC_NET_POLL_MIN_US);
	}
	mutex_unlock(&p->state_lock);
	return 0;
}

static int dbc_net_stop(struct net_device *ndev)
{
	struct xhci_dbc_net *p = netdev_priv(ndev);
	int wait_ms = 50;

	mutex_lock(&p->state_lock);
	netif_tx_stop_all_queues(ndev);

	/* v5: send (or, without ring space, drop) a superframe still being filled */
	if (READ_ONCE(p->tx_open)) {
		unsigned long irq_flags;

		spin_lock_irqsave(&p->tx_lock, irq_flags);
		if (dbc_net_v5_tx_flush_locked(p))
			dbc_net_v5_tx_discard_locked(p);
		spin_unlock_irqrestore(&p->tx_lock, irq_flags);
	}

	/* Allow in-flight TX completions to retire naturally before quiescing NAPI */
	while (READ_ONCE(p->tx_inflight) > 0 && wait_ms-- > 0) {
		if (p->napi_enabled) {
			local_bh_disable();
			napi_schedule(&p->napi);
			local_bh_enable();
		}
		msleep(1);
	}

	dbc_net_quiesce_locked(p);

	/*
	 * Do NOT DMA-unmap or free active TRB slots while DbC hardware remains
	 * running in DS_CONFIGURED; xhci_dbc_net_disconnect() /
	 * xhci_dbc_net_drain_after_halt() safely reclaims them once halted.
	 */
	if (READ_ONCE(p->tx_inflight) == 0)
		netdev_reset_queue(ndev);

	mutex_unlock(&p->state_lock);
	return 0;
}

static int dbc_net_change_mtu(struct net_device *ndev, int new_mtu)
{
	struct xhci_dbc_net *p = netdev_priv(ndev);

	if (rcu_access_pointer(p->xdp_prog) && new_mtu > p->rx_chunk_size)
		return -EMSGSIZE;
	if (new_mtu < DBC_NET_MIN_MTU || new_mtu > DBC_NET_MAX_MTU)
		return -EINVAL;
	WRITE_ONCE(ndev->mtu, new_mtu);
	return 0;
}

static void dbc_net_get_stats64(struct net_device *ndev,
				struct rtnl_link_stats64 *stats)
{
	struct xhci_dbc_net *p = netdev_priv(ndev);
	unsigned int start;

	do {
		start = u64_stats_fetch_begin(&p->syncp);
		stats->rx_packets = p->rx_packets;
		stats->rx_bytes = p->rx_bytes;
		stats->rx_dropped = p->rx_dropped;
		stats->rx_errors = p->rx_errors;
		stats->tx_packets = p->tx_packets;
		stats->tx_bytes = p->tx_bytes;
		stats->tx_dropped = p->tx_dropped;
		stats->tx_errors = p->tx_errors;
	} while (u64_stats_fetch_retry(&p->syncp, start));
}

static const struct net_device_ops dbc_netdev_ops = {
	.ndo_open		= dbc_net_open,
	.ndo_stop		= dbc_net_stop,
	.ndo_start_xmit		= dbc_net_start_xmit,
	.ndo_change_mtu		= dbc_net_change_mtu,
	.ndo_fix_features	= dbc_net_fix_features,
	.ndo_features_check	= dbc_net_features_check,
	.ndo_get_stats64	= dbc_net_get_stats64,
	.ndo_bpf		= dbc_net_ndo_bpf,
	.ndo_xdp_xmit		= dbc_net_xdp_xmit,
};

/*
 * ethtool -S: exact counters (dmesg warnings are rate limited) plus the
 * latched wire mode, which the ring parity check compares with the peer's
 * usb_dbc_net proto_mode. The v5 counters are appended after the XDP ones so
 * every pre-v5 index is unchanged; rx_page_pool_recycles is the page_pool's
 * own recycle count (cached + ring), in every wire mode.
 */
static const char dbc_net_gstrings[][ETH_GSTRING_LEN] = {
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
	/* p0-integrity: appended so wire_mode (index 4) and others never move */
	"tx_evt_short_residual",
	"rx_v4_flag_drops",
	/* v5 v5 (appended after the p0-integrity counters) */
	"rx_superframes",
	"rx_subframes",
	"tx_superframes",
	"tx_subframes",
	"rx_page_pool_recycles",
	"rx_superframe_errors",
	/* v5-r2 v5 RX integrity (appended) */
	"rx_v5_crc_err",
	"rx_v5_seq_gaps",
	"rx_v5_short_trunc_drops",
	/* p4a (appended): CRC mode + packet-aligned SG TDs */
	"v5_crc_mode",
	"rx_v5_crc_mode_drops",
	"tx_td_bounce_pkts",
	"tx_td_align_copies",
	"tx_td_unaligned",
};

/* Pages returned to the RX page_pool for reuse (fast cache + ptr_ring) */
static u64 dbc_net_rx_pp_recycles(const struct xhci_dbc_net *p)
{
#ifdef CONFIG_PAGE_POOL_STATS
	struct page_pool_stats stats = { };

	if (p->rx_pool && page_pool_get_stats(p->rx_pool, &stats))
		return stats.recycle_stats.cached + stats.recycle_stats.ring;
#endif
	return 0;
}

static int dbc_net_get_sset_count(struct net_device *ndev, int sset)
{
	return sset == ETH_SS_STATS ? (int)ARRAY_SIZE(dbc_net_gstrings) :
				      -EOPNOTSUPP;
}

static void dbc_net_get_strings(struct net_device *ndev, u32 sset, u8 *data)
{
	if (sset == ETH_SS_STATS)
		memcpy(data, dbc_net_gstrings, sizeof(dbc_net_gstrings));
}

static void dbc_net_get_ethtool_stats(struct net_device *ndev,
				      struct ethtool_stats *stats, u64 *data)
{
	struct xhci_dbc_net *p = netdev_priv(ndev);
	unsigned long irq_flags;

	spin_lock_irqsave(&p->tx_lock, irq_flags);
	data[0] = p->tx_evt_intermediate;
	data[1] = p->tx_evt_stale;
	data[2] = p->tx_evt_unmatched;
	data[3] = p->ring_full_stops;
	data[4] = p->wire_mode;
	data[5] = READ_ONCE(p->xdp_pass);
	data[6] = READ_ONCE(p->xdp_drop);
	data[7] = READ_ONCE(p->xdp_redirect);
	data[8] = p->xdp_xmit;
	data[9] = p->xdp_xmit_err;
	data[10] = p->tx_evt_short_residual;
	data[11] = READ_ONCE(p->rx_v4_flag_drops);
	data[12] = READ_ONCE(p->rx_superframes);
	data[13] = READ_ONCE(p->rx_subframes);
	data[14] = p->tx_superframes;
	data[15] = p->tx_subframes;
	data[17] = READ_ONCE(p->rx_superframe_errors);
	data[18] = READ_ONCE(p->rx_v5_crc_err);
	data[19] = READ_ONCE(p->rx_v5_seq_gaps);
	data[20] = READ_ONCE(p->rx_v5_short_trunc_drops);
	data[21] = p->v5_crc_mode;
	data[22] = READ_ONCE(p->rx_v5_crc_mode_drops);
	data[23] = p->tx_td_bounce_pkts;
	data[24] = p->tx_td_align_copies;
	data[25] = p->tx_td_unaligned;
	spin_unlock_irqrestore(&p->tx_lock, irq_flags);
	data[16] = dbc_net_rx_pp_recycles(p);
}

static const struct ethtool_ops dbc_net_ethtool_ops = {
	.get_link		= ethtool_op_get_link,
	.get_sset_count		= dbc_net_get_sset_count,
	.get_strings		= dbc_net_get_strings,
	.get_ethtool_stats	= dbc_net_get_ethtool_stats,
};

static int dbc_net_alloc_rings(struct xhci_dbc_net *p)
{
	struct page_pool_params pp_params = { 0 };
	struct device *dev = p->dbc->dev;
	u16 i;

	p->rx_count = DBC_NET_RX_POOL_SIZE;
	p->tx_count = DBC_NET_TX_POOL_SIZE;
	p->rx_slots = kvcalloc(p->rx_count, sizeof(*p->rx_slots), GFP_KERNEL);
	p->tx_slots = kvcalloc(p->tx_count, sizeof(*p->tx_slots), GFP_KERNEL);
	p->rx_carry_buf = kvzalloc(DBC_NET_CARRY_CAP, GFP_KERNEL);
	if (!p->rx_slots || !p->tx_slots || !p->rx_carry_buf)
		return -ENOMEM;

	for (i = 0; i < p->tx_count; i++) {
		p->tx_slots[i].coherent_buf =
			dma_alloc_coherent(dev, DBC_NET_TX_STAGING_SIZE,
					   &p->tx_slots[i].coherent_dma,
					   GFP_KERNEL);
		if (!p->tx_slots[i].coherent_buf)
			return -ENOMEM;
	}

	/* Try order-4 (64 KiB -> 63488 B 1024-aligned); fall back to order-2 (15360 B) */
	p->rx_order = 4;
	p->rx_chunk_size = DBC_NET_RX_CHUNK_ORDER4;

	pp_params.order = p->rx_order;
	pp_params.pool_size = p->rx_count;
	pp_params.nid = dev_to_node(dev);
	pp_params.dev = dev;
	pp_params.napi = &p->napi;
	pp_params.dma_dir = DMA_FROM_DEVICE;
	pp_params.flags = PP_FLAG_DMA_MAP | PP_FLAG_DMA_SYNC_DEV;
	pp_params.max_len = p->rx_chunk_size;
	pp_params.offset = DBC_NET_RX_HEADROOM;

	p->rx_pool = page_pool_create(&pp_params);
	if (IS_ERR(p->rx_pool)) {
		p->rx_order = 2;
		p->rx_chunk_size = DBC_NET_RX_CHUNK_ORDER2;
		pp_params.order = p->rx_order;
		pp_params.max_len = p->rx_chunk_size;
		p->rx_pool = page_pool_create(&pp_params);
		if (IS_ERR(p->rx_pool)) {
			int err = PTR_ERR(p->rx_pool);

			p->rx_pool = NULL;
			return err;
		}
	}

	if (xdp_rxq_info_reg(&p->xdp_rxq, p->ndev, 0, p->napi.napi_id) < 0 ||
	    xdp_rxq_info_reg_mem_model(&p->xdp_rxq, MEM_TYPE_PAGE_POOL,
				       p->rx_pool) < 0)
		return -ENOMEM;

	return 0;
}

static void dbc_net_free_rings(struct xhci_dbc_net *p)
{
	struct device *dev = p->dbc ? p->dbc->dev : NULL;
	u16 i;

	dbc_net_drain_slots_locked(p);

	kvfree(p->rx_slots);
	p->rx_slots = NULL;

	if (p->tx_slots) {
		for (i = 0; i < p->tx_count; i++) {
			if (p->tx_slots[i].coherent_buf && dev)
				dma_free_coherent(dev, DBC_NET_TX_STAGING_SIZE,
						  p->tx_slots[i].coherent_buf,
						  p->tx_slots[i].coherent_dma);
		}
		kvfree(p->tx_slots);
		p->tx_slots = NULL;
	}

	kvfree(p->rx_carry_buf);
	p->rx_carry_buf = NULL;
	p->rx_carry_len = 0;

	if (xdp_rxq_info_is_reg(&p->xdp_rxq))
		xdp_rxq_info_unreg(&p->xdp_rxq);

	if (p->rx_pool) {
		page_pool_destroy(p->rx_pool);
		p->rx_pool = NULL;
	}
}

static int dbc_net_configure(struct xhci_dbc *dbc)
{
	struct xhci_dbc_net *p = dbc->priv;
	unsigned long tflags;

	if (!p || !p->ndev)
		return -ENODEV;

	mutex_lock(&p->state_lock);
	spin_lock_irqsave(&p->timer_lock, tflags);
	WRITE_ONCE(p->stopping, false);
	WRITE_ONCE(p->carrier_up, true);
	spin_unlock_irqrestore(&p->timer_lock, tflags);

	netif_carrier_on(p->ndev);
	if (netif_running(p->ndev)) {
		if (!p->napi_enabled) {
			napi_enable(&p->napi);
			p->napi_enabled = true;
		}
		dbc_net_refill_rx(p);
		netif_wake_queue(p->ndev);
		dbc_net_arm_timer(p, DBC_NET_POLL_MIN_US);
	}
	mutex_unlock(&p->state_lock);
	return 0;
}

/*
 * Called by xhci-dbgcap on cable unplug / port reset AFTER state transition
 * and BEFORE xhci_dbc_reinit_ep_rings(). Stops NAPI/timer and drains slots.
 */
static void dbc_net_disconnect(struct xhci_dbc *dbc)
{
	struct xhci_dbc_net *p = dbc->priv;

	if (!p || !p->ndev)
		return;

	mutex_lock(&p->state_lock);
	WRITE_ONCE(p->carrier_up, false);
	netif_carrier_off(p->ndev);
	dbc_net_quiesce_locked(p);
	dbc_net_drain_slots_locked(p);
	if (READ_ONCE(p->tx_inflight) == 0)
		netdev_reset_queue(p->ndev);
	mutex_unlock(&p->state_lock);
}

void xhci_dbc_net_quiesce_producers(struct xhci_dbc *dbc)
{
	struct xhci_dbc_net *p = dbc ? dbc->priv : NULL;

	if (!p || !p->ndev)
		return;

	mutex_lock(&p->state_lock);
	WRITE_ONCE(p->carrier_up, false);
	netif_carrier_off(p->ndev);
	dbc_net_quiesce_locked(p);
	mutex_unlock(&p->state_lock);
}

void xhci_dbc_net_drain_after_halt(struct xhci_dbc *dbc)
{
	struct xhci_dbc_net *p = dbc ? dbc->priv : NULL;

	if (!p || !p->ndev)
		return;

	mutex_lock(&p->state_lock);
	WRITE_ONCE(p->carrier_up, false);
	netif_carrier_off(p->ndev);
	dbc_net_quiesce_locked(p);
	dbc_net_drain_slots_locked(p);
	if (READ_ONCE(p->tx_inflight) == 0)
		netdev_reset_queue(p->ndev);
	mutex_unlock(&p->state_lock);
}

bool xhci_dbc_net_ep_has_pending(struct xhci_dbc *dbc, unsigned int direction)
{
	struct xhci_dbc_net *p = dbc ? dbc->priv : NULL;

	if (!p)
		return false;

	if (direction == BULK_IN)
		return (u16)(READ_ONCE(p->rx_prod) - READ_ONCE(p->rx_cons)) > 0;

	return READ_ONCE(p->tx_inflight) > 0;
}

const struct dbc_driver dbc_net_driver = {
	.configure	= dbc_net_configure,
	.disconnect	= dbc_net_disconnect,
};

int xhci_dbc_net_probe(struct xhci_dbc *dbc)
{
	struct net_device *ndev;
	struct xhci_dbc_net *p;
	unsigned int wire_mode;
	int err;

#ifdef XHCI_DBGNET_STANDALONE
	BUILD_BUG_ON(sizeof(struct xhci_dbc) != 720);
	BUILD_BUG_ON(offsetof(struct xhci_dbc, regs) != 24);
	BUILD_BUG_ON(offsetof(struct xhci_dbc, driver) != 704);
	BUILD_BUG_ON(offsetof(struct xhci_dbc, priv) != 712);
	BUILD_BUG_ON(sizeof(struct dbc_ep) != 40);
	BUILD_BUG_ON(sizeof(struct dbc_request) != 104);
	BUILD_BUG_ON(sizeof(struct xhci_ring) != 96);
#endif
	/* Wire ABI shared with host usb_dbc_net.c (and == ETH_HLEN for XDP) */
	BUILD_BUG_ON(sizeof(struct dbc_net_v4_hdr) != 14);
	BUILD_BUG_ON(sizeof(struct dbc_net_v4_hdr) != ETH_HLEN);
	BUILD_BUG_ON(offsetof(struct dbc_net_v4_hdr, len) != 2);
	BUILD_BUG_ON(offsetof(struct dbc_net_v4_hdr, flags) != 6);
	BUILD_BUG_ON(offsetof(struct dbc_net_v4_hdr, gso_size) != 8);
	BUILD_BUG_ON(offsetof(struct dbc_net_v4_hdr, csum_start) != 10);
	BUILD_BUG_ON(offsetof(struct dbc_net_v4_hdr, csum_offset) != 12);
	/* v5 superframe ABI shared with host usb_dbc_net.c */
	BUILD_BUG_ON(sizeof(struct dbc_net_v5_sf_hdr) != 16);
	BUILD_BUG_ON(offsetof(struct dbc_net_v5_sf_hdr, nr_frames) != 4);
	BUILD_BUG_ON(offsetof(struct dbc_net_v5_sf_hdr, total_len) != 8);
	BUILD_BUG_ON(offsetof(struct dbc_net_v5_sf_hdr, seq) != 6);
	BUILD_BUG_ON(offsetof(struct dbc_net_v5_sf_hdr, crc32c) != 12);
	BUILD_BUG_ON(sizeof(struct dbc_net_v5_sub_hdr) != 12);
	BUILD_BUG_ON(offsetof(struct dbc_net_v5_sub_hdr, gso_size) != 6);
	BUILD_BUG_ON(offsetof(struct dbc_net_v5_sub_hdr, csum_offset) != 10);
	BUILD_BUG_ON(DBC_NET_V5_HDRS_LEN % DBC_NET_V5_ALIGN);
	BUILD_BUG_ON(DBC_NET_V5_MAX_SF > DBC_NET_TX_STAGING_SIZE);
	BUILD_BUG_ON(DBC_NET_V5_MAX_SF > TRB_MAX_BUFF_SIZE);

	wire_mode = READ_ONCE(dbc_net_wire_mode_param);
	if (wire_mode != DBC_NET_WIRE_V3 && wire_mode != DBC_NET_WIRE_V4 &&
	    wire_mode != DBC_NET_WIRE_V5) {
		dev_err(dbc->dev,
			"xhci_dbc_net: wire_mode=%u invalid (0=v3, 1=v4, 2=v5)\n",
			wire_mode);
		return -EINVAL;
	}

	ndev = alloc_etherdev(sizeof(*p));
	if (!ndev)
		return -ENOMEM;

	strscpy(ndev->name, "dbc%d", IFNAMSIZ);
	SET_NETDEV_DEV(ndev, dbc->dev);
	eth_hw_addr_random(ndev);

	ndev->netdev_ops = &dbc_netdev_ops;
	ndev->ethtool_ops = &dbc_net_ethtool_ops;
	ndev->flags |= IFF_NOARP;
	ndev->min_mtu = DBC_NET_MIN_MTU;
	ndev->max_mtu = DBC_NET_MAX_MTU;
	ndev->mtu = DBC_NET_DEFAULT_MTU;
	/*
	 * p0-integrity: no NETIF_F_HW_CSUM in v3 or v4. The sender's final L4
	 * checksum is the only end-to-end check on bytes that cross the USB
	 * link, so the stack finishes it before ndo_start_xmit. SG stays
	 * independently selectable. HW_CSUM and the v5 TSO set are wanted from
	 * probe only so register_netdevice() seeds wanted_features with them:
	 * dbc_net_fix_features() strips both unless v5 is latched, and v5 uses
	 * HW_CSUM for TSO skbs alone (non-GSO checksums are finished on TX).
	 */
	ndev->features = NETIF_F_SG | NETIF_F_GRO | NETIF_F_HIGHDMA |
			 NETIF_F_HW_CSUM | DBC_NET_V5_GSO_FEATURES;
	ndev->hw_features = ndev->features;
	xdp_set_features_flag(ndev, NETDEV_XDP_ACT_BASIC |
				    NETDEV_XDP_ACT_REDIRECT |
				    NETDEV_XDP_ACT_NDO_XMIT);
	/*
	 * A local TSO skb (ETH header included) never exceeds one v5 TD, so the
	 * stack builds 64 KiB superframes instead of segmenting in software;
	 * dbc_net_features_check() still segments anything larger (forwarded).
	 */
	netif_set_tso_max_size(ndev, DBC_NET_V5_MAX_L3);

	p = netdev_priv(ndev);
	p->ndev = ndev;
	p->dbc = dbc;
	p->wire_mode = (u8)wire_mode;
	p->v5_crc_mode = READ_ONCE(dbc_net_v5_crc_mode_param) <=
			 DBC_NET_V5_CRC_OFF ?
			 (u8)READ_ONCE(dbc_net_v5_crc_mode_param) :
			 DBC_NET_V5_CRC_FULL;
	p->poll_us = DBC_NET_POLL_MIN_US;
	mutex_init(&p->state_lock);
	spin_lock_init(&p->timer_lock);
	spin_lock_init(&p->tx_lock);
	u64_stats_init(&p->syncp);
	netif_napi_add(ndev, &p->napi, dbc_net_napi_poll);
	hrtimer_setup(&p->poll_tmr, dbc_net_poll_timer, CLOCK_MONOTONIC,
		      HRTIMER_MODE_REL_PINNED);

	err = dbc_net_alloc_rings(p);
	if (err)
		goto err_free_rings;

	dbc->priv = p;
	netif_carrier_off(ndev);

	err = register_netdev(ndev);
	if (err) {
		dbc->priv = NULL;
		goto err_free_rings;
	}

	return 0;

err_free_rings:
	dbc_net_free_rings(p);
	netif_napi_del(&p->napi);
	free_netdev(ndev);
	return err;
}

void xhci_dbc_net_remove(struct xhci_dbc *dbc)
{
	struct xhci_dbc_net *p = dbc->priv;
	struct bpf_prog *old_prog;
	bool hw_halted = (dbc->state == DS_DISABLED);

	if (!p)
		return;

	xhci_dbc_net_quiesce_producers(dbc);
	unregister_netdev(p->ndev);

	if (!hw_halted) {
		dev_err(dbc->dev,
			"DbC hardware failed to halt; retaining DMA buffers until controller reset\n");
		dbc->priv = NULL;
		return;
	}

	mutex_lock(&p->state_lock);
	dbc_net_drain_slots_locked(p);
	if (READ_ONCE(p->tx_inflight) == 0)
		netdev_reset_queue(p->ndev);
	mutex_unlock(&p->state_lock);

	old_prog = rcu_replace_pointer(p->xdp_prog, NULL, true);
	if (old_prog)
		bpf_prog_put(old_prog);

	dbc_net_free_rings(p);
	netif_napi_del(&p->napi);
	dbc->priv = NULL;
	free_netdev(p->ndev);
}

int xhci_dbc_net_init(void)
{
	return 0;
}

void xhci_dbc_net_exit(void)
{
}

#ifdef XHCI_DBGNET_STANDALONE
MODULE_DESCRIPTION("Boylenet zero-copy xhci_dbc_net network frontend");
MODULE_LICENSE("GPL");
#endif
