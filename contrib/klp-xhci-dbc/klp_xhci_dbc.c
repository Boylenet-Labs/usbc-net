// SPDX-License-Identifier: GPL-2.0-only
/*
 * klp_xhci_dbc.c - Kernel livepatch for xhci_dbc_queue_bulk_tx()
 *
 * Mitigates the permanent 254-TRB (-EBUSY) /dev/ttyDBC0 TX wedge caused by
 * kernel commit 7ee645963075 ("usb: xhci: remove legacy 'num_trbs_free'
 * tracking"), where drivers/usb/host/xhci-dbgcap.c never advances
 * dep->ring->dequeue.
 *
 * Shadow struct layouts below were verified against vmlinux BTF offsets on
 * Ubuntu 7.0.0-44-generic and 7.0.0-48-generic and are strictly enforced at
 * compile time via the BUILD_BUG_ON() offset and size guards inside
 * klp_xhci_dbc_queue_bulk_tx().
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/livepatch.h>
#include <linux/list.h>
#include <linux/io.h>
#include <linux/errno.h>
#include <linux/types.h>

#define KLP_TRBS_PER_SEGMENT	256U
#define KLP_TRB_CYCLE		BIT(0)
#define KLP_TRB_IOC		BIT(5)
#define KLP_TRB_NORMAL_TYPE	(1U << 10)
#define KLP_TRB_LINK_TYPE	(6U << 10)
#define KLP_TRB_TYPE_BITMASK	0xfc00U
#define KLP_TRB_MAX_BUFF_SIZE	65536U
#define KLP_TRB_LEN_MASK	0x1ffffU

union klp_xhci_trb {
	__le32 field[4];
};

struct klp_dbc_regs {
	__le32 capability;
	__le32 doorbell;
};

struct klp_xhci_dbc {
	u8 _pad0[24];
	struct klp_dbc_regs __iomem *regs;
};

struct klp_xhci_segment {
	union klp_xhci_trb *trbs;
	struct klp_xhci_segment *next;
	u8 _pad1[8];
	dma_addr_t dma;
};

struct klp_xhci_ring {
	u8 _pad0[16];
	union klp_xhci_trb *enqueue;
	struct klp_xhci_segment *enq_seg;
	union klp_xhci_trb *dequeue;
	struct klp_xhci_segment *deq_seg;
	u8 _pad1[16];
	u32 cycle_state;
	u32 _pad2;
	unsigned int num_segs;
};

struct klp_dbc_ep {
	u8 _pad0[8];
	struct list_head list_pending;
	struct klp_xhci_ring *ring;
	union {
		struct {
			unsigned int direction:1;
			unsigned int halted:1;
		};
		u32 flags;
	};
};

struct klp_dbc_request {
	u8 _pad0[8];
	unsigned int length;
	dma_addr_t dma;
	u8 _pad1[32];
	struct klp_xhci_dbc *dbc;
	struct list_head list_pending;
	dma_addr_t trb_dma;
	union klp_xhci_trb *trb;
};

static inline dma_addr_t klp_trb_virt_to_dma(struct klp_xhci_segment *seg,
					     union klp_xhci_trb *trb)
{
	unsigned long segment_offset;

	if (!seg || !seg->trbs || !trb || trb < seg->trbs)
		return 0;

	segment_offset = (unsigned long)trb - (unsigned long)seg->trbs;
	if (segment_offset >= ((KLP_TRBS_PER_SEGMENT - 1U) * sizeof(*trb)) ||
	    (segment_offset % sizeof(*trb)) != 0)
		return 0;

	return seg->dma + segment_offset;
}

static inline unsigned int klp_xhci_num_trbs_free(struct klp_xhci_ring *ring)
{
	union klp_xhci_trb *enq;
	struct klp_xhci_segment *enq_seg;
	struct klp_xhci_segment *deq_seg;
	union klp_xhci_trb *deq;
	unsigned int free = 0;
	unsigned int i;

	if (!ring || !ring->enqueue || !ring->enq_seg || !ring->enq_seg->trbs ||
	    !ring->enq_seg->next || !ring->enq_seg->next->trbs ||
	    !ring->dequeue || !ring->deq_seg)
		return 0;

	enq = ring->enqueue;
	enq_seg = ring->enq_seg;
	deq_seg = ring->deq_seg;
	deq = ring->dequeue;

	if ((le32_to_cpu(enq->field[3]) & KLP_TRB_TYPE_BITMASK) == KLP_TRB_LINK_TYPE) {
		enq_seg = enq_seg->next;
		enq = enq_seg->trbs;
	}

	if (enq == deq)
		return ring->num_segs * (KLP_TRBS_PER_SEGMENT - 1U);

	for (i = 0; i <= ring->num_segs; i++) {
		if (!enq_seg || !enq_seg->trbs)
			return 0;
		if (enq_seg == deq_seg && deq >= enq &&
		    deq <= &enq_seg->trbs[KLP_TRBS_PER_SEGMENT - 1U]) {
			free += (unsigned int)(deq - enq);
			break;
		}
		if (enq > &enq_seg->trbs[KLP_TRBS_PER_SEGMENT - 1U])
			return 0;
		free += (unsigned int)(&enq_seg->trbs[KLP_TRBS_PER_SEGMENT - 1U] - enq);
		enq_seg = enq_seg->next;
		if (!enq_seg || !enq_seg->trbs)
			return 0;
		enq = enq_seg->trbs;
	}

	return free;
}

static int klp_xhci_dbc_queue_bulk_tx(struct klp_dbc_ep *dep,
				      struct klp_dbc_request *req)
{
	struct klp_xhci_ring *ring;
	struct klp_dbc_request *first;
	union klp_xhci_trb *start_trb;
	union klp_xhci_trb *next;
	dma_addr_t trb_dma;
	unsigned int num_trbs;
	u32 cycle;
	u32 field3;

	BUILD_BUG_ON(sizeof(union klp_xhci_trb) != 16);
	BUILD_BUG_ON(offsetof(struct klp_dbc_ep, list_pending) != 8);
	BUILD_BUG_ON(offsetof(struct klp_dbc_ep, ring) != 24);
	BUILD_BUG_ON(offsetof(struct klp_dbc_ep, flags) != 32);
	BUILD_BUG_ON(offsetof(struct klp_dbc_request, length) != 8);
	BUILD_BUG_ON(offsetof(struct klp_dbc_request, dma) != 16);
	BUILD_BUG_ON(offsetof(struct klp_dbc_request, dbc) != 56);
	BUILD_BUG_ON(offsetof(struct klp_dbc_request, list_pending) != 64);
	BUILD_BUG_ON(offsetof(struct klp_dbc_request, trb_dma) != 80);
	BUILD_BUG_ON(offsetof(struct klp_dbc_request, trb) != 88);
	BUILD_BUG_ON(offsetof(struct klp_xhci_ring, enqueue) != 16);
	BUILD_BUG_ON(offsetof(struct klp_xhci_ring, enq_seg) != 24);
	BUILD_BUG_ON(offsetof(struct klp_xhci_ring, dequeue) != 32);
	BUILD_BUG_ON(offsetof(struct klp_xhci_ring, deq_seg) != 40);
	BUILD_BUG_ON(offsetof(struct klp_xhci_ring, cycle_state) != 64);
	BUILD_BUG_ON(offsetof(struct klp_xhci_ring, num_segs) != 72);
	BUILD_BUG_ON(offsetof(struct klp_xhci_segment, trbs) != 0);
	BUILD_BUG_ON(offsetof(struct klp_xhci_segment, next) != 8);
	BUILD_BUG_ON(offsetof(struct klp_xhci_segment, dma) != 24);
	BUILD_BUG_ON(offsetof(struct klp_xhci_dbc, regs) != 24);
	BUILD_BUG_ON(offsetof(struct klp_dbc_regs, doorbell) != 4);

	if (!dep || !req || !req->dbc || !req->dbc->regs)
		return -ENODEV;

	ring = dep->ring;
	if (!ring || !ring->enqueue || !ring->enq_seg || !ring->enq_seg->trbs ||
	    !ring->enq_seg->next || !ring->enq_seg->next->trbs ||
	    ring->num_segs != 1U)
		return -EBUSY;

	if (req->length > KLP_TRB_MAX_BUFF_SIZE)
		return -EMSGSIZE;

	num_trbs = DIV_ROUND_UP((req->dma & 0xffffU) + req->length,
				KLP_TRB_MAX_BUFF_SIZE);
	if (num_trbs > 1U)
		return -EMSGSIZE;
	num_trbs = 1U;

	start_trb = ring->enqueue;
	trb_dma = klp_trb_virt_to_dma(ring->enq_seg, start_trb);
	if (trb_dma == 0)
		return -EFAULT;

	if (list_empty(&dep->list_pending)) {
		/* start_trb == ring->enqueue was bounds-checked above. */
		ring->dequeue = ring->enqueue;
		ring->deq_seg = ring->enq_seg;
	} else {
		first = list_first_entry(&dep->list_pending,
					 struct klp_dbc_request, list_pending);
		if (!first->trb ||
		    klp_trb_virt_to_dma(ring->enq_seg, first->trb) == 0)
			return -EFAULT;
		ring->dequeue = first->trb;
		ring->deq_seg = ring->enq_seg;
	}

	if (klp_xhci_num_trbs_free(ring) <= num_trbs)
		return -EBUSY;

	cycle = ring->cycle_state;
	req->trb = start_trb;
	req->trb_dma = trb_dma;

	start_trb->field[0] = cpu_to_le32(lower_32_bits(req->dma));
	start_trb->field[1] = cpu_to_le32(upper_32_bits(req->dma));
	start_trb->field[2] = cpu_to_le32(req->length & KLP_TRB_LEN_MASK);
	start_trb->field[3] = cpu_to_le32(KLP_TRB_NORMAL_TYPE | KLP_TRB_IOC |
					  (cycle ? 0U : KLP_TRB_CYCLE));

	next = ++ring->enqueue;
	if ((le32_to_cpu(next->field[3]) & KLP_TRB_TYPE_BITMASK) == KLP_TRB_LINK_TYPE) {
		next->field[3] ^= cpu_to_le32(KLP_TRB_CYCLE);
		ring->enq_seg = ring->enq_seg->next;
		ring->enqueue = ring->enq_seg->trbs;
		ring->cycle_state ^= 1U;
	}

	wmb();
	field3 = le32_to_cpu(start_trb->field[3]);
	if (cycle)
		field3 |= KLP_TRB_CYCLE;
	else
		field3 &= ~KLP_TRB_CYCLE;
	start_trb->field[3] = cpu_to_le32(field3);

	writel(((u32)(dep->direction & 1U)) << 8, &req->dbc->regs->doorbell);
	return 0;
}

static struct klp_func funcs[] = {
	{
		.old_name = "xhci_dbc_queue_bulk_tx",
		.new_func = klp_xhci_dbc_queue_bulk_tx,
	}, { }
};

static struct klp_object objs[] = {
	{
		/* name being NULL means vmlinux */
		.funcs = funcs,
	}, { }
};

static struct klp_patch patch = {
	.mod = THIS_MODULE,
	.objs = objs,
};

static int __init klp_xhci_dbc_init(void)
{
	return klp_enable_patch(&patch);
}

static void __exit klp_xhci_dbc_exit(void)
{
}

module_init(klp_xhci_dbc_init);
module_exit(klp_xhci_dbc_exit);
MODULE_LICENSE("GPL");
MODULE_INFO(livepatch, "Y");
MODULE_DESCRIPTION("Livepatch for xhci_dbc_queue_bulk_tx ring->dequeue sync (7.0.0-44/48-generic)");
