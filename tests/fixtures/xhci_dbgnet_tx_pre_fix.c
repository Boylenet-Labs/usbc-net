/*
 * Pre-tx-classify TX completion path, verbatim from origin/main e4b84c54
 * infra/usbc-kernel-boylenet/src/xhci-dbgnet.c (positive control only:
 * tests/test_usbc_phase2c_tx_burst_and_v4_boot.py replays the live
 * 'unmatched TX event ... comp=1' burst against it). Do not edit.
 */
static void dbc_net_clear_tx_slot_meta(struct dbc_net_tx_slot *slot)
{
	slot->skb = NULL;
	slot->xdpf = NULL;
	slot->payload_bytes = 0;
	slot->total_bytes = 0;
	slot->nr_trbs = 0;
	slot->nr_maps = 0;
	slot->first_dma = 0;
	slot->last_dma = 0;
	slot->is_xdp = false;
	slot->active = false;
	slot->stalled_spurious = false;
}

static void dbc_net_retire_tx_slot(struct xhci_dbc_net *p,
				   struct dbc_net_tx_slot *slot,
				   int budget, bool error,
				   unsigned int *done_pkts,
				   unsigned int *done_bytes)
{
	struct xhci_ring *ring_out = p->dbc->ring_out;
	u8 i;

	for (i = 0; i < slot->nr_trbs; i++)
		dbc_net_inc_deq(ring_out);

	dbc_net_unmap_tx_slot(p, slot);

	if (slot->is_xdp && slot->xdpf) {
		xdp_return_frame(slot->xdpf);
	} else if (slot->skb) {
		(*done_pkts)++;
		(*done_bytes) += slot->payload_bytes;
		if (error) {
			u64_stats_update_begin(&p->syncp);
			p->tx_errors++;
			u64_stats_update_end(&p->syncp);
			if (budget == 0)
				dev_kfree_skb_irq(slot->skb);
			else
				dev_kfree_skb_any(slot->skb);
		} else {
			napi_consume_skb(slot->skb, budget);
		}
	}

	dbc_net_clear_tx_slot_meta(slot);
	p->tx_cons++;
	p->tx_inflight--;
}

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
		net_warn_ratelimited("%s: unmatched TX event trb=%llx comp=%u\n",
				     p->ndev->name, (unsigned long long)trb_dma,
				     comp_code);
		spin_unlock_irqrestore(&p->tx_lock, irq_flags);
		return true;
	}

	/*
	 * Verify every earlier pending slot in [0..match_pos-1] already hit
	 * spurious stall recovery; never prematurely retire uncompleted TDs.
	 */
	for (scan = 0; scan < match_pos; scan++) {
		struct dbc_net_tx_slot *prior =
			&p->tx_slots[(p->tx_cons + scan) & mask];

		if (!prior->stalled_spurious) {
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
		break;
	case COMP_TRB_ERROR:
	case COMP_USB_TRANSACTION_ERROR:
	case COMP_BABBLE_DETECTED_ERROR:
		xfer_err = true;
		break;
	case COMP_STALL_ERROR:
		dep->halted = 1;
		{
			struct dbc_net_tx_slot *mslot =
				&p->tx_slots[(p->tx_cons + match_pos) & mask];
			u32 stalled_len = 0;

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
		bool slot_err = (scan == match_pos) ? xfer_err : false;

		if (!slot->active)
			break;
		dbc_net_retire_tx_slot(p, slot, budget, slot_err,
				       &done_pkts, &done_bytes);
	}

	if (done_pkts > 0) {
		netdev_completed_queue(p->ndev, done_pkts, done_bytes);
		if (!xfer_err) {
			u64_stats_update_begin(&p->syncp);
			p->tx_packets += done_pkts;
			p->tx_bytes += done_bytes;
			u64_stats_update_end(&p->syncp);
		}
	}

	if (!READ_ONCE(p->stopping) && READ_ONCE(p->carrier_up) &&
	    netif_queue_stopped(p->ndev) &&
	    dbc_net_num_trbs_free(ring_out) >= DBC_NET_TX_WAKE_TRBS &&
	    p->tx_inflight < p->tx_count - 8U)
		netif_wake_queue(p->ndev);

	spin_unlock_irqrestore(&p->tx_lock, irq_flags);
	return true;
}
