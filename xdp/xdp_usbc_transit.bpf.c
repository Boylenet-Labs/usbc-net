// SPDX-License-Identifier: GPL-2.0-only
/*
 * xdp_usbc_ring_transit.bpf.c - Native XDP DEVMAP L3 IPv4 cut-through forwarder
 *
 * Redirects transit IPv4 frames directly between USB-C ring netdevs
 * (dbc0 <-> dbc1) inside the XDP driver RX path with zero sk_buff allocation
 * and zero userspace crossings.
 *
 * Mandatory safety exceptions passed to Linux stack (XDP_PASS):
 *   1. Non-IPv4 frames (ARP, IPv6, LLDP, etc.)
 *   2. IPv4 frames with IP options (ihl != 5) or IP fragments
 *   3. OSPF & all multicast traffic (224.0.0.0/4) and broadcast
 *   4. Local node loopback (127.0.0.0/8) and node local interface IPs
 *      (checked against local_ips BPF hash map)
 *   5. TTL <= 1 (allows Linux stack to emit ICMP Time Exceeded; prevents loops)
 *   6. Unresolved FIB / non-transit egress interface / hairpin same-ifindex
 */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#ifndef AF_INET
#define AF_INET		2
#endif

#define IP_MF_MASK	0x2000U
#define IP_OFF_MASK	0x1FFFU
#define IP_FRAG_MASK	(IP_MF_MASK | IP_OFF_MASK)

struct {
	__uint(type, BPF_MAP_TYPE_DEVMAP_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, __u32);
} tx_port SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, __u8);
} allowed_egress SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 128);
	__type(key, __be32);
	__type(value, __u8);
} local_ips SEC(".maps");

struct transit_stats {
	__u64 redirected;
	__u64 passed_local;
	__u64 passed_multicast;
	__u64 passed_ttl;
	__u64 passed_fib;
	__u64 passed_other;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct transit_stats);
} xdp_transit_stats SEC(".maps");

static __always_inline struct transit_stats *get_stats(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&xdp_transit_stats, &key);
}

static __always_inline void ip4_dec_ttl_update_csum(struct iphdr *iph)
{
	__u32 csum = bpf_ntohs(iph->check) + 0x0100U;

	csum = (csum & 0xFFFFU) + (csum >> 16);
	if (csum == 0xFFFFU)
		csum = 0;
	iph->ttl--;
	iph->check = bpf_htons((__u16)csum);
}

SEC("xdp")
int xdp_usbc_ring_transit(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	struct ethhdr *eth = data;
	struct iphdr *iph;
	struct transit_stats *st = get_stats();
	struct bpf_fib_lookup fib = {};
	__u32 daddr_host;
	__u32 egress_if;
	long fib_rc;

	if ((void *)(eth + 1) > data_end) {
		if (st)
			st->passed_other++;
		return XDP_PASS;
	}

	if (eth->h_proto != bpf_htons(ETH_P_IP)) {
		if (st)
			st->passed_other++;
		return XDP_PASS;
	}

	iph = (struct iphdr *)(eth + 1);
	if ((void *)(iph + 1) > data_end) {
		if (st)
			st->passed_other++;
		return XDP_PASS;
	}

	/* Guard: IPv4 without IP options and non-fragmented packets only */
	if (iph->version != 4 || iph->ihl != 5 ||
	    (iph->frag_off & bpf_htons(IP_FRAG_MASK))) {
		if (st)
			st->passed_other++;
		return XDP_PASS;
	}

	daddr_host = bpf_ntohl(iph->daddr);

	/* Mandatory guard: OSPF & all multicast 224.0.0.0/4 -> XDP_PASS */
	if ((daddr_host & 0xF0000000U) == 0xE0000000U ||
	    iph->daddr == 0xFFFFFFFFU || iph->daddr == 0U) {
		if (st)
			st->passed_multicast++;
		return XDP_PASS;
	}

	/* Mandatory guard: loopback 127.0.0.0/8 & node local IPs -> XDP_PASS */
	if ((daddr_host & 0xFF000000U) == 0x7F000000U ||
	    bpf_map_lookup_elem(&local_ips, &iph->daddr)) {
		if (st)
			st->passed_local++;
		return XDP_PASS;
	}

	/* Mandatory guard: TTL <= 1 -> XDP_PASS (no loop / allow ICMP expiry) */
	if (iph->ttl <= 1) {
		if (st)
			st->passed_ttl++;
		return XDP_PASS;
	}

	fib.family = AF_INET;
	fib.tos = iph->tos;
	fib.l4_protocol = iph->protocol;
	fib.tot_len = bpf_ntohs(iph->tot_len);
	fib.ifindex = ctx->ingress_ifindex;
	fib.ipv4_src = iph->saddr;
	fib.ipv4_dst = iph->daddr;

	fib_rc = bpf_fib_lookup(ctx, &fib, sizeof(fib), 0);
	if (fib_rc != BPF_FIB_LKUP_RET_SUCCESS) {
		if (st)
			st->passed_fib++;
		return XDP_PASS;
	}

	egress_if = fib.ifindex;

	/* Never hairpin out the ingress port or leave the USB-C ring pair */
	if (egress_if == ctx->ingress_ifindex ||
	    !bpf_map_lookup_elem(&allowed_egress, &egress_if) ||
	    !bpf_map_lookup_elem(&tx_port, &egress_if)) {
		if (st)
			st->passed_fib++;
		return XDP_PASS;
	}

	{
		__u8 orig_dmac[ETH_ALEN];
		__u8 orig_smac[ETH_ALEN];
		__u8 orig_ttl = iph->ttl;
		__sum16 orig_check = iph->check;
		long act;

		__builtin_memcpy(orig_dmac, eth->h_dest, ETH_ALEN);
		__builtin_memcpy(orig_smac, eth->h_source, ETH_ALEN);

		/* Rewrite L2 MACs from FIB result, decrement TTL, update IPv4 checksum */
		__builtin_memcpy(eth->h_dest, fib.dmac, ETH_ALEN);
		__builtin_memcpy(eth->h_source, fib.smac, ETH_ALEN);
		ip4_dec_ttl_update_csum(iph);

		act = bpf_redirect_map(&tx_port, egress_if, XDP_PASS);
		if (act == XDP_REDIRECT) {
			if (st)
				st->redirected++;
			return act;
		}

		/* Restore untouched packet fields if redirect fell back to XDP_PASS */
		__builtin_memcpy(eth->h_dest, orig_dmac, ETH_ALEN);
		__builtin_memcpy(eth->h_source, orig_smac, ETH_ALEN);
		iph->ttl = orig_ttl;
		iph->check = orig_check;
		if (st)
			st->passed_fib++;
		return act;
	}
}

char _license[] SEC("license") = "GPL";
