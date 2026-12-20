// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct route {
	__u32 port[2]; /* native ifindices, including both legs for ECMP */
};

#define MAP(name, kind, capacity, val) struct { \
	__uint(type, BPF_MAP_TYPE_##kind); \
	__uint(max_entries, capacity); \
	__type(key, __u32); \
	__type(value, val); \
} name SEC(".maps")

MAP(routes, HASH, 8, struct route);
MAP(local_ips, HASH, 256, __u32);
MAP(tx_port_map, DEVMAP_HASH, 2, __u32);
MAP(counts, PERCPU_ARRAY, 3, __u64);

enum reason { BYPASS, TRANSIT, NO_PORT };

static __always_inline int count(__u32 reason, int action)
{
	__u64 *n = bpf_map_lookup_elem(&counts, &reason);

	if (n)
		(*n)++;
	return action;
}

static __always_inline int bfd(__be16 port)
{
	return port == bpf_htons(3784) || port == bpf_htons(3785) ||
	       port == bpf_htons(4784) || port == bpf_htons(6784);
}

static __always_inline void dec_ttl(struct iphdr *ip)
{
	/* RFC 1624 Eq. 3, replacing the TTL/protocol word. */
	__u32 old = ((__u32)ip->ttl << 8) | ip->protocol;
	__u32 sum = (0xffff ^ bpf_ntohs(ip->check)) + (0xffff ^ old) + old - 256;

	sum = (sum & 0xffff) + (sum >> 16);
	sum = (sum & 0xffff) + (sum >> 16);
	ip->check = bpf_htons((__u16)~sum);
	ip->ttl--;
}

static __always_inline int forward(struct xdp_md *ctx, void *data, void *end)
{
	/* Both drivers replace DbC framing with synthetic Ethernet before XDP. */
	struct ethhdr *eth = data;
	struct iphdr *ip = data + ETH_HLEN;
	struct bpf_fib_lookup fib = {};
	struct route *r;
	__u32 dst, next_hop_slot, mtu = 0;
	__u16 len;
	int action;

	if ((void *)(ip + 1) > end || eth->h_proto != bpf_htons(ETH_P_IP) ||
	    ip->version != 4 || ip->ihl != 5 || ip->ttl <= 1 ||
	    (ip->frag_off & bpf_htons(0xbfff)) || ip->protocol == 89)
		goto pass;
	len = bpf_ntohs(ip->tot_len);
	if (len < sizeof(*ip) || (void *)ip + len != end)
		goto pass;
	dst = ip->daddr;
	if (bpf_map_lookup_elem(&local_ips, &dst))
		goto pass;
	r = bpf_map_lookup_elem(&routes, &dst);
	if (!r)
		goto pass;
	if (ip->protocol == IPPROTO_TCP || ip->protocol == IPPROTO_UDP) {
		__be16 *ports = (void *)(ip + 1);

		if ((void *)(ports + 2) > end ||
		    len < sizeof(*ip) + (ip->protocol == IPPROTO_TCP ? 20 : 8))
			goto pass;
		fib.sport = ports[0];
		fib.dport = ports[1];
		if (ip->protocol == IPPROTO_TCP ?
		    (fib.sport == bpf_htons(22) || fib.dport == bpf_htons(22)) :
		    (bfd(fib.sport) || bfd(fib.dport)))
			goto pass;
	}

	/* Validate the original header before bypassing the IP stack. */
	__u32 check = 0;
#pragma unroll
	for (int i = 0; i < 10; i++)
		check += ((__u16 *)ip)[i];
	check = (check & 0xffff) + (check >> 16);
	if ((check & 0xffff) + (check >> 16) != 0xffff)
		goto pass;

	fib.family = 2; /* AF_INET */
	fib.ifindex = ctx->ingress_ifindex;
	fib.ipv4_src = ip->saddr;
	fib.ipv4_dst = dst;
	fib.tos = ip->tos;
	fib.l4_protocol = ip->protocol;
	fib.tot_len = len;
	if (bpf_fib_lookup(ctx, &fib, sizeof(fib), BPF_FIB_LOOKUP_SKIP_NEIGH))
		goto pass;
	next_hop_slot = fib.ifindex;
	if (!next_hop_slot || next_hop_slot == ctx->ingress_ifindex ||
	    (next_hop_slot != r->port[0] && next_hop_slot != r->port[1]))
		goto pass;
	/* ARPHRD_NONE has hard_header_len 0. Include synthetic L2 in its MTU. */
	if (bpf_check_mtu(ctx, next_hop_slot, &mtu, 0, 0) ||
	    len + ETH_HLEN > mtu)
		goto pass;
	action = bpf_redirect_map(&tx_port_map, next_hop_slot, 0);
	if (action != XDP_REDIRECT)
		return count(NO_PORT, XDP_PASS);
	dec_ttl(ip);
	return count(TRANSIT, action);
pass:
	return count(BYPASS, XDP_PASS);
}

SEC("xdp")
int usbc_wormhole(struct xdp_md *ctx)
{
	return forward(ctx, (void *)(long)ctx->data, (void *)(long)ctx->data_end);
}

char LICENSE[] SEC("license") = "GPL";
