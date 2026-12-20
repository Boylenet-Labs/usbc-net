// SPDX-License-Identifier: GPL-2.0-only
/* Exercise the production program with deterministic kernel helper results. */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
static void *lookup(void *, const void *);
static long fib_lookup(void *, struct bpf_fib_lookup *, int, int);
static long redirect(void *, __u32, int);
static long check_mtu(void *, int, __u32 *, int, int);
#define bpf_map_lookup_elem lookup
#define bpf_fib_lookup(...) fib_lookup(__VA_ARGS__)
#define bpf_redirect_map redirect
#define bpf_check_mtu check_mtu
#include "xdp_usbc_wormhole.bpf.c"

static struct route allowed = {{7, 8}};
static __u64 counters[3];
static int mode;

static void *lookup(void *map, const void *key)
{
	__u32 k = *(const __u32 *)key;

	if (map == &counts)
		return &counters[k];
	if (map == &local_ips && mode == 1)
		return &allowed;
	if (map == &routes && k == bpf_htonl(0x0affff11))
		return &allowed;
	return NULL;
}

static long fib_lookup(void *ctx, struct bpf_fib_lookup *fib, int size, int flags)
{
	fib->ifindex = mode == 2 ? 9 : mode == 3 ? 7 : 8;
	return mode == 4;
}

static long check_mtu(void *ctx, int idx, __u32 *mtu, int delta, int flags)
{
	*mtu = mode == 5 ? 40 : 1500;
	return 0;
}

static long redirect(void *map, __u32 key, int flags)
{
	return map == &tx_port_map && key == 8 && !flags && mode != 6 ?
		XDP_REDIRECT : XDP_ABORTED;
}

int packet(void *data, int len, int scenario)
{
	struct xdp_md ctx = { .ingress_ifindex = 7 };

	mode = scenario;
	return forward(&ctx, data, data + len);
}
