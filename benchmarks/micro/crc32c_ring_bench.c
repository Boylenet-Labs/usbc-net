// SPDX-License-Identifier: MIT
/*
 * USB-C Phase 4 (10 Gbps wire-rate) TX-prep micro-benchmarks.
 *
 * Userspace models of the per-superframe costs the Phase 4 kernel RFC
 * (docs/benchmarks.md) ranks:
 *
 *   1. CRC32C over a 64 KiB v5 superframe: portable slice-by-8, SSE4.2
 *      single-stream crc32q, and SSE4.2 3-way interleave with a PCLMULQDQ
 *      stream combine. Runtime dispatch; the portable path always builds.
 *   2. Descriptor ring: spinlocked ring (models xhci-dbgnet tx_lock) vs a
 *      lockless single-producer/single-consumer ring, 1 thread and 2 threads.
 *   3. TX prep: memcpy of 16 x 4 KiB page fragments into a 64 KiB staging
 *      slot (today's skb_copy_bits bounce) vs building a 17-entry
 *      scatter-gather descriptor list (urb->sg / chained TRBs).
 *   4. Pipeline: producer (ndo_start_xmit) -> ring -> consumer (TX
 *      completion) with the copy inside the lock (today), copy outside a
 *      lockless ring, SG prep, and SG prep + CRC32C trailer.
 *
 * Output: one JSON object on stdout (schema bd-usbc-phase4-bench/v1).
 * Exit codes: 0 ok, 2 usage, 3 self-test / ring-order failure, 4 alloc.
 *
 * Build: cc -O2 -Wall -Wextra -Werror -std=gnu11 -pthread
 *        [-DBD_FORCE_PORTABLE] crc32c_ring_bench.c -o crc32c_ring_bench
 * BD_SELFTEST_MUTANT swaps the polynomial so the self-test must fail
 * (negative control for the test suite).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(__x86_64__) && !defined(BD_FORCE_PORTABLE)
#define BD_HAVE_X86 1
#include <nmmintrin.h>
#include <wmmintrin.h>
#else
#define BD_HAVE_X86 0
#endif

#ifdef BD_SELFTEST_MUTANT
#define CRC32C_POLY 0xEDB88320u /* CRC-32 (IEEE), deliberately wrong */
#else
#define CRC32C_POLY 0x82F63B78u /* Castagnoli, reflected */
#endif

#define SUPERFRAME_BYTES 65536u
#define SUBFRAME_BYTES 4096u
#define SUBFRAMES_PER_SF (SUPERFRAME_BYTES / SUBFRAME_BYTES)
#define V5_HDR_BYTES 16u
#define OPS_RING_SLOTS 1024u
#define PIPE_RING_SLOTS 64u
#define HW3_MIN_LEN 1024u

/* ------------------------------------------------------------------ util */

static inline uint64_t now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static inline void cpu_relax(void)
{
#if defined(__x86_64__) || defined(__i386__)
	__builtin_ia32_pause();
#else
	atomic_signal_fence(memory_order_seq_cst);
#endif
}

static void *xalloc(size_t sz)
{
	void *p = aligned_alloc(64, (sz + 63u) & ~(size_t)63u);

	if (!p) {
		fprintf(stderr, "alloc %zu failed\n", sz);
		exit(4);
	}
	memset(p, 0, sz);
	return p;
}

static uint64_t rng_state = 0x9E3779B97F4A7C15ull;

static uint64_t rng64(void)
{
	uint64_t x = rng_state;

	x ^= x << 13;
	x ^= x >> 7;
	x ^= x << 17;
	rng_state = x;
	return x;
}

static void fill_random(uint8_t *p, size_t n)
{
	for (size_t i = 0; i < n; i++)
		p[i] = (uint8_t)(rng64() >> 56);
}

/* ------------------------------------------------------- CRC32C portable */

static uint32_t crc_tab[8][256];

static void crc_tab_init(void)
{
	for (uint32_t n = 0; n < 256; n++) {
		uint32_t c = n;

		for (int k = 0; k < 8; k++)
			c = (c & 1u) ? (c >> 1) ^ CRC32C_POLY : c >> 1;
		crc_tab[0][n] = c;
	}
	for (uint32_t n = 0; n < 256; n++)
		for (int t = 1; t < 8; t++)
			crc_tab[t][n] = (crc_tab[t - 1][n] >> 8) ^
					crc_tab[0][crc_tab[t - 1][n] & 0xffu];
}

/* zlib convention: crc32c(0, buf, len) is the standard CRC32C. */
static uint32_t crc32c_sw(uint32_t crc, const uint8_t *p, size_t len)
{
	crc = ~crc;
	while (len && ((uintptr_t)p & 7u)) {
		crc = (crc >> 8) ^ crc_tab[0][(crc ^ *p++) & 0xffu];
		len--;
	}
	while (len >= 8) {
		uint64_t w;

		memcpy(&w, p, 8);
		w ^= crc;
		crc = crc_tab[7][w & 0xff] ^ crc_tab[6][(w >> 8) & 0xff] ^
		      crc_tab[5][(w >> 16) & 0xff] ^ crc_tab[4][(w >> 24) & 0xff] ^
		      crc_tab[3][(w >> 32) & 0xff] ^ crc_tab[2][(w >> 40) & 0xff] ^
		      crc_tab[1][(w >> 48) & 0xff] ^ crc_tab[0][w >> 56];
		p += 8;
		len -= 8;
	}
	while (len--)
		crc = (crc >> 8) ^ crc_tab[0][(crc ^ *p++) & 0xffu];
	return ~crc;
}

/*
 * GF(2) arithmetic modulo the CRC polynomial, reflected representation
 * (bit 31 = x^0, bit 30 = x^1, ...), as in zlib's crc32_combine.
 */
static uint32_t multmodp(uint32_t a, uint32_t b)
{
	uint32_t m = 1u << 31, p = 0;

	for (;;) {
		if (a & m) {
			p ^= b;
			if ((a & (m - 1u)) == 0)
				break;
		}
		m >>= 1;
		b = (b & 1u) ? (b >> 1) ^ CRC32C_POLY : b >> 1;
	}
	return p;
}

/* x^n mod P */
static uint32_t xnmodp(uint64_t n)
{
	uint32_t r = 1u << 31, sq = 1u << 30; /* r = x^0, sq = x^1 */

	while (n) {
		if (n & 1u)
			r = multmodp(sq, r);
		sq = multmodp(sq, sq);
		n >>= 1;
	}
	return r;
}

/* crc(A || B) from crc(A), crc(B), len(B) */
static uint32_t crc32c_combine_sw(uint32_t crc_a, uint32_t crc_b, size_t len_b)
{
	return multmodp(xnmodp((uint64_t)len_b * 8u), crc_a) ^ crc_b;
}

/* -------------------------------------------------- CRC32C SSE4.2/PCLMUL */

static int have_sse42, have_pclmul;

#if BD_HAVE_X86
__attribute__((target("sse4.2")))
static uint32_t crc32c_hw_raw(uint32_t crc, const uint8_t *p, size_t len)
{
	uint64_t c = crc;

	while (len && ((uintptr_t)p & 7u)) {
		c = _mm_crc32_u8((uint32_t)c, *p++);
		len--;
	}
	while (len >= 8) {
		uint64_t w;

		memcpy(&w, p, 8);
		c = _mm_crc32_u64(c, w);
		p += 8;
		len -= 8;
	}
	while (len--)
		c = _mm_crc32_u8((uint32_t)c, *p++);
	return (uint32_t)c;
}

__attribute__((target("sse4.2")))
static uint32_t crc32c_hw1(uint32_t crc, const uint8_t *p, size_t len)
{
	return ~crc32c_hw_raw(~crc, p, len);
}

/*
 * Shift constant for a len-byte stream: crc32q(0, clmul(a, k)) equals
 * a * x^(8*len) mod P when k = x^(8*len - 33) mod P (the 63-bit carry-less
 * product sits one bit low in the 64-bit reflected lane, and crc32q
 * multiplies by x^32). Cached per length: lengths repeat per superframe.
 */
#define SHIFT_CACHE 16u
static struct {
	size_t len;
	uint32_t k;
} shift_cache[SHIFT_CACHE];

static uint32_t shift_const(size_t len)
{
	unsigned int h = (unsigned int)((len * 2654435761u) >> 7) % SHIFT_CACHE;

	if (shift_cache[h].len != len) {
		shift_cache[h].k = xnmodp((uint64_t)len * 8u - 33u);
		shift_cache[h].len = len;
	}
	return shift_cache[h].k;
}

__attribute__((target("sse4.2,pclmul")))
static uint32_t crc32c_combine_clmul(uint32_t crc_a, uint32_t crc_b, size_t len_b)
{
	__m128i prod = _mm_clmulepi64_si128(_mm_cvtsi32_si128((int)crc_a),
					    _mm_cvtsi32_si128((int)shift_const(len_b)),
					    0x00);

	return (uint32_t)_mm_crc32_u64(0, (uint64_t)_mm_cvtsi128_si64(prod)) ^ crc_b;
}

/* Three independent crc32q chains (hides the 3-cycle latency), combined. */
__attribute__((target("sse4.2,pclmul")))
static uint32_t crc32c_hw3(uint32_t crc, const uint8_t *p, size_t len)
{
	size_t chunk, i;
	uint64_t a, b, c;
	const uint8_t *pa, *pb, *pc;
	uint32_t ca, cb, cc;

	if (len < HW3_MIN_LEN)
		return crc32c_hw1(crc, p, len);
	chunk = (len / 3u) & ~(size_t)7u;
	pa = p;
	pb = p + chunk;
	pc = p + 2u * chunk;
	a = ~crc;
	b = 0xffffffffu;
	c = 0xffffffffu;
	for (i = 0; i < chunk; i += 8) {
		uint64_t wa, wb, wc;

		memcpy(&wa, pa + i, 8);
		memcpy(&wb, pb + i, 8);
		memcpy(&wc, pc + i, 8);
		a = _mm_crc32_u64(a, wa);
		b = _mm_crc32_u64(b, wb);
		c = _mm_crc32_u64(c, wc);
	}
	ca = ~(uint32_t)a;
	cb = ~(uint32_t)b;
	cc = ~crc32c_hw_raw((uint32_t)c, pc + chunk, len - 3u * chunk);
	ca = crc32c_combine_clmul(ca, cb, chunk);
	return crc32c_combine_clmul(ca, cc, len - 2u * chunk);
}

static void cpu_features(void)
{
	__builtin_cpu_init();
	have_sse42 = __builtin_cpu_supports("sse4.2");
	have_pclmul = __builtin_cpu_supports("pclmul");
}
#else
static void cpu_features(void)
{
	have_sse42 = 0;
	have_pclmul = 0;
}
#endif

typedef uint32_t (*crc_fn)(uint32_t, const uint8_t *, size_t);

struct crc_impl {
	const char *name;
	crc_fn fn;
	int available;
};

static struct crc_impl crc_impls[3];

static void crc_impls_init(void)
{
	crc_impls[0] = (struct crc_impl){ "sw_slice8", crc32c_sw, 1 };
#if BD_HAVE_X86
	crc_impls[1] = (struct crc_impl){ "hw_sse42_1way", crc32c_hw1, have_sse42 };
	crc_impls[2] = (struct crc_impl){ "hw_sse42_3way_pclmul", crc32c_hw3,
					  have_sse42 && have_pclmul };
#else
	crc_impls[1] = (struct crc_impl){ "hw_sse42_1way", NULL, 0 };
	crc_impls[2] = (struct crc_impl){ "hw_sse42_3way_pclmul", NULL, 0 };
#endif
}

static crc_fn best_crc(const char **name)
{
	for (int i = 2; i >= 0; i--)
		if (crc_impls[i].available) {
			*name = crc_impls[i].name;
			return crc_impls[i].fn;
		}
	*name = crc_impls[0].name;
	return crc32c_sw;
}

/* ------------------------------------------------------------- self-test */

/* Report the first few self-test failures only. */
#define ST_FAIL(...)                                   \
	do {                                           \
		if (st_errs++ < 8)                     \
			fprintf(stderr, __VA_ARGS__);  \
		ok = 0;                                \
	} while (0)

static int selftest(unsigned int *cross_checks, uint32_t *check_out)
{
	unsigned int st_errs = 0;
	static const uint8_t vec[] = "123456789";
	static const size_t lens[] = { 0, 1, 7, 8, 9, 23, 24, 25, 1023, 1024,
				       1025, 4096, 9000, 65535, 65536, 65536 + 13 };
	uint8_t *buf = xalloc(65536 + 64);
	int ok = 1;

	*check_out = crc32c_sw(0, vec, 9);
	for (int i = 0; i < 3; i++) {
		if (!crc_impls[i].available)
			continue;
		if (crc_impls[i].fn(0, vec, 9) != 0xE3069283u) {
			ST_FAIL("selftest: %s check value 0x%08x\n",
				crc_impls[i].name, crc_impls[i].fn(0, vec, 9));
		}
	}
	*cross_checks = 0;
	for (size_t li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {
		for (size_t off = 0; off < 3; off++) {
			size_t n = lens[li];
			uint32_t ref, ra, rb;

			fill_random(buf, 65536 + 64);
			ref = crc32c_sw(0, buf + off, n);
			for (int i = 1; i < 3; i++) {
				if (!crc_impls[i].available)
					continue;
				if (crc_impls[i].fn(0, buf + off, n) != ref) {
					ST_FAIL("selftest: %s len %zu off %zu\n",
						crc_impls[i].name, n, off);
				}
				(*cross_checks)++;
			}
			/* chaining + software combine */
			ra = crc32c_sw(0, buf + off, n / 2);
			rb = crc32c_sw(0, buf + off + n / 2, n - n / 2);
			if (crc32c_sw(ra, buf + off + n / 2, n - n / 2) != ref ||
			    crc32c_combine_sw(ra, rb, n - n / 2) != ref) {
				ST_FAIL("selftest: chain/combine len %zu\n", n);
			}
			(*cross_checks)++;
		}
	}
	free(buf);
	return ok;
}

/* ---------------------------------------------------------- CRC timing */

static double time_crc_gbps(crc_fn fn, const uint8_t *buf, size_t ws,
			    uint64_t target_ns, uint32_t *sink)
{
	uint64_t bytes = 0, t0, t;
	size_t off = 0;
	uint32_t acc = 0;

	t0 = now_ns();
	do {
		for (int i = 0; i < 64; i++) {
			acc ^= fn(acc, buf + off, SUPERFRAME_BYTES);
			bytes += SUPERFRAME_BYTES;
			off += SUPERFRAME_BYTES;
			if (off + SUPERFRAME_BYTES > ws)
				off = 0;
		}
		t = now_ns();
	} while (t - t0 < target_ns);
	*sink ^= acc;
	return (double)bytes / (double)(t - t0);
}

/* ----------------------------------------------------------------- rings */

struct spsc {
	_Alignas(64) _Atomic uint64_t head; /* producer-owned */
	uint64_t tail_cache;
	_Alignas(64) _Atomic uint64_t tail; /* consumer-owned */
	uint64_t head_cache;
	_Alignas(64) uint64_t mask;
	uint64_t *slot;
};

static inline int spsc_push(struct spsc *r, uint64_t v)
{
	uint64_t h = atomic_load_explicit(&r->head, memory_order_relaxed);

	if (h - r->tail_cache > r->mask) {
		r->tail_cache = atomic_load_explicit(&r->tail, memory_order_acquire);
		if (h - r->tail_cache > r->mask)
			return 0;
	}
	r->slot[h & r->mask] = v;
	atomic_store_explicit(&r->head, h + 1, memory_order_release);
	return 1;
}

static inline int spsc_pop(struct spsc *r, uint64_t *v)
{
	uint64_t t = atomic_load_explicit(&r->tail, memory_order_relaxed);

	if (t == r->head_cache) {
		r->head_cache = atomic_load_explicit(&r->head, memory_order_acquire);
		if (t == r->head_cache)
			return 0;
	}
	*v = r->slot[t & r->mask];
	atomic_store_explicit(&r->tail, t + 1, memory_order_release);
	return 1;
}

struct locked {
	pthread_spinlock_t lock;
	uint64_t head, tail, mask;
	uint64_t *slot;
	_Alignas(64) uint64_t spins; /* consumer-side contention count */
};

static inline void lk_lock(struct locked *r, uint64_t *spins)
{
	while (pthread_spin_trylock(&r->lock)) {
		(*spins)++;
		cpu_relax();
	}
}

/* Caller holds the lock. */
static inline int lk_push_locked(struct locked *r, uint64_t v)
{
	if (r->head - r->tail > r->mask)
		return 0;
	r->slot[r->head++ & r->mask] = v;
	return 1;
}

static inline int lk_push(struct locked *r, uint64_t v, uint64_t *spins)
{
	int ok;

	lk_lock(r, spins);
	ok = lk_push_locked(r, v);
	pthread_spin_unlock(&r->lock);
	return ok;
}

static inline int lk_pop(struct locked *r, uint64_t *v, uint64_t *spins)
{
	int ok = 0;

	lk_lock(r, spins);
	if (r->tail != r->head) {
		*v = r->slot[r->tail++ & r->mask];
		ok = 1;
	}
	pthread_spin_unlock(&r->lock);
	return ok;
}

static void spsc_init(struct spsc *r, uint64_t slots)
{
	memset(r, 0, sizeof(*r));
	r->mask = slots - 1u;
	r->slot = xalloc(slots * sizeof(uint64_t));
}

static void locked_init(struct locked *r, uint64_t slots)
{
	memset(r, 0, sizeof(*r));
	pthread_spin_init(&r->lock, PTHREAD_PROCESS_PRIVATE);
	r->mask = slots - 1u;
	r->slot = xalloc(slots * sizeof(uint64_t));
}

static void locked_free(struct locked *r)
{
	pthread_spin_destroy(&r->lock);
	free(r->slot);
}

/* ----------------------------------------------------- TX prep models */

struct sg_ent {
	const uint8_t *addr;
	uint32_t len;
	uint32_t flags;
};

struct prep_ctx {
	uint8_t *src;	   /* fragment pool (models skb page frags) */
	size_t src_frags;
	uint8_t *staging;  /* PIPE_RING_SLOTS x 64 KiB coherent bounce */
	struct sg_ent *sg; /* PIPE_RING_SLOTS x (1 + SUBFRAMES_PER_SF) */
	uint8_t hdr[V5_HDR_BYTES];
	crc_fn crc;
};

static inline const uint8_t *frag_at(const struct prep_ctx *c, uint64_t seq, unsigned int f)
{
	return c->src + ((seq * SUBFRAMES_PER_SF + f) % c->src_frags) * SUBFRAME_BYTES;
}

/* Today: header + skb_copy_bits() of every fragment into the slot. */
static inline uint32_t prep_copy(struct prep_ctx *c, uint64_t seq)
{
	uint8_t *dst = c->staging + (seq % PIPE_RING_SLOTS) * (SUPERFRAME_BYTES + V5_HDR_BYTES);

	memcpy(dst, c->hdr, V5_HDR_BYTES);
	for (unsigned int f = 0; f < SUBFRAMES_PER_SF; f++)
		memcpy(dst + V5_HDR_BYTES + (size_t)f * SUBFRAME_BYTES,
		       frag_at(c, seq, f), SUBFRAME_BYTES);
	return dst[V5_HDR_BYTES];
}

/* Phase 4: header entry + one SG entry per page fragment, no byte touched. */
static inline uint32_t prep_sg(struct prep_ctx *c, uint64_t seq)
{
	struct sg_ent *sg = c->sg + (seq % PIPE_RING_SLOTS) * (1u + SUBFRAMES_PER_SF);

	sg[0] = (struct sg_ent){ c->hdr, V5_HDR_BYTES, 0 };
	for (unsigned int f = 0; f < SUBFRAMES_PER_SF; f++)
		sg[1 + f] = (struct sg_ent){ frag_at(c, seq, f), SUBFRAME_BYTES,
					     f + 1u == SUBFRAMES_PER_SF ? 1u : 0u };
	return sg[SUBFRAMES_PER_SF].len;
}

/* Phase 4 + P4: SG prep plus a CRC32C trailer over the fragments. */
static inline uint32_t prep_sg_crc(struct prep_ctx *c, uint64_t seq)
{
	uint32_t crc = 0;

	prep_sg(c, seq);
	for (unsigned int f = 0; f < SUBFRAMES_PER_SF; f++)
		crc = c->crc(crc, frag_at(c, seq, f), SUBFRAME_BYTES);
	return crc;
}

enum pipe_mode { PIPE_LOCKED_COPY, PIPE_LOCKLESS_COPY, PIPE_LOCKLESS_SG, PIPE_LOCKLESS_SG_CRC, PIPE_N };

static const char *const pipe_names[PIPE_N] = {
	"locked_copy_in_cs", "lockless_copy", "lockless_sg", "lockless_sg_crc32c",
};

/* --------------------------------------------------- threaded harness */

struct thr {
	int mode;	/* 0 = ops/locked, 1 = ops/lockless, 2 = pipeline */
	enum pipe_mode pmode;
	uint64_t n;
	struct spsc *sr;
	struct locked *lr;
	struct prep_ctx *pc;
	int cpu;
	uint64_t spins;
	uint64_t sink;
	int order_error;
	_Atomic int *go;
};

static void pin(int cpu)
{
	cpu_set_t set;

	if (cpu < 0)
		return;
	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	(void)sched_setaffinity(0, sizeof(set), &set);
}

static void *producer(void *arg)
{
	struct thr *t = arg;
	uint64_t spins = 0, sink = 0;

	pin(t->cpu);
	while (!atomic_load_explicit(t->go, memory_order_acquire))
		cpu_relax();
	for (uint64_t i = 1; i <= t->n; i++) {
		if (t->mode == 2 && t->pmode == PIPE_LOCKED_COPY) {
			/* xhci-dbgnet today: skb_copy_bits under tx_lock */
			for (;;) {
				lk_lock(t->lr, &spins);
				if (t->lr->head - t->lr->tail <= t->lr->mask) {
					sink += prep_copy(t->pc, i);
					lk_push_locked(t->lr, i);
					pthread_spin_unlock(&t->lr->lock);
					break;
				}
				pthread_spin_unlock(&t->lr->lock);
				cpu_relax();
			}
			continue;
		}
		if (t->mode == 2) {
			/* wait for slot (i % PIPE_RING_SLOTS) to be retired first */
			while (i - atomic_load_explicit(&t->sr->tail, memory_order_acquire) > t->sr->mask)
				cpu_relax();
			if (t->pmode == PIPE_LOCKLESS_COPY)
				sink += prep_copy(t->pc, i);
			else if (t->pmode == PIPE_LOCKLESS_SG)
				sink += prep_sg(t->pc, i);
			else
				sink += prep_sg_crc(t->pc, i);
		}
		if (t->mode == 0) {
			while (!lk_push(t->lr, i, &spins))
				cpu_relax();
		} else {
			while (!spsc_push(t->sr, i))
				cpu_relax();
		}
	}
	t->spins = spins;
	t->sink = sink;
	return NULL;
}

static void *consumer(void *arg)
{
	struct thr *t = arg;
	uint64_t spins = 0, v = 0, expect = 1;
	int use_lock = t->mode == 0 || (t->mode == 2 && t->pmode == PIPE_LOCKED_COPY);

	pin(t->cpu);
	while (!atomic_load_explicit(t->go, memory_order_acquire))
		cpu_relax();
	while (expect <= t->n) {
		int ok = use_lock ? lk_pop(t->lr, &v, &spins) : spsc_pop(t->sr, &v);

		if (!ok) {
			cpu_relax();
			continue;
		}
		if (v != expect)
			t->order_error = 1;
		expect++;
	}
	t->spins = spins;
	return NULL;
}

struct run2 {
	double secs;
	double consumer_spins_per_op;
	int order_error;
};

static struct run2 run_two(int mode, enum pipe_mode pmode, uint64_t n, uint64_t slots,
			   struct prep_ctx *pc, int cpu_p, int cpu_c)
{
	struct spsc sr;
	struct locked lr;
	_Atomic int go = 0;
	struct thr tp = { .mode = mode, .pmode = pmode, .n = n, .sr = &sr, .lr = &lr,
			  .pc = pc, .cpu = cpu_p, .go = &go };
	struct thr tc = tp;
	pthread_t a, b;
	uint64_t t0, t1;
	struct run2 r;

	tc.cpu = cpu_c;
	spsc_init(&sr, slots);
	locked_init(&lr, slots);
	if (pthread_create(&a, NULL, producer, &tp) || pthread_create(&b, NULL, consumer, &tc)) {
		fprintf(stderr, "pthread_create: %s\n", strerror(errno));
		exit(4);
	}
	t0 = now_ns();
	atomic_store_explicit(&go, 1, memory_order_release);
	pthread_join(a, NULL);
	pthread_join(b, NULL);
	t1 = now_ns();
	r.secs = (double)(t1 - t0) / 1e9;
	r.consumer_spins_per_op = (double)tc.spins / (double)n;
	r.order_error = tc.order_error;
	free(sr.slot);
	locked_free(&lr);
	if (tp.sink == 0xdeadbeefcafeull)
		fputc(' ', stderr);
	return r;
}

/* ------------------------------------------------------------------ main */

static void usage(void)
{
	fprintf(stderr,
		"usage: crc32c_ring_bench [--quick] [--selftest] [--cpus P,C]\n"
		"                         [--crc-file PATH]\n");
}

static void print_crc_or_null(const char *key, int avail, double v, const char *sep)
{
	if (avail)
		printf("    \"%s\": %.3f%s\n", key, v, sep);
	else
		printf("    \"%s\": null%s\n", key, sep);
}

static int crc_file(const char *path)
{
	FILE *f = fopen(path, "rb");
	uint8_t *buf;
	long n;

	if (!f) {
		fprintf(stderr, "%s: %s\n", path, strerror(errno));
		return 2;
	}
	fseek(f, 0, SEEK_END);
	n = ftell(f);
	fseek(f, 0, SEEK_SET);
	buf = xalloc((size_t)n + 1u);
	if (n && fread(buf, 1, (size_t)n, f) != (size_t)n) {
		fclose(f);
		free(buf);
		return 2;
	}
	fclose(f);
	printf("{");
	for (int i = 0; i < 3; i++) {
		if (crc_impls[i].available)
			printf("%s\"%s\": \"0x%08x\"", i ? ", " : "", crc_impls[i].name,
			       crc_impls[i].fn(0, buf, (size_t)n));
		else
			printf("%s\"%s\": null", i ? ", " : "", crc_impls[i].name);
	}
	printf(", \"len\": %ld}\n", n);
	free(buf);
	return 0;
}

int main(int argc, char **argv)
{
	int quick = 0, only_selftest = 0, cpu_p = -1, cpu_c = -1;
	const char *crc_path = NULL;
	unsigned int cross = 0;
	uint32_t check = 0, sink = 0;
	int st_ok;

	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--quick")) {
			quick = 1;
		} else if (!strcmp(argv[i], "--selftest")) {
			only_selftest = 1;
		} else if (!strcmp(argv[i], "--cpus") && i + 1 < argc) {
			if (sscanf(argv[++i], "%d,%d", &cpu_p, &cpu_c) != 2) {
				usage();
				return 2;
			}
		} else if (!strcmp(argv[i], "--crc-file") && i + 1 < argc) {
			crc_path = argv[++i];
		} else {
			usage();
			return 2;
		}
	}

	crc_tab_init();
	cpu_features();
	crc_impls_init();
	if (crc_path)
		return crc_file(crc_path);

	st_ok = selftest(&cross, &check);
	if (only_selftest || !st_ok) {
		printf("{\"schema\": \"bd-usbc-phase4-bench/v1\", \"selftest\": "
		       "{\"crc32c_check_123456789\": \"0x%08x\", \"pass\": %s, "
		       "\"cross_checks\": %u, \"hw_crc\": %s, \"pclmul\": %s}}\n",
		       check, st_ok ? "true" : "false", cross,
		       have_sse42 ? "true" : "false", have_pclmul ? "true" : "false");
		return st_ok ? 0 : 3;
	}

	const uint64_t crc_ns = quick ? 30000000ull : 400000000ull;
	const uint64_t ops = quick ? 500000ull : 20000000ull;
	const uint64_t pipe_n = quick ? 4000ull : 150000ull;
	const size_t ws = (size_t)(quick ? 8u : 64u) << 20;
	uint8_t *src = xalloc(ws);
	double crc_gbps[3] = { 0, 0, 0 };
	const char *best_name;
	crc_fn bestfn = best_crc(&best_name);
	int order_error = 0;

	fill_random(src, ws);

	/* 1. CRC32C over a hot 64 KiB superframe, plus best impl walking ws */
	for (int i = 0; i < 3; i++)
		if (crc_impls[i].available)
			crc_gbps[i] = time_crc_gbps(crc_impls[i].fn, src, SUPERFRAME_BYTES,
						    crc_ns, &sink);
	double crc_cold = time_crc_gbps(bestfn, src, ws, crc_ns, &sink);

	/* 2a. single-thread uncontended enqueue+dequeue pair cost */
	struct spsc sr;
	struct locked lr;
	uint64_t spins = 0, v = 0, t0, t1;

	spsc_init(&sr, OPS_RING_SLOTS);
	locked_init(&lr, OPS_RING_SLOTS);
	t0 = now_ns();
	for (uint64_t i = 1; i <= ops; i++) {
		lk_push(&lr, i, &spins);
		lk_pop(&lr, &v, &spins);
		if (v != i)
			order_error = 1;
	}
	t1 = now_ns();
	double lk_1t = (double)(t1 - t0) / (double)ops;

	t0 = now_ns();
	for (uint64_t i = 1; i <= ops; i++) {
		spsc_push(&sr, i);
		spsc_pop(&sr, &v);
		if (v != i)
			order_error = 1;
	}
	t1 = now_ns();
	double ll_1t = (double)(t1 - t0) / (double)ops;

	free(sr.slot);
	locked_free(&lr);

	/* 2b. two-thread producer/consumer */
	struct run2 lk2 = run_two(0, PIPE_N, ops, OPS_RING_SLOTS, NULL, cpu_p, cpu_c);
	struct run2 ll2 = run_two(1, PIPE_N, ops, OPS_RING_SLOTS, NULL, cpu_p, cpu_c);

	order_error |= lk2.order_error | ll2.order_error;

	/* 3. single-thread prep cost per superframe */
	struct prep_ctx pc = {
		.src = src,
		.src_frags = ws / SUBFRAME_BYTES,
		.staging = xalloc((size_t)PIPE_RING_SLOTS * (SUPERFRAME_BYTES + V5_HDR_BYTES)),
		.sg = xalloc(sizeof(struct sg_ent) * PIPE_RING_SLOTS * (1u + SUBFRAMES_PER_SF)),
		.hdr = { 0x55, 0x44 } /* v5 magic (v3 0x42, v4 0x43) */,
		.crc = bestfn,
	};
	uint64_t prep_n = quick ? 2000ull : 40000ull, acc = 0;

	t0 = now_ns();
	for (uint64_t i = 0; i < prep_n; i++)
		acc += prep_copy(&pc, i);
	t1 = now_ns();
	double copy_ns = (double)(t1 - t0) / (double)prep_n;

	t0 = now_ns();
	for (uint64_t i = 0; i < prep_n * 16u; i++)
		acc += prep_sg(&pc, i);
	t1 = now_ns();
	double sg_ns = (double)(t1 - t0) / (double)(prep_n * 16u);
	sink ^= (uint32_t)acc;

	/* 4. pipeline */
	struct run2 pipe[PIPE_N];

	for (int m = 0; m < PIPE_N; m++) {
		pipe[m] = run_two(2, (enum pipe_mode)m, pipe_n,
				  PIPE_RING_SLOTS, &pc, cpu_p, cpu_c);
		order_error |= pipe[m].order_error;
	}

	printf("{\n  \"schema\": \"bd-usbc-phase4-bench/v1\",\n");
	printf("  \"build\": {\"x86_intrinsics\": %s, \"hw_crc\": %s, \"pclmul\": %s},\n",
	       BD_HAVE_X86 ? "true" : "false", have_sse42 ? "true" : "false",
	       have_pclmul ? "true" : "false");
	printf("  \"params\": {\"quick\": %s, \"superframe_bytes\": %u, \"subframe_bytes\": %u, "
	       "\"subframes_per_superframe\": %u, \"v5_hdr_bytes\": %u, \"ops_ring_slots\": %u, "
	       "\"pipe_ring_slots\": %u, \"ring_ops\": %llu, \"pipeline_superframes\": %llu, "
	       "\"working_set_bytes\": %zu, \"cpus\": [%d, %d]},\n",
	       quick ? "true" : "false", SUPERFRAME_BYTES, SUBFRAME_BYTES, SUBFRAMES_PER_SF,
	       V5_HDR_BYTES, OPS_RING_SLOTS, PIPE_RING_SLOTS, (unsigned long long)ops,
	       (unsigned long long)pipe_n, ws, cpu_p, cpu_c);
	printf("  \"selftest\": {\"crc32c_check_123456789\": \"0x%08x\", \"pass\": true, "
	       "\"cross_checks\": %u, \"ring_order_ok\": %s},\n",
	       check, cross, order_error ? "false" : "true");
	printf("  \"crc32c_gb_per_s\": {\n");
	print_crc_or_null(crc_impls[0].name, 1, crc_gbps[0], ",");
	print_crc_or_null(crc_impls[1].name, crc_impls[1].available, crc_gbps[1], ",");
	print_crc_or_null(crc_impls[2].name, crc_impls[2].available, crc_gbps[2], ",");
	printf("    \"best_impl\": \"%s\",\n", best_name);
	printf("    \"best_working_set\": %.3f\n  },\n", crc_cold);
	printf("  \"ring\": {\"locked_spin_1t_ns_per_pair\": %.3f, "
	       "\"lockless_spsc_1t_ns_per_pair\": %.3f, \"locked_spin_2t_mops\": %.3f, "
	       "\"lockless_spsc_2t_mops\": %.3f, \"locked_spin_2t_consumer_spins_per_op\": %.4f},\n",
	       lk_1t, ll_1t, (double)ops / lk2.secs / 1e6, (double)ops / ll2.secs / 1e6,
	       lk2.consumer_spins_per_op);
	printf("  \"prep\": {\"memcpy_ns_per_superframe\": %.1f, \"sg_ns_per_superframe\": %.2f, "
	       "\"memcpy_gb_per_s\": %.3f},\n",
	       copy_ns, sg_ns, (double)SUPERFRAME_BYTES / copy_ns);
	printf("  \"pipeline\": {\n");
	for (int m = 0; m < PIPE_N; m++) {
		double sfps = (double)pipe_n / pipe[m].secs;

		printf("    \"%s\": {\"superframes_per_s\": %.1f, \"gbit_per_s\": %.3f, "
		       "\"consumer_spins_per_op\": %.4f}%s\n",
		       pipe_names[m], sfps, sfps * SUPERFRAME_BYTES * 8.0 / 1e9,
		       pipe[m].consumer_spins_per_op, m + 1 < PIPE_N ? "," : "");
	}
	printf("  },\n  \"sink\": %u\n}\n", sink & 1u);

	free(pc.staging);
	free(pc.sg);
	free(src);
	return order_error ? 3 : 0;
}
