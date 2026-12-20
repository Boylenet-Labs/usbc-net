# SPDX-License-Identifier: GPL-2.0-only
CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -Werror -std=gnu11 -pthread

.PHONY: all test clean

all: crc32c_ring_bench

crc32c_ring_bench: crc32c_ring_bench.c
	$(CC) $(CFLAGS) $< -o $@

crc32c_ring_bench_portable: crc32c_ring_bench.c
	$(CC) $(CFLAGS) -DBD_FORCE_PORTABLE $< -o $@

test: crc32c_ring_bench crc32c_ring_bench_portable
	./crc32c_ring_bench --selftest
	./crc32c_ring_bench_portable --selftest

clean:
	rm -f crc32c_ring_bench crc32c_ring_bench_portable crc32c_ring_bench_mutant
