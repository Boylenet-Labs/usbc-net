# SPDX-License-Identifier: GPL-2.0-only
CLANG ?= clang
OBJ := xdp_usbc_wormhole.bpf.o

$(OBJ): xdp_usbc_wormhole.bpf.c
	$(CLANG) -target bpf -O2 -g -Wall -Werror -I/usr/include/$(shell gcc -dumpmachine) -c $< -o $@

.PHONY: test clean
test: $(OBJ)
	python3 -m pytest -q test_wormhole.py

clean:
	$(RM) $(OBJ)
