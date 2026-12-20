# SPDX-License-Identifier: GPL-2.0-only
# Standalone kbuild compile-check Makefile for xhci-dbgnet.o against
# /lib/modules/$(shell uname -r)/build (without building a full kernel tree).

KVER ?= $(shell uname -r)
KDIR ?= /lib/modules/$(KVER)/build

.PHONY: all clean

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) xhci-dbgnet.o

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
