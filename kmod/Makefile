# SPDX-License-Identifier: GPL-2.0
#
# Makefile — Kbuild wrapper for rkdetect LKM (Phases 1, 2, and 3)
#

obj-m := rkdetect.o

rkdetect-objs := main.o \
                 symbols.o \
                 baseline.o \
                 procdetect.o \
                 moddetect.o \
                 netdetect.o \
                 response.o \
                 chardev.o

KVER  ?= $(shell uname -r)
KDIR  ?= /lib/modules/$(KVER)/build
PWD   := $(shell pwd)

ccflags-y := -Wall \
             -Wmissing-prototypes \
             -Wstrict-prototypes

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean

load:
	sudo insmod rkdetect.ko

unload:
	sudo rmmod rkdetect

reload: unload load

log:
	sudo dmesg | grep rkdetect | tail -30

.PHONY: all clean load unload reload log
