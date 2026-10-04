# SPDX-License-Identifier: GPL-2.0
#
# Makefile — Kbuild wrapper for the rkdetect LKM
#
# Targets:
#   all      build the module (default)
#   clean    remove build artefacts
#   load     insmod rkdetect.ko  (requires root)
#   unload   rmmod  rkdetect     (requires root)
#   reload   unload then load
#   log      show last 30 kernel log lines for rkdetect
#

obj-m := rkdetect.o

rkdetect-objs := main.o \
                 symbols.o \
                 baseline.o \
                 procdetect.o \
                 chardev.o

KVER  ?= $(shell uname -r)
KDIR  ?= /lib/modules/$(KVER)/build
PWD   := $(shell pwd)

# Extra CFLAGS: warn on our own code issues.
# Note: -Wextra and -Werror are intentionally omitted — kernel headers
# contain unused-parameter stubs in inline functions that would trigger
# false errors from those flags during Kbuild.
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
