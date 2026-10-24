obj-m += rkdetect.o
rkdetect-objs := main.o symbols.o baseline.o process.o canary.o syscall.o response.o

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD  := $(shell pwd)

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
	sudo dmesg -w | grep --line-buffered rkdetect

.PHONY: all clean load unload reload log
