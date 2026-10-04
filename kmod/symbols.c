// SPDX-License-Identifier: GPL-2.0
/*
 * symbols.c — kprobe-based resolution of kallsyms_lookup_name
 *
 * kallsyms_lookup_name() was unexported from modules in kernel 5.7.
 * We recover its address by registering a kprobe on it (which the
 * kernel resolves for us by looking up symbol_name), reading kp.addr,
 * then immediately unregistering the probe.  The pre_handler is a
 * no-op that never fires in practice; the probe exists solely for
 * address resolution.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/kprobes.h>
#include "rkdetect.h"

typedef unsigned long (*kallsyms_lookup_name_t)(const char *name);

static kallsyms_lookup_name_t rkd_kallsyms_fn;

static int rkd_sym_handler(struct kprobe *p, struct pt_regs *regs)
{
	return 0;
}

static struct kprobe rkd_sym_kp = {
	.symbol_name = "kallsyms_lookup_name",
	.pre_handler = rkd_sym_handler,
};

/**
 * rkd_symbols_init - resolve kallsyms_lookup_name via a temporary kprobe
 *
 * Returns 0 on success, negative errno on failure.
 */
int rkd_symbols_init(void)
{
	int ret;

	ret = register_kprobe(&rkd_sym_kp);
	if (ret < 0) {
		pr_err("rkdetect: register_kprobe(kallsyms_lookup_name) failed: %d\n",
		       ret);
		return ret;
	}

	rkd_kallsyms_fn = (kallsyms_lookup_name_t)rkd_sym_kp.addr;
	unregister_kprobe(&rkd_sym_kp);

	if (!rkd_kallsyms_fn) {
		pr_err("rkdetect: kprobe yielded NULL address for kallsyms_lookup_name\n");
		return -EFAULT;
	}

	pr_info("rkdetect: kallsyms_lookup_name resolved at %px\n",
		(void *)rkd_kallsyms_fn);
	return 0;
}

void rkd_symbols_exit(void)
{
	rkd_kallsyms_fn = NULL;
}

/**
 * rkd_lookup_name - look up a kernel symbol by name
 * @name: symbol name string
 *
 * Returns the symbol address as a void pointer, or NULL if not found
 * or if rkd_symbols_init() has not been called successfully.
 */
void *rkd_lookup_name(const char *name)
{
	unsigned long addr;

	if (!rkd_kallsyms_fn)
		return NULL;

	addr = rkd_kallsyms_fn(name);
	return addr ? (void *)addr : NULL;
}
