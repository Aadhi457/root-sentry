/*
 * symbols.c — resolve non-exported kernel symbols.
 *
 * Since Linux 5.7, kallsyms_lookup_name() is no longer exported to
 * modules, and sys_call_table is not exported either. The accepted
 * workaround is to register a kprobe *on* kallsyms_lookup_name itself
 * to obtain its address, then call it as a normal function pointer
 * for everything else we need (sys_call_table, _stext, _etext, ...).
 *
 * The kprobe is only a vehicle to get the function's address — we
 * unregister it immediately after reading kp.addr and never let its
 * handler actually fire.
 */

#include <linux/kprobes.h>
#include <linux/module.h>
#include "rkdetect.h"

typedef unsigned long (*kallsyms_lookup_name_t)(const char *name);

static kallsyms_lookup_name_t rkd_kln;

static struct kprobe rkd_kp = {
	.symbol_name = "kallsyms_lookup_name",
};

int rkd_symbols_init(void)
{
	int ret;

	ret = register_kprobe(&rkd_kp);
	if (ret < 0) {
		pr_err(RKD_TAG "register_kprobe failed for kallsyms_lookup_name (%d)\n", ret);
		return ret;
	}

	rkd_kln = (kallsyms_lookup_name_t)rkd_kp.addr;
	unregister_kprobe(&rkd_kp);

	if (!rkd_kln) {
		pr_err(RKD_TAG "kprobe resolved a NULL address\n");
		return -ENOENT;
	}

	pr_info(RKD_TAG "kallsyms_lookup_name resolved at %px\n", (void *)rkd_kln);
	return 0;
}

void rkd_symbols_exit(void)
{
	rkd_kln = NULL;
}

unsigned long rkd_lookup_name(const char *name)
{
	if (!rkd_kln) {
		pr_err(RKD_TAG "rkd_lookup_name(%s) called before symbols_init\n", name);
		return 0;
	}
	return rkd_kln(name);
}
