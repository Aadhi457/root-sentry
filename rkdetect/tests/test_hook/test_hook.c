/*
 * test_hook.c — Synthetic syscall hooking test module.
 *
 * Hooks an unused/designated syscall table slot to point to a dummy module function.
 * Since the dummy function resides in module memory (vmalloc space), this tests
 * both:
 *   1. Modification detection (live != baseline)
 *   2. Boundary violation detection (pointer outside [_stext, _etext])
 *
 * Upon unloading, the original syscall address is restored cleanly.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("RootSentry Test Harness");
MODULE_DESCRIPTION("Synthetic syscall hook test module");
MODULE_VERSION("0.1.0");

/* Target a benign/unused syscall index (e.g., 449) */
#define TARGET_SYSCALL_NR 449

typedef unsigned long (*kallsyms_lookup_name_t)(const char *name);
typedef int (*set_memory_rw_t)(unsigned long addr, int numpages);
typedef int (*set_memory_ro_t)(unsigned long addr, int numpages);

static unsigned long **sys_call_table;
static unsigned long original_syscall;
static bool hook_installed = false;

static struct kprobe kp = {
	.symbol_name = "kallsyms_lookup_name",
};

static asmlinkage long fake_syscall_handler(void)
{
	pr_info("test_hook: fake syscall executed!\n");
	return 0;
}

static int __init test_hook_init(void)
{
	kallsyms_lookup_name_t kln;
	set_memory_rw_t set_rw;
	set_memory_ro_t set_ro;
	int ret;

	ret = register_kprobe(&kp);
	if (ret < 0) {
		pr_err("test_hook: register_kprobe failed (%d)\n", ret);
		return ret;
	}
	kln = (kallsyms_lookup_name_t)kp.addr;
	unregister_kprobe(&kp);

	if (!kln)
		return -ENOENT;

	sys_call_table = (unsigned long **)kln("sys_call_table");
	set_rw = (set_memory_rw_t)kln("set_memory_rw");
	set_ro = (set_memory_ro_t)kln("set_memory_ro");

	if (!sys_call_table || !set_rw || !set_ro) {
		pr_err("test_hook: failed to resolve required symbols\n");
		return -ENOENT;
	}

	original_syscall = (unsigned long)sys_call_table[TARGET_SYSCALL_NR];
	pr_info("test_hook: original syscall[%d] = %px, fake handler = %px\n",
		TARGET_SYSCALL_NR, (void *)original_syscall, (void *)fake_syscall_handler);

	/* Make page writable, overwrite entry, restore write protection */
	set_rw(((unsigned long)&sys_call_table[TARGET_SYSCALL_NR]) & PAGE_MASK, 1);
	sys_call_table[TARGET_SYSCALL_NR] = (unsigned long *)fake_syscall_handler;
	set_ro(((unsigned long)&sys_call_table[TARGET_SYSCALL_NR]) & PAGE_MASK, 1);

	hook_installed = true;
	pr_info("test_hook: syscall %d successfully hooked!\n", TARGET_SYSCALL_NR);
	return 0;
}

static void __exit test_hook_exit(void)
{
	if (hook_installed && sys_call_table) {
		kallsyms_lookup_name_t kln;
		set_memory_rw_t set_rw;
		set_memory_ro_t set_ro;

		register_kprobe(&kp);
		kln = (kallsyms_lookup_name_t)kp.addr;
		unregister_kprobe(&kp);

		if (kln) {
			set_rw = (set_memory_rw_t)kln("set_memory_rw");
			set_ro = (set_memory_ro_t)kln("set_memory_ro");

			if (set_rw && set_ro) {
				set_rw(((unsigned long)&sys_call_table[TARGET_SYSCALL_NR]) & PAGE_MASK, 1);
				sys_call_table[TARGET_SYSCALL_NR] = (unsigned long *)original_syscall;
				set_ro(((unsigned long)&sys_call_table[TARGET_SYSCALL_NR]) & PAGE_MASK, 1);
				pr_info("test_hook: syscall %d restored to original %px\n",
					TARGET_SYSCALL_NR, (void *)original_syscall);
			}
		}
	}
}

module_init(test_hook_init);
module_exit(test_hook_exit);
