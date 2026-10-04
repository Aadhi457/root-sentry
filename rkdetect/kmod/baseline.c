/*
 * baseline.c — capture a trusted snapshot at module load time.
 *
 * This only captures. It deliberately does NOT detect anything yet —
 * that's Phase 2 of the roadmap. Keeping capture and detection in
 * separate files/commits makes it easy to unit-test each on its own.
 *
 * IMPORTANT: this baseline is only as trustworthy as the moment it's
 * taken. Load this module as early as possible (modules-load.d) and
 * on a system you already believe is clean — see the "chain of trust"
 * note in docs/NOTES.md.
 */

#include <linux/module.h>
#include <linux/slab.h>
#include <linux/kernel.h>
#include "rkdetect.h"

struct rkd_baseline rkd_bl = {
	.captured = false,
};

/*
 * Adjust this if your kernel's syscall count is higher. There is no
 * portable exported constant for this; __NR_syscall_max / NR_syscalls
 * live in arch headers not meant for external modules. 450 comfortably
 * covers x86_64 kernels through 6.8 as of this writing — verify against
 * /usr/include/asm/unistd_64.h on your target and bump if needed.
 */
#define RKD_MAX_SYSCALLS 450

int rkd_baseline_capture(void)
{
	unsigned long addr;
	unsigned long **table;
	int i;

	addr = rkd_lookup_name("sys_call_table");
	if (!addr) {
		pr_err(RKD_TAG "failed to resolve sys_call_table\n");
		return -ENOENT;
	}
	table = (unsigned long **)addr;

	rkd_bl.text_start = rkd_lookup_name("_stext");
	rkd_bl.text_end   = rkd_lookup_name("_etext");
	if (!rkd_bl.text_start || !rkd_bl.text_end) {
		pr_err(RKD_TAG "failed to resolve _stext/_etext\n");
		return -ENOENT;
	}

	rkd_bl.syscall_snapshot = kmalloc_array(RKD_MAX_SYSCALLS,
						 sizeof(unsigned long),
						 GFP_KERNEL);
	if (!rkd_bl.syscall_snapshot)
		return -ENOMEM;

	for (i = 0; i < RKD_MAX_SYSCALLS; i++)
		rkd_bl.syscall_snapshot[i] = (unsigned long)table[i];

	rkd_bl.sys_call_table = table;
	rkd_bl.syscall_count = RKD_MAX_SYSCALLS;
	rkd_bl.captured = true;

	pr_info(RKD_TAG "baseline captured: table=%px text=[%lx-%lx] entries=%lu\n",
		table, rkd_bl.text_start, rkd_bl.text_end, rkd_bl.syscall_count);

	return 0;
}

void rkd_baseline_free(void)
{
	kfree(rkd_bl.syscall_snapshot);
	rkd_bl.syscall_snapshot = NULL;
	rkd_bl.captured = false;
}

bool rkd_baseline_check_entry(unsigned int nr, unsigned long *live_addr)
{
	unsigned long live;

	if (!rkd_bl.captured || nr >= rkd_bl.syscall_count)
		return false;

	live = (unsigned long)rkd_bl.sys_call_table[nr];
	if (live_addr)
		*live_addr = live;

	return live != rkd_bl.syscall_snapshot[nr];
}
