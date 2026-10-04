// SPDX-License-Identifier: GPL-2.0
/*
 * baseline.c — sys_call_table snapshot + _stext/_etext bounds
 *
 * Captures a copy of the first RKD_MAX_SYSCALLS entries from the live
 * sys_call_table at module load time.  The snapshot is used by later
 * integrity checks to detect pointer replacements (sys_call_table
 * hooking, as used by rootkits like Diamorphine and Reptile).
 *
 * Design note: whole-.text hashing is deliberately NOT used because
 * the kernel patches its own text at runtime (alternatives, ftrace,
 * jump labels, kprobes), which would produce constant false positives.
 * Only syscall-table pointer values are compared.
 *
 * Phase 2 note: rkd_baseline_check_entry() is now called by the
 * chardev ioctl RKD_IOC_CHECK_SCT to perform an on-demand integrity
 * check across all captured entries.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/slab.h>
#include "rkdetect.h"

/**
 * rkd_baseline_capture - resolve and snapshot the sys_call_table
 * @bl: pointer to a caller-allocated rkd_baseline struct
 *
 * Resolves sys_call_table, _stext, and _etext via rkd_lookup_name(),
 * then kmalloc's a snapshot array and copies the live entries in.
 * The caller must call rkd_baseline_release() to free resources.
 *
 * Returns 0 on success, negative errno on failure.
 */
int rkd_baseline_capture(struct rkd_baseline *bl)
{
	void **sct;
	unsigned long stext, etext;
	unsigned int i;

	if (!bl)
		return -EINVAL;

	sct = (void **)rkd_lookup_name("sys_call_table");
	if (!sct) {
		pr_err("rkdetect: could not resolve sys_call_table\n");
		return -EFAULT;
	}

	stext = (unsigned long)rkd_lookup_name("_stext");
	etext = (unsigned long)rkd_lookup_name("_etext");
	if (!stext || !etext) {
		pr_err("rkdetect: could not resolve _stext/_etext\n");
		return -EFAULT;
	}

	bl->snapshot = kmalloc_array(RKD_MAX_SYSCALLS, sizeof(void *),
				     GFP_KERNEL);
	if (!bl->snapshot)
		return -ENOMEM;

	bl->table   = sct;
	bl->entries = RKD_MAX_SYSCALLS;
	bl->stext   = stext;
	bl->etext   = etext;

	for (i = 0; i < RKD_MAX_SYSCALLS; i++)
		bl->snapshot[i] = sct[i];

	pr_info("rkdetect: baseline captured: table=%px text=[%lx-%lx] entries=%u\n",
		bl->table, bl->stext, bl->etext, bl->entries);
	return 0;
}

/**
 * rkd_baseline_release - free resources allocated by rkd_baseline_capture
 * @bl: pointer to the rkd_baseline struct to release
 */
void rkd_baseline_release(struct rkd_baseline *bl)
{
	if (bl && bl->snapshot) {
		kfree(bl->snapshot);
		bl->snapshot = NULL;
	}
}

/**
 * rkd_baseline_check_entry - compare one live entry against snapshot
 * @bl:  baseline to compare against
 * @idx: index into sys_call_table to check
 *
 * An entry is considered "hooked" if the live pointer now points
 * outside the captured _stext.._etext range (i.e., to a kernel module
 * or unmapped memory rather than core kernel text).
 *
 * Returns 1 if the entry appears hooked, 0 if clean.
 */
int rkd_baseline_check_entry(const struct rkd_baseline *bl, unsigned int idx)
{
	unsigned long live;

	if (!bl || !bl->table || !bl->snapshot || idx >= bl->entries)
		return 0;

	live = (unsigned long)bl->table[idx];

	/* Pointer moved outside kernel .text => hooked */
	if (live < bl->stext || live >= bl->etext)
		return 1;

	return 0;
}
