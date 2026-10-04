// SPDX-License-Identifier: GPL-2.0
/*
 * main.c — rkdetect LKM entry/exit point
 *
 * Initialisation order (each step depends on the previous):
 *   1. rkd_symbols_init()   — resolve kallsyms_lookup_name
 *   2. rkd_baseline_capture() — snapshot sys_call_table
 *   3. rkd_procdet_init()   — allocate process-detector state
 *   4. rkd_chardev_init()   — register /dev/rkdetect
 *
 * Teardown is in strict reverse order.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/init.h>
#include "rkdetect.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("rkdetect project");
MODULE_DESCRIPTION("Kernel-level rootkit detector with tiered response engine");
MODULE_VERSION("0.2.0");  /* Phase 2: chardev + hidden-process detector */

/* Baseline is defined here so chardev.c can access it via extern */
struct rkd_baseline rkd_bl;

/* ------------------------------------------------------------------ */
/* Module init                                                         */
/* ------------------------------------------------------------------ */

static int __init rkdetect_init(void)
{
	int ret;

	pr_info("rkdetect: loading (phase 2: baseline + hidden-process detector)\n");

	/* 1. Symbol resolution */
	ret = rkd_symbols_init();
	if (ret)
		return ret;

	/* 2. sys_call_table baseline */
	ret = rkd_baseline_capture(&rkd_bl);
	if (ret)
		goto err_symbols;

	/* 3. Process detector */
	ret = rkd_procdet_init();
	if (ret)
		goto err_baseline;

	/* 4. Character device */
	ret = rkd_chardev_init();
	if (ret)
		goto err_procdet;

	pr_info("rkdetect: loaded successfully — /dev/%s ready\n", RKD_DEVNAME);
	return 0;

err_procdet:
	rkd_procdet_exit();
err_baseline:
	rkd_baseline_release(&rkd_bl);
err_symbols:
	rkd_symbols_exit();
	return ret;
}

/* ------------------------------------------------------------------ */
/* Module exit                                                         */
/* ------------------------------------------------------------------ */

static void __exit rkdetect_exit(void)
{
	rkd_chardev_exit();
	rkd_procdet_exit();
	rkd_baseline_release(&rkd_bl);
	rkd_symbols_exit();
	pr_info("rkdetect: unloaded\n");
}

module_init(rkdetect_init);
module_exit(rkdetect_exit);
