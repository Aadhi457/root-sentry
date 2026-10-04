/*
 * main.c — module init/exit.
 *
 * Phase 1: resolve symbols, capture baseline.
 * Phase 2 (in progress): hidden process detector running periodically.
 * Response engine still not implemented — lands in Phase 3.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include "rkdetect.h"

static int __init rkdetect_init(void)
{
	int ret;

	pr_info(RKD_TAG "loading (phase 2: baseline + process detector)\n");

	ret = rkd_symbols_init();
	if (ret)
		return ret;

	ret = rkd_baseline_capture();
	if (ret) {
		rkd_symbols_exit();
		return ret;
	}

	ret = rkd_process_init();
	if (ret) {
		rkd_baseline_free();
		rkd_symbols_exit();
		return ret;
	}

	pr_info(RKD_TAG "loaded successfully\n");
	return 0;
}

static void __exit rkdetect_exit(void)
{
	rkd_process_exit();
	rkd_baseline_free();
	rkd_symbols_exit();
	pr_info(RKD_TAG "unloaded\n");
}

module_init(rkdetect_init);
module_exit(rkdetect_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("your-name-here");
MODULE_DESCRIPTION("Kernel-level rootkit detector with tiered response engine (phase 1: baseline capture)");
MODULE_VERSION("0.1.0");
