/*
 * main.c — module init/exit.
 *
 * Phase 1 scope only: resolve symbols, capture baseline, log it,
 * tear down cleanly. No detection, no response engine yet — those
 * land in later phases per the project roadmap (docs/NOTES.md).
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include "rkdetect.h"

static int __init rkdetect_init(void)
{
	int ret;

	pr_info(RKD_TAG "loading (phase 1: baseline only)\n");

	ret = rkd_symbols_init();
	if (ret)
		return ret;

	ret = rkd_baseline_capture();
	if (ret) {
		rkd_symbols_exit();
		return ret;
	}

	pr_info(RKD_TAG "loaded successfully\n");
	return 0;
}

static void __exit rkdetect_exit(void)
{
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
