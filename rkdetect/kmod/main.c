/*
 * main.c — module init/exit coordinator.
 *
 * Phase 1: Symbol resolution & baseline capture.
 * Phase 2: Canary tripwires, cross-view process detector, and active syscall scanner.
 * Phase 3: Weighted confidence scorer & tiered response engine (alert, throttle, freeze, terminate).
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include "rkdetect.h"

static int __init rkdetect_init(void)
{
	int ret;

	pr_info(RKD_TAG "loading (phase 3: baseline + canaries + detectors + response engine)\n");

	ret = rkd_symbols_init();
	if (ret)
		return ret;

	ret = rkd_baseline_capture();
	if (ret) {
		rkd_symbols_exit();
		return ret;
	}

	ret = rkd_response_init();
	if (ret) {
		rkd_baseline_free();
		rkd_symbols_exit();
		return ret;
	}

	ret = rkd_canary_init();
	if (ret) {
		rkd_response_exit();
		rkd_baseline_free();
		rkd_symbols_exit();
		return ret;
	}

	ret = rkd_process_init();
	if (ret) {
		rkd_canary_exit();
		rkd_response_exit();
		rkd_baseline_free();
		rkd_symbols_exit();
		return ret;
	}

	ret = rkd_syscall_init();
	if (ret) {
		rkd_process_exit();
		rkd_canary_exit();
		rkd_response_exit();
		rkd_baseline_free();
		rkd_symbols_exit();
		return ret;
	}

	pr_info(RKD_TAG "loaded successfully with active response engine\n");
	return 0;
}

static void __exit rkdetect_exit(void)
{
	rkd_syscall_exit();
	rkd_process_exit();
	rkd_canary_exit();
	rkd_response_exit();
	rkd_baseline_free();
	rkd_symbols_exit();
	pr_info(RKD_TAG "unloaded cleanly\n");
}

module_init(rkdetect_init);
module_exit(rkdetect_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("RootSentry Team");
MODULE_DESCRIPTION("Kernel-level rootkit detector with tiered response engine");
MODULE_VERSION("0.3.0");
