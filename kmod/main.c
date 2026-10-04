// SPDX-License-Identifier: GPL-2.0
/*
 * main.c — rkdetect LKM entry/exit point
 *
 * Integrated Subsystem Lifecycle (Phases 1, 2, and 3):
 *   1. rkd_symbols_init()   — Dynamic resolution of unexported symbols via kprobe
 *   2. rkd_baseline_capture() — sys_call_table baseline snapshot & text boundary detection
 *   3. rkd_procdet_init()   — Hidden process detector state
 *   4. rkd_moddet_init()    — Hidden kernel module detector state
 *   5. rkd_netdet_init()    — Hidden network socket detector state
 *   6. rkd_response_init()  — Tiered Response Engine (Tier 1/2/3) + Confidence Dispatcher
 *   7. rkd_chardev_init()   — /dev/rkdetect character device & IOCTL router
 *
 * Teardown occurs in strict reverse order to ensure fail-safe cleanup.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/init.h>
#include "rkdetect.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("rkdetect project");
MODULE_DESCRIPTION("Kernel-Level Rootkit Detector with Tiered Response Engine");
MODULE_VERSION("0.3.0"); /* Phase 1 + Phase 2 + Phase 3 (50%+ completion) */

struct rkd_baseline rkd_bl;

static int __init rkdetect_init(void)
{
	int ret;

	pr_info("===================================================================\n");
	pr_info("rkdetect: Initialising Kernel-Level Rootkit Defense System v0.3.0\n");
	pr_info("rkdetect: Road-map status: 50%% milestone (Phases 1, 2, and 3 active)\n");
	pr_info("===================================================================\n");

	/* 1. Symbol resolution */
	ret = rkd_symbols_init();
	if (ret)
		return ret;

	/* 2. Syscall baseline capture */
	ret = rkd_baseline_capture(&rkd_bl);
	if (ret)
		goto err_symbols;

	/* 3. Hidden process detector */
	ret = rkd_procdet_init();
	if (ret)
		goto err_baseline;

	/* 4. Hidden module detector */
	ret = rkd_moddet_init();
	if (ret)
		goto err_procdet;

	/* 5. Hidden network socket detector */
	ret = rkd_netdet_init();
	if (ret)
		goto err_moddet;

	/* 6. Response engine (Alert, Quarantine, Restore) */
	ret = rkd_response_init();
	if (ret)
		goto err_netdet;

	/* 7. Character device & IOCTL channel */
	ret = rkd_chardev_init();
	if (ret)
		goto err_response;

	pr_info("rkdetect: Fully loaded — /dev/%s active and monitoring\n", RKD_DEVNAME);
	return 0;

err_response:
	rkd_response_exit();
err_netdet:
	rkd_netdet_exit();
err_moddet:
	rkd_moddet_exit();
err_procdet:
	rkd_procdet_exit();
err_baseline:
	rkd_baseline_release(&rkd_bl);
err_symbols:
	rkd_symbols_exit();
	return ret;
}

static void __exit rkdetect_exit(void)
{
	pr_info("rkdetect: Initiating shutdown and subsystem release\n");

	rkd_chardev_exit();
	rkd_response_exit();
	rkd_netdet_exit();
	rkd_moddet_exit();
	rkd_procdet_exit();
	rkd_baseline_release(&rkd_bl);
	rkd_symbols_exit();

	pr_info("rkdetect: All subsystems unloaded cleanly\n");
}

module_init(rkdetect_init);
module_exit(rkdetect_exit);
