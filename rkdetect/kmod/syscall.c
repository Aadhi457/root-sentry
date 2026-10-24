/*
 * syscall.c — Active system call table integrity scanner.
 *
 * Compares live entries in sys_call_table against the load-time snapshot
 * captured in baseline.c.
 *
 * Dual-tier anomaly classification:
 *   1. CRITICAL: live pointer lies OUTSIDE kernel text bounds [_stext, _etext].
 *      Indicates an out-of-tree hook or rootkit detour function in vmalloc space.
 *   2. WARNING: live pointer differs from snapshot but remains inside kernel text.
 *      Indicates kernel-internal redirection, dynamic tracepoints, or ftrace hooks.
 *
 * Runs periodically on a delayed workqueue.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/workqueue.h>
#include "rkdetect.h"

static unsigned int syscall_scan_interval_sec = 10;
module_param(syscall_scan_interval_sec, uint, 0444);
MODULE_PARM_DESC(syscall_scan_interval_sec, "Syscall table scan interval in seconds");

static int test_tamper_nr = -1;
module_param(test_tamper_nr, int, 0644);
MODULE_PARM_DESC(test_tamper_nr, "Test injection: simulate hijacked syscall entry NR (-1 to disable)");

static struct delayed_work rkd_syscall_work;

int rkd_syscall_scan(void)
{
	unsigned long live_addr;
	int tampered_count = 0;
	unsigned int i;

	if (!rkd_bl.captured || !rkd_bl.sys_call_table || !rkd_bl.syscall_snapshot) {
		pr_warn(RKD_TAG "syscall scan: baseline not captured, skipping scan\n");
		return 0;
	}

	for (i = 0; i < rkd_bl.syscall_count; i++) {
		bool is_tampered = rkd_baseline_check_entry(i, &live_addr);

		/* Test injection hook for safe automated testing */
		if (test_tamper_nr >= 0 && i == (unsigned int)test_tamper_nr) {
			live_addr = 0xffffffffc0001000UL; /* Module space address outside kernel text */
			is_tampered = true;
		}

		if (is_tampered) {
			unsigned long orig_addr = rkd_bl.syscall_snapshot[i];
			bool outside_text = (live_addr < rkd_bl.text_start ||
					     live_addr >= rkd_bl.text_end);

			if (outside_text) {
				pr_err(RKD_TAG "CRITICAL: syscall %u hijacked! live=%px (OUTSIDE kernel text [%lx-%lx]) original=%px\n",
				       i, (void *)live_addr, rkd_bl.text_start, rkd_bl.text_end,
				       (void *)orig_addr);
			} else {
				pr_warn(RKD_TAG "WARNING: syscall %u modified: live=%px original=%px (within kernel text)\n",
					i, (void *)live_addr, (void *)orig_addr);
			}
			rkd_dispatch_syscall_response(i, live_addr, orig_addr);
			tampered_count++;
		}
	}

	if (tampered_count)
		pr_err(RKD_TAG "syscall scan: %d compromised syscall(s) detected!\n", tampered_count);

	return tampered_count;
}

static void rkd_syscall_work_fn(struct work_struct *work)
{
	rkd_syscall_scan();
	schedule_delayed_work(&rkd_syscall_work, syscall_scan_interval_sec * HZ);
}

int rkd_syscall_init(void)
{
	if (!rkd_bl.captured) {
		pr_err(RKD_TAG "syscall scanner: cannot start without baseline\n");
		return -EINVAL;
	}

	INIT_DELAYED_WORK(&rkd_syscall_work, rkd_syscall_work_fn);
	schedule_delayed_work(&rkd_syscall_work, syscall_scan_interval_sec * HZ);

	pr_info(RKD_TAG "syscall table scanner started, scanning every %u s\n", syscall_scan_interval_sec);
	return 0;
}

void rkd_syscall_exit(void)
{
	cancel_delayed_work_sync(&rkd_syscall_work);
	pr_info(RKD_TAG "syscall table scanner stopped\n");
}
