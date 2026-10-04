/*
 * process.c — hidden process detection (Phase 2, detector 1).
 *
 * Technique: cross-view diff.
 *
 *   View A: walk the kernel's main process list via for_each_process().
 *           This is the same list rootkits like Diamorphine unlink a
 *           task_struct FROM when hiding a process.
 *
 *   View B: for every PID number up to RKD_PID_MAX, ask the kernel's
 *           PID lookup structure directly via find_task_by_vpid().
 *           This is a DIFFERENT data structure than the list in View A.
 *           A task removed only from the list (not the PID index)
 *           still answers here.
 *
 * Anything present in View B but absent from View A is suspicious.
 *
 * To avoid false positives from processes that legitimately exist only
 * briefly (e.g. a shell spawning a short-lived child), a finding is
 * only logged as CONFIRMED if it appears in two consecutive scans.
 *
 * Runs periodically via a self-rearming delayed_work item, since the
 * scan allocates memory (GFP_KERNEL) and must run in process context,
 * not a hard interrupt/timer context.
 */

#include <linux/module.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/pid.h>
#include <linux/bitops.h>
#include <linux/slab.h>
#include <linux/workqueue.h>
#include <linux/rcupdate.h>
#include "rkdetect.h"

/* Covers PIDs 0..32767. Adequate for a dev VM; a production box with
 * pid_max raised well past this would need a larger bitmap. Checking
 * /proc/sys/kernel/pid_max on the target is worthwhile before relying
 * on this in anything beyond coursework/lab use. */
#define RKD_PID_MAX 32768

/* How often to scan, in seconds. Module parameter so it can be tuned
 * without a rebuild: `insmod rkdetect.ko scan_interval_sec=5` */
static unsigned int scan_interval_sec = 10;
module_param(scan_interval_sec, uint, 0444);
MODULE_PARM_DESC(scan_interval_sec, "Hidden-process scan interval in seconds");

static unsigned long *rkd_prev_hidden; /* bitmap: hidden on the LAST scan */
static struct delayed_work rkd_scan_work;

static void rkd_scan_once(struct work_struct *work)
{
	unsigned long *tasklist_bitmap;
	unsigned long *cur_hidden;
	struct task_struct *task;
	int pid;
	int confirmed = 0;

	tasklist_bitmap = kcalloc(BITS_TO_LONGS(RKD_PID_MAX), sizeof(unsigned long), GFP_KERNEL);
	cur_hidden = kcalloc(BITS_TO_LONGS(RKD_PID_MAX), sizeof(unsigned long), GFP_KERNEL);
	if (!tasklist_bitmap || !cur_hidden) {
		pr_err(RKD_TAG "process scan: allocation failed, skipping this cycle\n");
		kfree(tasklist_bitmap);
		kfree(cur_hidden);
		goto reschedule;
	}

	/* View A: walk the process list. */
	rcu_read_lock();
	for_each_process(task) {
		pid_t p = task->pid;

		if (p > 0 && p < RKD_PID_MAX)
			set_bit(p, tasklist_bitmap);
	}
	rcu_read_unlock();

	/* View B: probe the PID lookup directly for every candidate PID.
	 * Anything found here but missing from View A goes into
	 * cur_hidden for this scan. */
	for (pid = 1; pid < RKD_PID_MAX; pid++) {
		rcu_read_lock();
		task = find_task_by_vpid(pid);
		if (task && !test_bit(pid, tasklist_bitmap))
			set_bit(pid, cur_hidden);
		rcu_read_unlock();
	}

	/* Two-scan persistence: only trust a finding that showed up last
	 * time AND this time. */
	for (pid = 1; pid < RKD_PID_MAX; pid++) {
		if (test_bit(pid, cur_hidden) && test_bit(pid, rkd_prev_hidden)) {
			rcu_read_lock();
			task = find_task_by_vpid(pid);
			pr_warn(RKD_TAG "CONFIRMED hidden process: pid=%d comm=%s\n",
				pid, task ? task->comm : "(gone)");
			rcu_read_unlock();
			confirmed++;
		}
	}

	if (confirmed)
		pr_warn(RKD_TAG "process scan: %d confirmed hidden process(es)\n", confirmed);

	/* This scan's findings become "previous" for next time. */
	memcpy(rkd_prev_hidden, cur_hidden, BITS_TO_LONGS(RKD_PID_MAX) * sizeof(unsigned long));

	kfree(tasklist_bitmap);
	kfree(cur_hidden);

reschedule:
	schedule_delayed_work(&rkd_scan_work, scan_interval_sec * HZ);
}

int rkd_process_init(void)
{
	rkd_prev_hidden = kcalloc(BITS_TO_LONGS(RKD_PID_MAX), sizeof(unsigned long), GFP_KERNEL);
	if (!rkd_prev_hidden)
		return -ENOMEM;

	INIT_DELAYED_WORK(&rkd_scan_work, rkd_scan_once);
	schedule_delayed_work(&rkd_scan_work, scan_interval_sec * HZ);

	pr_info(RKD_TAG "process detector started, scanning every %u s\n", scan_interval_sec);
	return 0;
}

void rkd_process_exit(void)
{
	cancel_delayed_work_sync(&rkd_scan_work);
	kfree(rkd_prev_hidden);
	rkd_prev_hidden = NULL;
	pr_info(RKD_TAG "process detector stopped\n");
}
