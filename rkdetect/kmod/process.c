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
 *
 * NOTE: find_task_by_vpid() is, like kallsyms_lookup_name() in
 * symbols.c, not exported to modules (no EXPORT_SYMBOL). This only
 * surfaces at link time (modpost), not at compile time, because the
 * compiler doesn't check symbol exports -- only the final link does.
 * We resolve it the same way we resolved kallsyms_lookup_name itself:
 * through rkd_lookup_name(), our kprobe-based workaround from
 * symbols.c.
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

#define RKD_PID_MAX 32768

static unsigned int scan_interval_sec = 10;
module_param(scan_interval_sec, uint, 0444);
MODULE_PARM_DESC(scan_interval_sec, "Hidden-process scan interval in seconds");

static unsigned long *rkd_prev_hidden;
static struct delayed_work rkd_scan_work;

typedef struct task_struct *(*find_task_by_vpid_t)(pid_t nr);
static find_task_by_vpid_t rkd_find_task_by_vpid;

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

	/* View A: walk every thread of every process, not just
	 * thread-group leaders. for_each_process() alone only visits
	 * leaders, leaving every worker thread of a multi-threaded
	 * daemon (rsyslog, multipathd, anything glib-based, ...)
	 * absent from this view -- which View B then "finds" every
	 * time, producing constant, consistent false positives.
	 *
	 * for_each_process() finds each thread-group leader; nested
	 * for_each_thread() then walks that leader's full thread
	 * group (including the leader itself), so every individual
	 * task's pid ends up marked -- matching what View B can see.
	 * (do_each_thread/while_each_thread, the older pairing for
	 * this, isn't available to modules on this kernel.) */
	rcu_read_lock();
	for_each_process(task) {
		struct task_struct *t;

		for_each_thread(task, t) {
			pid_t p = t->pid;

			if (p > 0 && p < RKD_PID_MAX)
				set_bit(p, tasklist_bitmap);
		}
	}
	rcu_read_unlock();

	/* Validate tripwire canary integrity against View A */
	rkd_canary_check(tasklist_bitmap);

	/* View B: probe the PID lookup directly for every candidate PID.
	 * Anything found here but missing from View A goes into
	 * cur_hidden for this scan. */
	for (pid = 1; pid < RKD_PID_MAX; pid++) {
		rcu_read_lock();
		task = rkd_find_task_by_vpid(pid);
		if (task && !test_bit(pid, tasklist_bitmap))
			set_bit(pid, cur_hidden);
		rcu_read_unlock();
	}

	/* Two-scan persistence: only trust a finding that showed up last
	 * time AND this time. */
	for (pid = 1; pid < RKD_PID_MAX; pid++) {
		if (test_bit(pid, cur_hidden) && test_bit(pid, rkd_prev_hidden)) {
			rcu_read_lock();
			task = rkd_find_task_by_vpid(pid);
			pr_warn(RKD_TAG "CONFIRMED hidden process: pid=%d comm=%s\n",
				pid, task ? task->comm : "(gone)");
			if (task)
				rkd_dispatch_process_response(task, RKD_THREAT_PROCESS_CONFIRMED);
			rcu_read_unlock();
			confirmed++;
		}
	}

	if (confirmed)
		pr_warn(RKD_TAG "process scan: %d confirmed hidden process(es)\n", confirmed);

	memcpy(rkd_prev_hidden, cur_hidden, BITS_TO_LONGS(RKD_PID_MAX) * sizeof(unsigned long));

	kfree(tasklist_bitmap);
	kfree(cur_hidden);

reschedule:
	schedule_delayed_work(&rkd_scan_work, scan_interval_sec * HZ);
}

int rkd_process_init(void)
{
	rkd_find_task_by_vpid = (find_task_by_vpid_t)rkd_lookup_name("find_task_by_vpid");
	if (!rkd_find_task_by_vpid) {
		pr_err(RKD_TAG "failed to resolve find_task_by_vpid\n");
		return -ENOENT;
	}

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
