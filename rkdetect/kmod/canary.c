/*
 * canary.c — Tripwire canary object implementation.
 *
 * Spawns a monitored internal kernel thread ("rkd_canary").
 * The canary's presence in View A (for_each_process) and View B
 * (find_task_by_vpid), along with its list linkage and comm name,
 * are evaluated during every process scan cycle.
 *
 * If a rootkit attempts broad tasklist unlinking or process cloaking,
 * any tampering that affects the canary immediately trips this sensor.
 */

#include <linux/module.h>
#include <linux/kthread.h>
#include <linux/delay.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/bitops.h>
#include <linux/rcupdate.h>
#include "rkdetect.h"

#define CANARY_COMM "rkd_canary"

static struct task_struct *canary_task;
static pid_t canary_pid = -1;

static int canary_worker(void *data)
{
	pr_info(RKD_TAG "canary: thread started, PID=%d comm=%s\n", current->pid, current->comm);
	while (!kthread_should_stop()) {
		msleep_interruptible(1000);
	}
	pr_info(RKD_TAG "canary: thread terminating\n");
	return 0;
}

int rkd_canary_init(void)
{
	canary_task = kthread_run(canary_worker, NULL, CANARY_COMM);
	if (IS_ERR(canary_task)) {
		pr_err(RKD_TAG "canary: failed to create tripwire thread\n");
		return PTR_ERR(canary_task);
	}

	canary_pid = canary_task->pid;
	pr_info(RKD_TAG "canary: tripwire object initialized (PID %d)\n", canary_pid);
	return 0;
}

void rkd_canary_exit(void)
{
	if (canary_task) {
		kthread_stop(canary_task);
		canary_task = NULL;
		canary_pid = -1;
		pr_info(RKD_TAG "canary: tripwire stopped\n");
	}
}

pid_t rkd_canary_get_pid(void)
{
	return canary_pid;
}

/*
 * rkd_canary_check — evaluates tripwire integrity against the live scan bitmap.
 * Returns true if intact, false if tripped.
 */
bool rkd_canary_check(unsigned long *tasklist_bitmap)
{
	bool intact = true;

	if (!canary_task || canary_pid <= 0)
		return true;

	/* 1. Check presence in View A (task list walk) */
	if (tasklist_bitmap && !test_bit(canary_pid, tasklist_bitmap)) {
		pr_err(RKD_TAG "CANARY TRIPWIRE: canary PID %d is MISSING from tasklist (unlinked)!\n",
		       canary_pid);
		intact = false;
	}

	/* 2. Check task comm name integrity */
	if (strncmp(canary_task->comm, CANARY_COMM, TASK_COMM_LEN) != 0) {
		pr_err(RKD_TAG "CANARY TRIPWIRE: canary comm tampered: '%s' (expected '%s')!\n",
		       canary_task->comm, CANARY_COMM);
		intact = false;
	}

	/* 3. Check list pointer consistency under RCU */
	rcu_read_lock();
	if (canary_task->tasks.next == NULL || canary_task->tasks.prev == NULL ||
	    canary_task->tasks.next == LIST_POISON1 || canary_task->tasks.prev == LIST_POISON2) {
		pr_err(RKD_TAG "CANARY TRIPWIRE: canary task list pointers corrupted or poisoned!\n");
		intact = false;
	}
	rcu_read_unlock();

	if (!intact)
		rkd_dispatch_canary_response();

	return intact;
}
