/*
 * test_canary.c — Synthetic canary tripwire test module.
 *
 * Simulates an aggressive rootkit that unlinks all background daemon tasks,
 * including Root Sentry's canary tripwire thread ("rkd_canary").
 *
 * When rkdetect runs its periodic scan, rkd_canary_check() detects that
 * the canary PID is missing from View A (tasklist_bitmap) and immediately
 * triggers the CANARY TRIPWIRE alert.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/rcupdate.h>
#include <linux/string.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("RootSentry Test Harness");
MODULE_DESCRIPTION("Synthetic canary tripwire test module");
MODULE_VERSION("0.1.0");

static struct task_struct *tripped_task;
static bool was_unlinked = false;

static int __init test_canary_init(void)
{
	struct task_struct *task;
	bool found = false;

	rcu_read_lock();
	for_each_process(task) {
		if (strncmp(task->comm, "rkd_canary", TASK_COMM_LEN) == 0) {
			tripped_task = task;
			found = true;
			break;
		}
	}
	rcu_read_unlock();

	if (!found || !tripped_task) {
		pr_err("test_canary: could not find 'rkd_canary' task in tasklist\n");
		return -ENOENT;
	}

	pr_info("test_canary: found canary task (PID %d comm=%s), unlinking to trip sensor...\n",
		tripped_task->pid, tripped_task->comm);

	/* Unlink canary from tasks list to simulate rootkit tampering */
	list_del_rcu(&tripped_task->tasks);
	was_unlinked = true;

	pr_info("test_canary: canary PID %d unlinked! Tripwire should trigger on next scan.\n",
		tripped_task->pid);
	return 0;
}

static void __exit test_canary_exit(void)
{
	if (tripped_task && was_unlinked) {
		/* Restore canary into current process tasks list to ensure clean system state */
		list_add_rcu(&tripped_task->tasks, &current->tasks);
		was_unlinked = false;
		synchronize_rcu();
		pr_info("test_canary: canary PID %d re-linked to task list, cleaned up\n",
			tripped_task->pid);
	}
}

module_init(test_canary_init);
module_exit(test_canary_exit);
