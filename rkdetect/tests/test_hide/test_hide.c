/*
 * test_hide.c — Synthetic rootkit test module.
 *
 * Spawns a background kernel thread ("rkd_test_hide") and unlinks its
 * task_struct from the kernel's process list (tasks list) using list_del_rcu().
 *
 * This mimics the exact hiding technique used by Diamorphine and Reptile:
 *   - View A (for_each_process / for_each_thread): MISSING (unlinked)
 *   - View B (find_task_by_vpid): FOUND (PID table still tracks it)
 *
 * Used for True-Positive validation of rkdetect's process detector.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kthread.h>
#include <linux/delay.h>
#include <linux/sched.h>
#include <linux/rcupdate.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("RootSentry Test Harness");
MODULE_DESCRIPTION("Synthetic process hiding test module");
MODULE_VERSION("0.1.0");

static struct task_struct *hidden_task;
static bool is_hidden;

static int hidden_thread_worker(void *data)
{
	pr_info("test_hide: worker thread running, PID=%d comm=%s\n", current->pid, current->comm);
	while (!kthread_should_stop()) {
		ssleep(1);
	}
	pr_info("test_hide: worker thread stopping\n");
	return 0;
}

static int __init test_hide_init(void)
{
	hidden_task = kthread_run(hidden_thread_worker, NULL, "rkd_test_hide");
	if (IS_ERR(hidden_task)) {
		pr_err("test_hide: failed to create kthread\n");
		return PTR_ERR(hidden_task);
	}

	pr_info("test_hide: kthread created with PID %d\n", hidden_task->pid);

	/* Unlink from View A (tasks list) while remaining in PID table (View B) */
	list_del_rcu(&hidden_task->tasks);
	is_hidden = true;

	pr_info("test_hide: PID %d unlinked from tasks list (now hidden!)\n", hidden_task->pid);
	return 0;
}

static void __exit test_hide_exit(void)
{
	if (hidden_task) {
		if (is_hidden) {
			/* Re-link into current process tasks list so release_task unhash doesn't panic */
			list_add_rcu(&hidden_task->tasks, &current->tasks);
			is_hidden = false;
			synchronize_rcu();
		}
		kthread_stop(hidden_task);
		pr_info("test_hide: thread stopped and module unloaded\n");
	}
}

module_init(test_hide_init);
module_exit(test_hide_exit);
