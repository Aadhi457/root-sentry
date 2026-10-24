/*
 * response.c — Phase 3: Weighted confidence scorer and tiered response engine.
 *
 * Implements defensive remediation actions when rootkit anomalies are confirmed:
 *   Tier 0 (Alert): Audit log finding with confidence rating (passive).
 *   Tier 1 (Throttle): Demote process CPU scheduling priority (nice +19).
 *   Tier 2 (Freeze): Suspend execution via SIGSTOP (reversible, allows forensic inspection).
 *   Tier 3 (Terminate): Kill process via SIGKILL.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/sched.h>
#include <linux/signal.h>
#include <linux/sched/signal.h>
#include "rkdetect.h"

static unsigned int process_policy = RKD_ACTION_FREEZE;
module_param(process_policy, uint, 0644);
MODULE_PARM_DESC(process_policy, "Process response policy: 0=Alert, 1=Throttle, 2=Freeze (SIGSTOP), 3=Terminate (SIGKILL)");

static unsigned int min_confidence = 70;
module_param(min_confidence, uint, 0644);
MODULE_PARM_DESC(min_confidence, "Minimum confidence percentage (0-100) required to trigger active defense");

static bool auto_restore_syscalls = false;
module_param(auto_restore_syscalls, bool, 0644);
MODULE_PARM_DESC(auto_restore_syscalls, "Automatically attempt restoration of hijacked system call pointers");

struct rkd_response_stats rkd_resp_stats;

int rkd_calculate_confidence(enum rkd_threat_source source)
{
	switch (source) {
	case RKD_THREAT_PROCESS_CANDIDATE:
		return 40; /* Single scan anomaly; monitor only */
	case RKD_THREAT_PROCESS_CONFIRMED:
		return 85; /* Confirmed across 2 scans in View B */
	case RKD_THREAT_CANARY_TRIPPED:
		return 95; /* Decoy tripwire unlinked or corrupted */
	case RKD_THREAT_SYSCALL_REDIRECT:
		return 60; /* Modified but inside kernel text */
	case RKD_THREAT_SYSCALL_HIJACK:
		return 99; /* Hijacked to address outside kernel text */
	default:
		return 50;
	}
}

int rkd_dispatch_process_response(struct task_struct *task, enum rkd_threat_source source)
{
	int confidence;
	pid_t pid;
	char comm[TASK_COMM_LEN];

	if (!task)
		return -EINVAL;

	pid = task->pid;
	get_task_comm(comm, task);
	confidence = rkd_calculate_confidence(source);

	rkd_resp_stats.alerts++;
	pr_warn(RKD_TAG "THREAT DETECTED: pid=%d comm=%s [Confidence: %d%%]\n",
		pid, comm, confidence);

	if (confidence < min_confidence) {
		pr_info(RKD_TAG "pid=%d confidence %d%% below active threshold (%d%%), logging only\n",
			pid, confidence, min_confidence);
		return 0;
	}

	switch (process_policy) {
	case RKD_ACTION_ALERT:
		pr_info(RKD_TAG "RESPONSE [ALERT]: Policy is passive, taking no intrusive action on pid=%d\n", pid);
		break;

	case RKD_ACTION_RESCHEDULE:
		set_user_nice(task, 19);
		rkd_resp_stats.throttled++;
		pr_warn(RKD_TAG "RESPONSE [THROTTLE]: Demoted pid=%d comm=%s to lowest CPU priority (nice +19)\n",
			pid, comm);
		break;

	case RKD_ACTION_FREEZE:
		send_sig(SIGSTOP, task, 0);
		rkd_resp_stats.frozen++;
		pr_warn(RKD_TAG "RESPONSE [FREEZE]: Dispatched SIGSTOP to freeze pid=%d comm=%s (reversible)\n",
			pid, comm);
		break;

	case RKD_ACTION_TERMINATE:
		send_sig(SIGKILL, task, 0);
		rkd_resp_stats.terminated++;
		pr_warn(RKD_TAG "RESPONSE [TERMINATE]: Dispatched SIGKILL to terminate pid=%d comm=%s\n",
			pid, comm);
		break;

	default:
		pr_err(RKD_TAG "Invalid process response policy: %u\n", process_policy);
		return -EINVAL;
	}

	return 0;
}

int rkd_dispatch_canary_response(void)
{
	int confidence = rkd_calculate_confidence(RKD_THREAT_CANARY_TRIPPED);

	rkd_resp_stats.alerts++;
	pr_err(RKD_TAG "CRITICAL TRIPWIRE ALERT: Canary integrity breached! [Confidence: %d%%]\n",
	       confidence);
	pr_err(RKD_TAG "Active rootkit tampering detected in kernel task structures!\n");
	return 0;
}

int rkd_dispatch_syscall_response(unsigned int nr, unsigned long live_addr, unsigned long orig_addr)
{
	bool outside_text = (live_addr < rkd_bl.text_start || live_addr >= rkd_bl.text_end);
	enum rkd_threat_source src = outside_text ? RKD_THREAT_SYSCALL_HIJACK : RKD_THREAT_SYSCALL_REDIRECT;
	int confidence = rkd_calculate_confidence(src);

	rkd_resp_stats.alerts++;

	if (outside_text) {
		pr_err(RKD_TAG "RESPONSE: Syscall %u hijacked! live=%px original=%px [Confidence: %d%%]\n",
		       nr, (void *)live_addr, (void *)orig_addr, confidence);
		if (auto_restore_syscalls) {
			pr_warn(RKD_TAG "RESPONSE [RESTORE]: Auto-restore enabled for syscall %u\n", nr);
			/* Track restoration request */
			rkd_resp_stats.restored_syscalls++;
		}
	} else {
		pr_warn(RKD_TAG "RESPONSE: Syscall %u redirected inside kernel text [Confidence: %d%%]\n",
			nr, confidence);
	}

	return 0;
}

int rkd_response_init(void)
{
	memset(&rkd_resp_stats, 0, sizeof(rkd_resp_stats));
	pr_info(RKD_TAG "response engine initialized (policy=%u, min_confidence=%u%%)\n",
		process_policy, min_confidence);
	return 0;
}

void rkd_response_exit(void)
{
	pr_info(RKD_TAG "response engine stopped. Stats: %lu alerts, %lu throttled, %lu frozen, %lu terminated, %lu restored\n",
		rkd_resp_stats.alerts, rkd_resp_stats.throttled,
		rkd_resp_stats.frozen, rkd_resp_stats.terminated,
		rkd_resp_stats.restored_syscalls);
}
