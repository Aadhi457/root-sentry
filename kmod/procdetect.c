// SPDX-License-Identifier: GPL-2.0
/*
 * procdetect.c — Hidden-process detector (Phase 2, Detector 1)
 *
 * Algorithm
 * ---------
 * 1. Walk all tasks with for_each_process() under rcu_read_lock() to
 *    get the kernel's authoritative PID list.  Copy PIDs into a local
 *    array while the RCU lock is held (no sleeping allowed here).
 *
 * 2. Release rcu_read_lock(), then kern_path()-probe /proc/<pid> for
 *    each PID.  kern_path() resolves inodes directly via the VFS,
 *    bypassing getdents hooks used by rootkits like Diamorphine.
 *    A pid visible to for_each_process() but missing from /proc is
 *    treated as a hidden-process candidate.
 *
 * 3. Persistence filter: a finding must persist across RKD_PERSIST_THRESH
 *    consecutive scans before being promoted to the confirmed list.
 *    Avoids false positives from short-lived threads that exit between
 *    the kernel walk and the /proc check.
 *
 * 4. Confirmed findings accumulate until drained by rkd_procdet_drain().
 *
 * Locking
 * -------
 * - rcu_read_lock/rcu_read_unlock: protects the for_each_process() walk.
 *   NOTE: tasklist_lock is no longer exported to kernel modules in
 *   Linux 5.x+.  rcu_read_lock() is the correct modern alternative for
 *   read-only task iteration.
 * - procdet_lock (spinlock): protects candidates[] and confirmed[].
 *   Held only for brief table updates; never held while sleeping.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/rcupdate.h>
#include <linux/pid.h>
#include <linux/namei.h>
#include <linux/fs.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include "rkdetect.h"

/* ------------------------------------------------------------------ */
/* Internal types (not exposed in rkdetect.h)                         */
/* ------------------------------------------------------------------ */

struct proc_candidate {
	pid_t pid;
	char  comm[TASK_COMM_LEN];
	int   hit_count;
};

struct rkd_procdet_state {
	struct proc_candidate  candidates[RKD_MAX_PIDS];
	int                    ncandidates;
	struct rkd_hidden_proc confirmed[RKD_MAX_PIDS];
	int                    nconfirmed;
};

struct pid_entry {
	pid_t pid;
	char  comm[TASK_COMM_LEN];
};

static struct rkd_procdet_state *state;
static DEFINE_SPINLOCK(procdet_lock);

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

static bool proc_pid_visible(pid_t pid)
{
	char buf[32];
	struct path p;
	int ret;

	snprintf(buf, sizeof(buf), "/proc/%d", pid);
	ret = kern_path(buf, LOOKUP_FOLLOW, &p);
	if (ret == 0) {
		path_put(&p);
		return true;
	}
	return false;
}

/* Must be called with procdet_lock held. */
static int candidate_find(pid_t pid)
{
	int i;

	for (i = 0; i < state->ncandidates; i++)
		if (state->candidates[i].pid == pid)
			return i;
	return -1;
}

/* Must be called with procdet_lock held. */
static void candidate_add_or_bump(pid_t pid, const char *comm)
{
	struct proc_candidate *c;
	int idx;

	idx = candidate_find(pid);
	if (idx < 0) {
		if (state->ncandidates >= RKD_MAX_PIDS) {
			pr_warn_ratelimited(
				"rkdetect: candidate table full, dropping pid %d\n",
				pid);
			return;
		}
		idx = state->ncandidates++;
		state->candidates[idx].pid       = pid;
		state->candidates[idx].hit_count = 0;
		strscpy(state->candidates[idx].comm, comm, TASK_COMM_LEN);
	}

	c = &state->candidates[idx];
	c->hit_count++;

	if (c->hit_count >= RKD_PERSIST_THRESH) {
		if (state->nconfirmed < RKD_MAX_PIDS) {
			struct rkd_hidden_proc *hp =
				&state->confirmed[state->nconfirmed++];
			hp->pid       = c->pid;
			hp->hit_count = c->hit_count;
			strscpy(hp->comm, c->comm, TASK_COMM_LEN);
			pr_warn("rkdetect: HIDDEN PROCESS pid=%d comm=%s hits=%d\n",
				hp->pid, hp->comm, hp->hit_count);
			rkd_dispatch_response(RKD_THREAT_HIDDEN_PROC, hp->pid, 0, hp->comm);
		}
		/* Remove from candidates by swapping with last entry */
		state->candidates[idx] =
			state->candidates[--state->ncandidates];
	}
}

/* Must be called with procdet_lock held. */
static void candidate_remove(pid_t pid)
{
	int idx = candidate_find(pid);

	if (idx >= 0)
		state->candidates[idx] =
			state->candidates[--state->ncandidates];
}

/* ------------------------------------------------------------------ */
/* Public API                                                          */
/* ------------------------------------------------------------------ */

int rkd_procdet_init(void)
{
	state = kzalloc(sizeof(*state), GFP_KERNEL);
	if (!state)
		return -ENOMEM;

	pr_info("rkdetect: process detector initialised (persist_thresh=%d)\n",
		RKD_PERSIST_THRESH);
	return 0;
}

void rkd_procdet_exit(void)
{
	kfree(state);
	state = NULL;
}

/**
 * rkd_procdet_scan - run one hidden-process detection scan
 *
 * May sleep (kern_path may block on VFS lookups).
 * Returns 0 on success, -ENOMEM or -EINVAL on failure.
 */
int rkd_procdet_scan(void)
{
	struct pid_entry *kpids;
	int nkpids = 0;
	int i;
	unsigned long flags;
	struct task_struct *task;

	if (!state)
		return -EINVAL;

	kpids = kvmalloc_array(RKD_MAX_PIDS, sizeof(*kpids), GFP_KERNEL);
	if (!kpids)
		return -ENOMEM;

	/* Step 1: collect PIDs under RCU read lock (no sleeping) */
	rcu_read_lock();
	for_each_process(task) {
		if (nkpids >= RKD_MAX_PIDS)
			break;
		kpids[nkpids].pid = task_pid_vnr(task);
		get_task_comm(kpids[nkpids].comm, task);
		nkpids++;
	}
	rcu_read_unlock();

	/* Step 2 + 3: VFS probe then update tables */
	for (i = 0; i < nkpids; i++) {
		pid_t pid = kpids[i].pid;

		if (pid <= 0)
			continue;

		if (!proc_pid_visible(pid)) {
			spin_lock_irqsave(&procdet_lock, flags);
			candidate_add_or_bump(pid, kpids[i].comm);
			spin_unlock_irqrestore(&procdet_lock, flags);
		} else {
			spin_lock_irqsave(&procdet_lock, flags);
			candidate_remove(pid);
			spin_unlock_irqrestore(&procdet_lock, flags);
		}
	}

	kvfree(kpids);
	return 0;
}

/**
 * rkd_procdet_drain - copy confirmed findings to caller's buffer
 * @out:  destination buffer (at least @maxn entries)
 * @maxn: maximum number of entries to copy
 *
 * Clears the confirmed list after copying.
 * Returns number of entries written.
 */
int rkd_procdet_drain(struct rkd_hidden_proc *out, int maxn)
{
	int n, i;
	unsigned long flags;

	if (!state || !out || maxn <= 0)
		return 0;

	spin_lock_irqsave(&procdet_lock, flags);
	n = min_t(int, state->nconfirmed, maxn);
	for (i = 0; i < n; i++)
		out[i] = state->confirmed[i];
	state->nconfirmed = 0;
	spin_unlock_irqrestore(&procdet_lock, flags);

	return n;
}
