// SPDX-License-Identifier: GPL-2.0
/*
 * response.c — Tiered Response Engine & Confidence Dispatcher (Phase 3)
 *
 * Tier 1 (Alert):
 *   - Structured event ring buffer exposed to userspace daemon
 *   - Timestamped kernel logging via printk/pr_warn
 *
 * Tier 2 (Quarantine):
 *   - Process containment using SIGSTOP (freeze) or SIGKILL
 *   - Prevents malicious PID from further execution or socket I/O
 *
 * Tier 3 (Restoration):
 *   - Restores hooked sys_call_table entries to original baseline pointers
 *   - Uses set_memory_rw / set_memory_ro (resolved dynamically)
 *   - Strictly avoids CR0.WP toggling (pinned on modern x86_64 kernels)
 *
 * Confidence-Scoring Dispatcher:
 *   - Evaluates multi-signal confidence scores (0-100)
 *   - Automatically executes appropriate tier action based on threat score
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/pid.h>
#include <linux/ktime.h>
#include <linux/spinlock.h>
#include <linux/mm.h>
#include "rkdetect.h"

extern struct rkd_baseline rkd_bl;

/* Function pointer types for page table permissions */
typedef int (*set_memory_rw_t)(unsigned long addr, int numpages);
typedef int (*set_memory_ro_t)(unsigned long addr, int numpages);

static set_memory_rw_t rkd_set_memory_rw_fn;
static set_memory_ro_t rkd_set_memory_ro_fn;

/* Circular event ring buffer for Tier 1 Alerts */
struct rkd_event_ring {
	struct rkd_event events[RKD_MAX_EVENTS];
	int head;
	int count;
};

static struct rkd_event_ring *event_ring;
static DEFINE_SPINLOCK(event_lock);

/* Telemetry counters */
static struct rkd_status stats;
static DEFINE_SPINLOCK(stats_lock);

int rkd_response_init(void)
{
	event_ring = kzalloc(sizeof(*event_ring), GFP_KERNEL);
	if (!event_ring)
		return -ENOMEM;

	memset(&stats, 0, sizeof(stats));

	/* Dynamically resolve set_memory_rw and set_memory_ro */
	rkd_set_memory_rw_fn = (set_memory_rw_t)rkd_lookup_name("set_memory_rw");
	rkd_set_memory_ro_fn = (set_memory_ro_t)rkd_lookup_name("set_memory_ro");

	pr_info("rkdetect: response engine initialised (set_memory_rw=%px, set_memory_ro=%px)\n",
		rkd_set_memory_rw_fn, rkd_set_memory_ro_fn);

	return 0;
}

void rkd_response_exit(void)
{
	kfree(event_ring);
	event_ring = NULL;
}

/* ------------------------------------------------------------------ */
/* Tier 1: Alert Emission                                              */
/* ------------------------------------------------------------------ */

void rkd_emit_alert(enum rkd_threat_type threat, enum rkd_response_tier tier,
                    int confidence, pid_t pid, unsigned int sc_nr,
                    const char *fmt, ...)
{
	va_list args;
	unsigned long flags;
	struct rkd_event *ev;
	char buf[128];
	int idx;

	va_start(args, fmt);
	vsnprintf(buf, sizeof(buf), fmt, args);
	va_end(args);

	pr_warn("rkdetect: [TIER %d ALERT] score=%d threat=%d pid=%d nr=%u: %s\n",
		tier, confidence, threat, pid, sc_nr, buf);

	if (!event_ring)
		return;

	spin_lock_irqsave(&event_lock, flags);
	idx = (event_ring->head + event_ring->count) % RKD_MAX_EVENTS;
	ev = &event_ring->events[idx];

	ev->timestamp_ns     = ktime_get_real_ns();
	ev->threat_type      = threat;
	ev->applied_tier     = tier;
	ev->confidence_score = confidence;
	ev->target_pid       = pid;
	ev->syscall_nr       = sc_nr;
	strscpy(ev->description, buf, sizeof(ev->description));

	if (event_ring->count < RKD_MAX_EVENTS)
		event_ring->count++;
	else
		event_ring->head = (event_ring->head + 1) % RKD_MAX_EVENTS;

	spin_unlock_irqrestore(&event_lock, flags);

	spin_lock_irqsave(&stats_lock, flags);
	stats.total_alerts_emitted++;
	spin_unlock_irqrestore(&stats_lock, flags);
}

int rkd_drain_events(struct rkd_event *out, int maxn)
{
	int copied = 0;
	unsigned long flags;

	if (!event_ring || !out || maxn <= 0)
		return 0;

	spin_lock_irqsave(&event_lock, flags);
	while (event_ring->count > 0 && copied < maxn) {
		out[copied++] = event_ring->events[event_ring->head];
		event_ring->head = (event_ring->head + 1) % RKD_MAX_EVENTS;
		event_ring->count--;
	}
	spin_unlock_irqrestore(&event_lock, flags);

	return copied;
}

/* ------------------------------------------------------------------ */
/* Tier 2: Quarantine                                                  */
/* ------------------------------------------------------------------ */

int rkd_quarantine_pid(pid_t pid, bool terminate)
{
	struct pid *pid_struct;
	struct task_struct *task;
	int sig = terminate ? SIGKILL : SIGSTOP;
	int ret;
	unsigned long flags;

	if (pid <= 1)
		return -EINVAL; /* Protect init */

	rcu_read_lock();
	pid_struct = find_get_pid(pid);
	if (!pid_struct) {
		rcu_read_unlock();
		return -ESRCH;
	}

	task = get_pid_task(pid_struct, PIDTYPE_PID);
	rcu_read_unlock();
	put_pid(pid_struct);

	if (!task)
		return -ESRCH;

	ret = send_sig(sig, task, 0);
	put_task_struct(task);

	if (ret >= 0) {
		spin_lock_irqsave(&stats_lock, flags);
		stats.procs_quarantined++;
		spin_unlock_irqrestore(&stats_lock, flags);

		rkd_emit_alert(RKD_THREAT_HIDDEN_PROC, RKD_TIER_QUARANTINE, 85, pid, 0,
			"Quarantined pid=%d with signal %s", pid, terminate ? "SIGKILL" : "SIGSTOP");
	}

	return ret;
}

/* ------------------------------------------------------------------ */
/* Tier 3: Restoration                                                 */
/* ------------------------------------------------------------------ */

int rkd_restore_syscall(unsigned int nr)
{
	unsigned long addr, page_addr;
	int ret;
	unsigned long flags;

	if (nr >= rkd_bl.entries || !rkd_bl.table || !rkd_bl.snapshot)
		return -EINVAL;

	if (!rkd_set_memory_rw_fn || !rkd_set_memory_ro_fn) {
		pr_err("rkdetect: cannot restore syscall %u: set_memory_rw/ro unresolvable\n", nr);
		return -EOPNOTSUPP;
	}

	addr = (unsigned long)&rkd_bl.table[nr];
	page_addr = addr & PAGE_MASK;

	/* 1. Make page containing the table entry writable */
	ret = rkd_set_memory_rw_fn(page_addr, 1);
	if (ret) {
		pr_err("rkdetect: set_memory_rw failed: %d\n", ret);
		return ret;
	}

	/* 2. Atomically overwrite hooked pointer with clean baseline snapshot */
	rkd_bl.table[nr] = rkd_bl.snapshot[nr];

	/* 3. Re-lock page as read-only */
	ret = rkd_set_memory_ro_fn(page_addr, 1);
	if (ret)
		pr_crit("rkdetect: FATAL: failed to restore RO on sys_call_table: %d\n", ret);

	spin_lock_irqsave(&stats_lock, flags);
	stats.restored_syscalls++;
	spin_unlock_irqrestore(&stats_lock, flags);

	rkd_emit_alert(RKD_THREAT_HOOKED_SYSCALL, RKD_TIER_RESTORE, 100, 0, nr,
		"Restored hooked syscall %u back to %px", nr, rkd_bl.snapshot[nr]);

	return 0;
}

int rkd_restore_all_syscalls(void)
{
	unsigned int i;
	int restored = 0;

	for (i = 0; i < rkd_bl.entries; i++) {
		if (rkd_baseline_check_entry(&rkd_bl, i)) {
			if (rkd_restore_syscall(i) == 0)
				restored++;
		}
	}
	return restored;
}

/* ------------------------------------------------------------------ */
/* Confidence Dispatcher                                              */
/* ------------------------------------------------------------------ */

void rkd_dispatch_response(enum rkd_threat_type threat, pid_t pid,
                           unsigned int sc_nr, const char *name)
{
	unsigned long flags;

	spin_lock_irqsave(&stats_lock, flags);
	switch (threat) {
	case RKD_THREAT_HOOKED_SYSCALL:
		stats.hooked_syscalls++;
		break;
	case RKD_THREAT_HIDDEN_PROC:
		stats.hidden_procs_detected++;
		break;
	case RKD_THREAT_HIDDEN_MODULE:
		stats.hidden_mods_detected++;
		break;
	case RKD_THREAT_HIDDEN_SOCKET:
		stats.hidden_socks_detected++;
		break;
	}
	spin_unlock_irqrestore(&stats_lock, flags);

	switch (threat) {
	case RKD_THREAT_HOOKED_SYSCALL:
		/* Confidence 95%: Syscall points outside kernel text */
		rkd_emit_alert(threat, RKD_TIER_RESTORE, 95, 0, sc_nr,
			"Hooked syscall table entry %u -> auto-restoring", sc_nr);
		rkd_restore_syscall(sc_nr);
		break;

	case RKD_THREAT_HIDDEN_PROC:
		/* Confidence 85%: Process hidden across multiple scans */
		rkd_emit_alert(threat, RKD_TIER_QUARANTINE, 85, pid, 0,
			"Confirmed hidden process comm='%s' -> auto-quarantining (SIGSTOP)",
			name ? name : "unknown");
		rkd_quarantine_pid(pid, false);
		break;

	case RKD_THREAT_HIDDEN_MODULE:
		/* Confidence 95%: Unlinked kernel module */
		rkd_emit_alert(threat, RKD_TIER_ALERT, 95, 0, 0,
			"Confirmed unlinked kernel module name='%s'", name ? name : "unknown");
		break;

	case RKD_THREAT_HIDDEN_SOCKET:
		/* Confidence 80%: Hidden listening/established port */
		rkd_emit_alert(threat, RKD_TIER_ALERT, 80, pid, sc_nr,
			"Covert network socket port=%u held by pid=%d (%s)",
			sc_nr, pid, name ? name : "unknown");
		break;
	}
}

void rkd_get_status(struct rkd_status *out)
{
	unsigned long flags;
	if (!out)
		return;
	spin_lock_irqsave(&stats_lock, flags);
	*out = stats;
	spin_unlock_irqrestore(&stats_lock, flags);
}
