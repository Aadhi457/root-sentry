#ifndef RKDETECT_H
#define RKDETECT_H

#include <linux/types.h>
#include <linux/kernel.h>
#include <linux/sched.h>

#define RKD_TAG "rkdetect: "

/* ---- symbols.c --------------------------------------------------- */
/* Resolves non-exported kernel symbols via a temporary kprobe.
 * Required because kallsyms_lookup_name() itself stopped being
 * exported in 5.7, so we bootstrap through a kprobe on it first.
 */
int rkd_symbols_init(void);
void rkd_symbols_exit(void);

/* Generic lookup, usable only after rkd_symbols_init() succeeds. */
unsigned long rkd_lookup_name(const char *name);

/* ---- baseline.c ---------------------------------------------------
 * Captures a trusted snapshot of syscall table pointers and kernel
 * text boundaries at module load time. This snapshot is what later
 * detectors compare live state against.
 */
struct rkd_baseline {
	unsigned long **sys_call_table;
	unsigned long syscall_count;
	unsigned long *syscall_snapshot; /* kmalloc'd copy of addresses */
	unsigned long text_start;
	unsigned long text_end;
	bool captured;
};

extern struct rkd_baseline rkd_bl;

int rkd_baseline_capture(void);
void rkd_baseline_free(void);

/* Returns true and fills *live_addr if entry nr differs from baseline. */
bool rkd_baseline_check_entry(unsigned int nr, unsigned long *live_addr);

/* ---- canary.c -----------------------------------------------------
 * Tripwire canary objects: spawns a monitored decoy task.
 * Detects tasklist manipulation, list poisoning, or comm tampering.
 */
int rkd_canary_init(void);
void rkd_canary_exit(void);
bool rkd_canary_check(unsigned long *tasklist_bitmap);
pid_t rkd_canary_get_pid(void);

/* ---- response.c ---------------------------------------------------
 * Phase 3: Weighted confidence scorer & tiered response engine.
 */
enum rkd_response_tier {
	RKD_ACTION_ALERT      = 0, /* Passive alert and audit */
	RKD_ACTION_RESCHEDULE = 1, /* Demote CPU priority (nice +19) */
	RKD_ACTION_FREEZE     = 2, /* Freeze execution (SIGSTOP, reversible) */
	RKD_ACTION_TERMINATE  = 3, /* Terminate execution (SIGKILL) */
};

enum rkd_threat_source {
	RKD_THREAT_PROCESS_CANDIDATE = 1,
	RKD_THREAT_PROCESS_CONFIRMED = 2,
	RKD_THREAT_CANARY_TRIPPED    = 3,
	RKD_THREAT_SYSCALL_REDIRECT  = 4,
	RKD_THREAT_SYSCALL_HIJACK    = 5,
};

struct rkd_response_stats {
	unsigned long alerts;
	unsigned long throttled;
	unsigned long frozen;
	unsigned long terminated;
	unsigned long restored_syscalls;
};

extern struct rkd_response_stats rkd_resp_stats;

int rkd_response_init(void);
void rkd_response_exit(void);

int rkd_calculate_confidence(enum rkd_threat_source source);
int rkd_dispatch_process_response(struct task_struct *task, enum rkd_threat_source source);
int rkd_dispatch_canary_response(void);
int rkd_dispatch_syscall_response(unsigned int nr, unsigned long live_addr, unsigned long orig_addr);

/* ---- process.c -----------------------------------------------------
 * Hidden process detection via cross-view diff (View A vs View B).
 */
int rkd_process_init(void);
void rkd_process_exit(void);

/* ---- syscall.c ----------------------------------------------------
 * Active syscall table integrity scanner: periodic check against baseline
 * and kernel text boundary validation.
 */
int rkd_syscall_init(void);
void rkd_syscall_exit(void);
int rkd_syscall_scan(void);

#endif /* RKDETECT_H */
