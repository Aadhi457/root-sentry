#ifndef RKDETECT_H
#define RKDETECT_H

#include <linux/types.h>
#include <linux/kernel.h>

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
 * detectors (not yet implemented) compare live state against.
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

/* ---- process.c -----------------------------------------------------
 * Phase 2, detector 1: hidden process detection via cross-view diff.
 * Starts a self-rearming periodic scan; logs confirmed findings via
 * pr_warn. No chardev/userspace interface yet — that lands when the
 * response engine (Phase 3) needs to consume findings.
 */
int rkd_process_init(void);
void rkd_process_exit(void);

#endif /* RKDETECT_H */
