/* SPDX-License-Identifier: GPL-2.0 */
/*
 * rkdetect.h — Shared declarations for the rkdetect LKM
 *
 * Phase 1: symbol resolution + sys_call_table baseline
 * Phase 2: hidden-process detector + chardev userspace interface
 */
#ifndef RKDETECT_H
#define RKDETECT_H

#include <linux/types.h>
#include <linux/sched.h>  /* TASK_COMM_LEN */

/* ------------------------------------------------------------------ */
/* Tunables                                                            */
/* ------------------------------------------------------------------ */

/*
 * Maximum number of syscall-table entries to snapshot.
 * Verified: kernel 6.8.0 on amd64 has 373 entries in unistd_64.h.
 * 450 gives comfortable headroom for future syscalls.
 */
#define RKD_MAX_SYSCALLS   450

/*
 * Maximum number of processes we track per scan.
 * PID namespace max is 4194304; realistic systems rarely exceed a few
 * thousand concurrent processes.
 */
#define RKD_MAX_PIDS       8192

/*
 * A finding must be seen hidden in this many consecutive scans before
 * it is promoted to the "confirmed" list for userspace.
 * Avoids false-positives from naturally short-lived processes that
 * vanish between the kernel walk and the /proc cross-check.
 */
#define RKD_PERSIST_THRESH  2

/* chardev name exposed under /dev/ */
#define RKD_DEVNAME        "rkdetect"

/* ------------------------------------------------------------------ */
/* Symbol-resolution API  (symbols.c)                                 */
/* ------------------------------------------------------------------ */

int   rkd_symbols_init(void);
void  rkd_symbols_exit(void);
void *rkd_lookup_name(const char *name);

/* ------------------------------------------------------------------ */
/* Baseline API  (baseline.c)                                         */
/* ------------------------------------------------------------------ */

/**
 * struct rkd_baseline - sys_call_table snapshot taken at module load
 * @table:    live pointer to the kernel's sys_call_table
 * @entries:  number of entries captured (capped at RKD_MAX_SYSCALLS)
 * @snapshot: kmalloc'd copy of table[0..entries-1]
 * @stext:    start of kernel .text section
 * @etext:    end   of kernel .text section
 */
struct rkd_baseline {
	void         **table;
	unsigned int   entries;
	void          **snapshot;
	unsigned long  stext;
	unsigned long  etext;
};

int  rkd_baseline_capture(struct rkd_baseline *bl);
void rkd_baseline_release(struct rkd_baseline *bl);
int  rkd_baseline_check_entry(const struct rkd_baseline *bl,
                               unsigned int idx);

/* ------------------------------------------------------------------ */
/* Process-detector API  (procdetect.c)                               */
/* ------------------------------------------------------------------ */

/**
 * struct rkd_hidden_proc - one confirmed-hidden process finding
 * @pid:       PID of the hidden process
 * @comm:      task comm string (up to TASK_COMM_LEN chars incl. NUL)
 * @hit_count: consecutive scan count when this was confirmed
 *             (always >= RKD_PERSIST_THRESH when reported to userspace)
 */
struct rkd_hidden_proc {
	pid_t pid;
	char  comm[TASK_COMM_LEN];
	int   hit_count;
};

int  rkd_procdet_init(void);
void rkd_procdet_exit(void);
int  rkd_procdet_scan(void);
int  rkd_procdet_drain(struct rkd_hidden_proc *out, int maxn);

/* ------------------------------------------------------------------ */
/* Chardev API  (chardev.c)                                           */
/* ------------------------------------------------------------------ */

int  rkd_chardev_init(void);
void rkd_chardev_exit(void);

/* ------------------------------------------------------------------ */
/* IOCTL interface                                                     */
/* ------------------------------------------------------------------ */

#define RKD_IOC_MAGIC  'R'

/* Trigger an immediate process-detection scan */
#define RKD_IOC_SCAN       _IO(RKD_IOC_MAGIC, 1)

/*
 * Drain confirmed hidden-process findings into userspace buffer.
 * Argument: __user pointer to struct rkd_hidden_proc[RKD_MAX_PIDS].
 * Returns:  number of entries written (as the ioctl() return value).
 *
 * Note: _IO is used (not _IOR) because the array type cannot be used
 * as an integer constant in the _IOR() size field.  The actual data
 * transfer is performed manually via copy_to_user() in chardev.c.
 */
#define RKD_IOC_GET_PROCS  _IO(RKD_IOC_MAGIC, 2)

/*
 * Check sys_call_table integrity against the baseline snapshot.
 * Argument: __user pointer to int to receive the hooked-entry count.
 * Returns:  number of hooked entries (also as the ioctl() return value).
 */
#define RKD_IOC_CHECK_SCT  _IOR(RKD_IOC_MAGIC, 3, int)

#endif /* RKDETECT_H */
