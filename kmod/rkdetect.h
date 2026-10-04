/* SPDX-License-Identifier: GPL-2.0 */
/*
 * rkdetect.h — Shared declarations for the rkdetect LKM
 *
 * Covers 50%+ of the 6-phase roadmap:
 * Phase 1: Foundations & Baseline (symbol resolution + sys_call_table baseline)
 * Phase 2: Detection Engine (hidden processes, hidden modules, hidden net sockets, syscall table)
 * Phase 3: Response Engine (Tier 1 Alert, Tier 2 Quarantine, Tier 3 Restore, Confidence Dispatcher)
 */
#ifndef RKDETECT_H
#define RKDETECT_H

#include <linux/types.h>
#include <linux/sched.h>  /* TASK_COMM_LEN */

/* ------------------------------------------------------------------ */
/* Tunables & Constants                                               */
/* ------------------------------------------------------------------ */

#define RKD_MAX_SYSCALLS     450
#define RKD_MAX_PIDS         8192
#define RKD_MAX_MODULES      512
#define RKD_MAX_SOCKETS      4096
#define RKD_MAX_EVENTS       256
#define RKD_MOD_NAME_LEN     56

#define RKD_PERSIST_THRESH   2
#define RKD_DEVNAME          "rkdetect"

/* ------------------------------------------------------------------ */
/* Tiered Response Engine Constants                                   */
/* ------------------------------------------------------------------ */

enum rkd_response_tier {
	RKD_TIER_NONE       = 0,
	RKD_TIER_ALERT      = 1, /* Tier 1: Structured logging to kmsg/daemon */
	RKD_TIER_QUARANTINE = 2, /* Tier 2: Freeze task via SIGSTOP / kill */
	RKD_TIER_RESTORE    = 3, /* Tier 3: Memory restoration (sys_call_table) */
};

enum rkd_threat_type {
	RKD_THREAT_HOOKED_SYSCALL = 1,
	RKD_THREAT_HIDDEN_PROC    = 2,
	RKD_THREAT_HIDDEN_MODULE  = 3,
	RKD_THREAT_HIDDEN_SOCKET  = 4,
};

/* ------------------------------------------------------------------ */
/* Detection Structs                                                  */
/* ------------------------------------------------------------------ */

/**
 * struct rkd_hidden_proc - one confirmed-hidden process finding
 */
struct rkd_hidden_proc {
	pid_t pid;
	char  comm[TASK_COMM_LEN];
	int   hit_count;
};

/**
 * struct rkd_hidden_mod - one confirmed-hidden module finding
 */
struct rkd_hidden_mod {
	char          name[RKD_MOD_NAME_LEN];
	unsigned long base_addr;
	unsigned long size;
	int           hit_count;
};

/**
 * struct rkd_hidden_sock - one confirmed-hidden network socket finding
 */
struct rkd_hidden_sock {
	pid_t         owner_pid;
	char          comm[TASK_COMM_LEN];
	__be32        local_ip;
	__be16        local_port;
	__be32        remote_ip;
	__be16        remote_port;
	int           protocol;  /* IPPROTO_TCP or IPPROTO_UDP */
	int           hit_count;
};

/**
 * struct rkd_event - security alert event for Tier 1 Response
 */
struct rkd_event {
	u64                   timestamp_ns;
	enum rkd_threat_type  threat_type;
	enum rkd_response_tier applied_tier;
	int                   confidence_score; /* 0 to 100 */
	pid_t                 target_pid;
	unsigned int          syscall_nr;
	char                  description[128];
};

/**
 * struct rkd_status - aggregate telemetry from all detectors & response engine
 */
struct rkd_status {
	unsigned int total_scans;
	unsigned int hooked_syscalls;
	unsigned int restored_syscalls;
	unsigned int hidden_procs_detected;
	unsigned int procs_quarantined;
	unsigned int hidden_mods_detected;
	unsigned int hidden_socks_detected;
	unsigned int total_alerts_emitted;
};

/* ------------------------------------------------------------------ */
/* Symbol-resolution API  (symbols.c)                                 */
/* ------------------------------------------------------------------ */

int   rkd_symbols_init(void);
void  rkd_symbols_exit(void);
void *rkd_lookup_name(const char *name);

/* ------------------------------------------------------------------ */
/* Baseline API  (baseline.c)                                         */
/* ------------------------------------------------------------------ */

struct rkd_baseline {
	void         **table;
	unsigned int   entries;
	void          **snapshot;
	unsigned long  stext;
	unsigned long  etext;
};

int  rkd_baseline_capture(struct rkd_baseline *bl);
void rkd_baseline_release(struct rkd_baseline *bl);
int  rkd_baseline_check_entry(const struct rkd_baseline *bl, unsigned int idx);

/* ------------------------------------------------------------------ */
/* Detectors API                                                      */
/* ------------------------------------------------------------------ */

/* 1. Hidden Process Detector (procdetect.c) */
int  rkd_procdet_init(void);
void rkd_procdet_exit(void);
int  rkd_procdet_scan(void);
int  rkd_procdet_drain(struct rkd_hidden_proc *out, int maxn);

/* 2. Hidden Module Detector (moddetect.c) */
int  rkd_moddet_init(void);
void rkd_moddet_exit(void);
int  rkd_moddet_scan(void);
int  rkd_moddet_drain(struct rkd_hidden_mod *out, int maxn);

/* 3. Hidden Socket Detector (netdetect.c) */
int  rkd_netdet_init(void);
void rkd_netdet_exit(void);
int  rkd_netdet_scan(void);
int  rkd_netdet_drain(struct rkd_hidden_sock *out, int maxn);

/* ------------------------------------------------------------------ */
/* Response Engine API  (response.c)                                  */
/* ------------------------------------------------------------------ */

int  rkd_response_init(void);
void rkd_response_exit(void);

/* Tier 1: Structured Alert */
void rkd_emit_alert(enum rkd_threat_type threat, enum rkd_response_tier tier,
                    int confidence, pid_t pid, unsigned int sc_nr,
                    const char *fmt, ...);
int  rkd_drain_events(struct rkd_event *out, int maxn);

/* Tier 2: Quarantine Process (SIGSTOP or SIGKILL) */
int  rkd_quarantine_pid(pid_t pid, bool terminate);

/* Tier 3: Restore Syscall Entry */
int  rkd_restore_syscall(unsigned int nr);
int  rkd_restore_all_syscalls(void);

/* Confidence Dispatcher: automatically evaluate finding and trigger response */
void rkd_dispatch_response(enum rkd_threat_type threat, pid_t pid,
                           unsigned int sc_nr, const char *name);

/* Telemetry Status */
void rkd_get_status(struct rkd_status *status);

/* ------------------------------------------------------------------ */
/* Chardev API  (chardev.c)                                           */
/* ------------------------------------------------------------------ */

int  rkd_chardev_init(void);
void rkd_chardev_exit(void);

/* ------------------------------------------------------------------ */
/* IOCTL Interface                                                    */
/* ------------------------------------------------------------------ */

#define RKD_IOC_MAGIC  'R'

/* Trigger full scan across all 4 detectors */
#define RKD_IOC_SCAN              _IO(RKD_IOC_MAGIC, 1)

/* Drain confirmed hidden processes */
#define RKD_IOC_GET_PROCS         _IO(RKD_IOC_MAGIC, 2)

/* Check syscall table integrity against baseline */
#define RKD_IOC_CHECK_SCT         _IOR(RKD_IOC_MAGIC, 3, int)

/* Drain confirmed hidden modules */
#define RKD_IOC_GET_MODS          _IO(RKD_IOC_MAGIC, 4)

/* Drain confirmed hidden sockets */
#define RKD_IOC_GET_NET           _IO(RKD_IOC_MAGIC, 5)

/* Tier 3: Restore hooked syscalls back to baseline */
#define RKD_IOC_RESTORE_SCT       _IOR(RKD_IOC_MAGIC, 6, int)

/* Tier 2: Quarantine given PID (arg = pid_t) */
#define RKD_IOC_QUARANTINE_PID    _IOW(RKD_IOC_MAGIC, 7, pid_t)

/* Tier 1: Drain security event alerts */
#define RKD_IOC_GET_EVENTS        _IO(RKD_IOC_MAGIC, 8)

/* Query overall system status & stats */
#define RKD_IOC_GET_STATUS        _IOR(RKD_IOC_MAGIC, 9, struct rkd_status)

#endif /* RKDETECT_H */
