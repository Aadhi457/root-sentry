// SPDX-License-Identifier: GPL-2.0
/*
 * chardev.c — /dev/rkdetect character device & control interface
 *
 * Provides userspace daemon and CLI access to all detection and response
 * capabilities across Phases 1, 2, and 3:
 *
 *   RKD_IOC_SCAN           — Trigger full scan across all 4 detectors
 *   RKD_IOC_GET_PROCS      — Drain confirmed hidden processes
 *   RKD_IOC_GET_MODS       — Drain confirmed hidden kernel modules
 *   RKD_IOC_GET_NET        — Drain confirmed hidden network sockets
 *   RKD_IOC_CHECK_SCT      — Count hooked syscalls
 *   RKD_IOC_RESTORE_SCT    — Tier 3: Restore hooked syscalls back to baseline
 *   RKD_IOC_QUARANTINE_PID — Tier 2: Freeze or terminate given PID
 *   RKD_IOC_GET_EVENTS     — Tier 1: Drain security alert event log
 *   RKD_IOC_GET_STATUS     — Query system-wide telemetry counters
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/miscdevice.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/atomic.h>
#include <linux/slab.h>
#include "rkdetect.h"

extern struct rkd_baseline rkd_bl;

static atomic_t open_count = ATOMIC_INIT(0);

static int rkd_dev_open(struct inode *inode, struct file *file)
{
	if (!atomic_add_unless(&open_count, 1, 1))
		return -EBUSY;
	return 0;
}

static int rkd_dev_release(struct inode *inode, struct file *file)
{
	atomic_dec(&open_count);
	return 0;
}

static long rkd_dev_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	int ret = 0;

	switch (cmd) {

	/* ---- RKD_IOC_SCAN: Trigger full multi-detector scan ---- */
	case RKD_IOC_SCAN: {
		unsigned int i;

		/* 1. Process detector */
		rkd_procdet_scan();

		/* 2. Module detector */
		rkd_moddet_scan();

		/* 3. Network socket detector */
		rkd_netdet_scan();

		/* 4. Syscall table integrity check & auto-response */
		for (i = 0; i < rkd_bl.entries; i++) {
			if (rkd_baseline_check_entry(&rkd_bl, i)) {
				rkd_dispatch_response(RKD_THREAT_HOOKED_SYSCALL, 0, i, "sys_call_table");
			}
		}
		ret = 0;
		break;
	}

	/* ---- RKD_IOC_GET_PROCS: Drain hidden-process findings ---- */
	case RKD_IOC_GET_PROCS: {
		struct rkd_hidden_proc *buf;
		int n;

		buf = kvmalloc_array(RKD_MAX_PIDS, sizeof(*buf), GFP_KERNEL);
		if (!buf)
			return -ENOMEM;

		n = rkd_procdet_drain(buf, RKD_MAX_PIDS);
		if (n > 0 && copy_to_user((void __user *)arg, buf, n * sizeof(*buf))) {
			kvfree(buf);
			return -EFAULT;
		}

		kvfree(buf);
		ret = n;
		break;
	}

	/* ---- RKD_IOC_GET_MODS: Drain hidden-module findings ---- */
	case RKD_IOC_GET_MODS: {
		struct rkd_hidden_mod *buf;
		int n;

		buf = kvmalloc_array(RKD_MAX_MODULES, sizeof(*buf), GFP_KERNEL);
		if (!buf)
			return -ENOMEM;

		n = rkd_moddet_drain(buf, RKD_MAX_MODULES);
		if (n > 0 && copy_to_user((void __user *)arg, buf, n * sizeof(*buf))) {
			kvfree(buf);
			return -EFAULT;
		}

		kvfree(buf);
		ret = n;
		break;
	}

	/* ---- RKD_IOC_GET_NET: Drain hidden-socket findings ---- */
	case RKD_IOC_GET_NET: {
		struct rkd_hidden_sock *buf;
		int n;

		buf = kvmalloc_array(RKD_MAX_SOCKETS, sizeof(*buf), GFP_KERNEL);
		if (!buf)
			return -ENOMEM;

		n = rkd_netdet_drain(buf, RKD_MAX_SOCKETS);
		if (n > 0 && copy_to_user((void __user *)arg, buf, n * sizeof(*buf))) {
			kvfree(buf);
			return -EFAULT;
		}

		kvfree(buf);
		ret = n;
		break;
	}

	/* ---- RKD_IOC_CHECK_SCT: Syscall table integrity check ---- */
	case RKD_IOC_CHECK_SCT: {
		int hooked = 0;
		unsigned int i;

		for (i = 0; i < rkd_bl.entries; i++) {
			if (rkd_baseline_check_entry(&rkd_bl, i)) {
				hooked++;
			}
		}

		if (copy_to_user((void __user *)arg, &hooked, sizeof(hooked)))
			return -EFAULT;

		ret = hooked;
		break;
	}

	/* ---- RKD_IOC_RESTORE_SCT: Tier 3 Restore hooked syscalls ---- */
	case RKD_IOC_RESTORE_SCT: {
		int restored = rkd_restore_all_syscalls();
		if (copy_to_user((void __user *)arg, &restored, sizeof(restored)))
			return -EFAULT;
		ret = restored;
		break;
	}

	/* ---- RKD_IOC_QUARANTINE_PID: Tier 2 Quarantine target PID ---- */
	case RKD_IOC_QUARANTINE_PID: {
		pid_t target_pid;
		if (copy_from_user(&target_pid, (void __user *)arg, sizeof(target_pid)))
			return -EFAULT;

		ret = rkd_quarantine_pid(target_pid, false);
		break;
	}

	/* ---- RKD_IOC_GET_EVENTS: Tier 1 Drain alert events ---- */
	case RKD_IOC_GET_EVENTS: {
		struct rkd_event *buf;
		int n;

		buf = kvmalloc_array(RKD_MAX_EVENTS, sizeof(*buf), GFP_KERNEL);
		if (!buf)
			return -ENOMEM;

		n = rkd_drain_events(buf, RKD_MAX_EVENTS);
		if (n > 0 && copy_to_user((void __user *)arg, buf, n * sizeof(*buf))) {
			kvfree(buf);
			return -EFAULT;
		}

		kvfree(buf);
		ret = n;
		break;
	}

	/* ---- RKD_IOC_GET_STATUS: Telemetry status query ---- */
	case RKD_IOC_GET_STATUS: {
		struct rkd_status st;
		rkd_get_status(&st);

		if (copy_to_user((void __user *)arg, &st, sizeof(st)))
			return -EFAULT;

		ret = 0;
		break;
	}

	default:
		ret = -ENOTTY;
		break;
	}

	return ret;
}

static const struct file_operations rkd_fops = {
	.owner          = THIS_MODULE,
	.open           = rkd_dev_open,
	.release        = rkd_dev_release,
	.unlocked_ioctl = rkd_dev_ioctl,
	.llseek         = no_llseek,
};

static struct miscdevice rkd_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name  = RKD_DEVNAME,
	.fops  = &rkd_fops,
	.mode  = 0600,   /* root-only access */
};

int rkd_chardev_init(void)
{
	int ret = misc_register(&rkd_misc);
	if (ret) {
		pr_err("rkdetect: misc_register failed: %d\n", ret);
		return ret;
	}
	pr_info("rkdetect: /dev/%s registered (minor %d)\n", RKD_DEVNAME, rkd_misc.minor);
	return 0;
}

void rkd_chardev_exit(void)
{
	misc_deregister(&rkd_misc);
	pr_info("rkdetect: /dev/%s unregistered\n", RKD_DEVNAME);
}
