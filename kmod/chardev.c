// SPDX-License-Identifier: GPL-2.0
/*
 * chardev.c — /dev/rkdetect character device
 *
 * Provides a read/ioctl interface for the userspace daemon.
 *
 * Supported ioctls (defined in rkdetect.h):
 *
 *   RKD_IOC_SCAN        — trigger an immediate process-detection scan
 *   RKD_IOC_GET_PROCS   — drain confirmed hidden-process findings
 *   RKD_IOC_CHECK_SCT   — check sys_call_table for hooked entries
 *
 * Only one process may open /dev/rkdetect at a time (enforced by
 * atomic_t open_count).  The device is auto-created in /dev/ via
 * the misc_device subsystem so udev/mdev rules are not required.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/miscdevice.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/atomic.h>
#include <linux/slab.h>
#include "rkdetect.h"

/* Supplied by main.c so chardev.c can call baseline_check_entry */
extern struct rkd_baseline rkd_bl;

static atomic_t open_count = ATOMIC_INIT(0);

/* ------------------------------------------------------------------ */
/* File operations                                                     */
/* ------------------------------------------------------------------ */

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

static long rkd_dev_ioctl(struct file *file, unsigned int cmd,
			   unsigned long arg)
{
	int ret = 0;

	switch (cmd) {

	/* ---- RKD_IOC_SCAN: run process scan ---- */
	case RKD_IOC_SCAN:
		ret = rkd_procdet_scan();
		if (ret < 0)
			pr_err("rkdetect: scan failed: %d\n", ret);
		break;

	/* ---- RKD_IOC_GET_PROCS: drain hidden-process findings ---- */
	case RKD_IOC_GET_PROCS: {
		struct rkd_hidden_proc *buf;
		int n;

		buf = kvmalloc_array(RKD_MAX_PIDS, sizeof(*buf), GFP_KERNEL);
		if (!buf)
			return -ENOMEM;

		n = rkd_procdet_drain(buf, RKD_MAX_PIDS);

		if (n > 0 &&
		    copy_to_user((void __user *)arg, buf,
				 n * sizeof(*buf))) {
			kvfree(buf);
			return -EFAULT;
		}

		kvfree(buf);
		ret = n;   /* return value = number of entries */
		break;
	}

	/* ---- RKD_IOC_CHECK_SCT: syscall-table integrity check ---- */
	case RKD_IOC_CHECK_SCT: {
		int hooked = 0;
		unsigned int i;

		for (i = 0; i < rkd_bl.entries; i++) {
			if (rkd_baseline_check_entry(&rkd_bl, i)) {
				hooked++;
				pr_warn("rkdetect: syscall %u appears hooked (live=%px)\n",
					i, rkd_bl.table[i]);
			}
		}

		if (copy_to_user((void __user *)arg, &hooked, sizeof(hooked)))
			return -EFAULT;

		ret = hooked;
		break;
	}

	default:
		ret = -ENOTTY;
		break;
	}

	return ret;
}

/* ------------------------------------------------------------------ */
/* Misc device registration                                            */
/* ------------------------------------------------------------------ */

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

/**
 * rkd_chardev_init - register /dev/rkdetect
 *
 * Returns 0 on success, negative errno on failure.
 */
int rkd_chardev_init(void)
{
	int ret;

	ret = misc_register(&rkd_misc);
	if (ret) {
		pr_err("rkdetect: misc_register failed: %d\n", ret);
		return ret;
	}

	pr_info("rkdetect: /dev/%s registered (minor %d)\n",
		RKD_DEVNAME, rkd_misc.minor);
	return 0;
}

/**
 * rkd_chardev_exit - unregister /dev/rkdetect
 */
void rkd_chardev_exit(void)
{
	misc_deregister(&rkd_misc);
	pr_info("rkdetect: /dev/%s unregistered\n", RKD_DEVNAME);
}
