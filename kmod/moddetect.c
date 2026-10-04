// SPDX-License-Identifier: GPL-2.0
/*
 * moddetect.c — Hidden Kernel Module Detector (Phase 2, Detector 2)
 *
 * Detection Technique: Cross-View Comparison
 * -------------------------------------------
 * Classic Linux rootkits (e.g. Diamorphine, Reptile, adore-ng) hide
 * from `lsmod` and `/proc/modules` by unlinking themselves from the
 * kernel's global module list:
 *     list_del(&THIS_MODULE->list);
 *
 * However, the kernel's driver/kobject subsystem also tracks loaded modules
 * via `module_kset` (which populates /sys/module/<name>). Most rootkits
 * avoid deleting their kobject because doing so destabilizes sysfs refcounts.
 *
 * Detector algorithm:
 * 1. Resolve `modules` list head and `module_kset` via rkd_lookup_name.
 * 2. Walk `module_kset->list` to collect all module kobject names.
 * 3. Walk the standard `modules` list to verify presence.
 * 4. Any module present in `module_kset` but absent from `modules` is
 *    identified as an unlinked (hidden) module.
 * 5. Findings require RKD_PERSIST_THRESH consecutive scans before confirmation.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/kobject.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include "rkdetect.h"

struct mod_candidate {
	char name[RKD_MOD_NAME_LEN];
	int  hit_count;
};

struct rkd_moddet_state {
	struct mod_candidate  candidates[RKD_MAX_MODULES];
	int                   ncandidates;
	struct rkd_hidden_mod confirmed[RKD_MAX_MODULES];
	int                   nconfirmed;
};

static struct rkd_moddet_state *mod_state;
static DEFINE_SPINLOCK(moddet_lock);

static struct list_head *kernel_modules_list;
static struct kset **kernel_module_kset;

int rkd_moddet_init(void)
{
	mod_state = kzalloc(sizeof(*mod_state), GFP_KERNEL);
	if (!mod_state)
		return -ENOMEM;

	kernel_modules_list = (struct list_head *)rkd_lookup_name("modules");
	kernel_module_kset  = (struct kset **)rkd_lookup_name("module_kset");

	pr_info("rkdetect: module detector initialised (modules_list=%px, module_kset=%px)\n",
		kernel_modules_list, kernel_module_kset ? *kernel_module_kset : NULL);

	return 0;
}

void rkd_moddet_exit(void)
{
	kfree(mod_state);
	mod_state = NULL;
}

static bool is_module_in_list(const char *name)
{
	struct module *mod;

	if (!kernel_modules_list)
		return true; /* Can't verify, avoid false positives */

	/* Modules list is protected by module_mutex in kernel, or safe to read */
	list_for_each_entry(mod, kernel_modules_list, list) {
		if (strncmp(mod->name, name, RKD_MOD_NAME_LEN) == 0)
			return true;
	}
	return false;
}

static int mod_candidate_find(const char *name)
{
	int i;
	for (i = 0; i < mod_state->ncandidates; i++) {
		if (strncmp(mod_state->candidates[i].name, name, RKD_MOD_NAME_LEN) == 0)
			return i;
	}
	return -1;
}

static void mod_candidate_add_or_bump(const char *name)
{
	int idx = mod_candidate_find(name);
	struct mod_candidate *c;

	if (idx < 0) {
		if (mod_state->ncandidates >= RKD_MAX_MODULES)
			return;
		idx = mod_state->ncandidates++;
		strscpy(mod_state->candidates[idx].name, name, RKD_MOD_NAME_LEN);
		mod_state->candidates[idx].hit_count = 0;
	}

	c = &mod_state->candidates[idx];
	c->hit_count++;

	if (c->hit_count >= RKD_PERSIST_THRESH) {
		if (mod_state->nconfirmed < RKD_MAX_MODULES) {
			struct rkd_hidden_mod *hm = &mod_state->confirmed[mod_state->nconfirmed++];
			strscpy(hm->name, c->name, RKD_MOD_NAME_LEN);
			hm->hit_count = c->hit_count;
			hm->base_addr = 0;
			hm->size      = 0;

			pr_warn("rkdetect: HIDDEN MODULE detected: %s (hits=%d)\n",
				hm->name, hm->hit_count);

			rkd_dispatch_response(RKD_THREAT_HIDDEN_MODULE, 0, 0, hm->name);
		}
		mod_state->candidates[idx] = mod_state->candidates[--mod_state->ncandidates];
	}
}

static void mod_candidate_remove(const char *name)
{
	int idx = mod_candidate_find(name);
	if (idx >= 0)
		mod_state->candidates[idx] = mod_state->candidates[--mod_state->ncandidates];
}

int rkd_moddet_scan(void)
{
	struct kset *kset;
	struct kobject *kobj;
	unsigned long flags;

	if (!mod_state)
		return -EINVAL;

	if (!kernel_module_kset || !(*kernel_module_kset))
		return 0;

	kset = *kernel_module_kset;

	spin_lock(&kset->list_lock);
	list_for_each_entry(kobj, &kset->list, entry) {
		const char *name = kobject_name(kobj);
		if (!name || name[0] == '\0')
			continue;

		if (!is_module_in_list(name)) {
			spin_lock_irqsave(&moddet_lock, flags);
			mod_candidate_add_or_bump(name);
			spin_unlock_irqrestore(&moddet_lock, flags);
		} else {
			spin_lock_irqsave(&moddet_lock, flags);
			mod_candidate_remove(name);
			spin_unlock_irqrestore(&moddet_lock, flags);
		}
	}
	spin_unlock(&kset->list_lock);

	return 0;
}

int rkd_moddet_drain(struct rkd_hidden_mod *out, int maxn)
{
	int n, i;
	unsigned long flags;

	if (!mod_state || !out || maxn <= 0)
		return 0;

	spin_lock_irqsave(&moddet_lock, flags);
	n = min_t(int, mod_state->nconfirmed, maxn);
	for (i = 0; i < n; i++)
		out[i] = mod_state->confirmed[i];
	mod_state->nconfirmed = 0;
	spin_unlock_irqrestore(&moddet_lock, flags);

	return n;
}
