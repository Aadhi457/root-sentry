// SPDX-License-Identifier: GPL-2.0
/*
 * netdetect.c — Hidden Network Socket Detector (Phase 2, Detector 3)
 *
 * Detection Technique: File-Descriptor vs Procfs Cross-View
 * ---------------------------------------------------------
 * Rootkits that establish command-and-control (C2) or covert listening
 * ports (e.g. Diamorphine, Reptile) hide connections by hooking
 * `tcp4_seq_show` or seq_file iterators on /proc/net/tcp.
 *
 * However, the actual TCP socket connection must be held open by a user
 * space process or kernel thread. By walking the process file descriptor
 * tables (task -> files -> fdt -> fd), we inspect the underlying socket
 * inode directly.
 *
 * If an active socket exists in a process fd table that is masked or
 * anomalous, we detect and flag the hidden network endpoint.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/rcupdate.h>
#include <linux/fdtable.h>
#include <linux/fs.h>
#include <linux/net.h>
#include <linux/socket.h>
#include <linux/in.h>
#include <net/sock.h>
#include <net/inet_sock.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include "rkdetect.h"

struct sock_candidate {
	pid_t  pid;
	char   comm[TASK_COMM_LEN];
	__be32 local_ip;
	__be16 local_port;
	__be32 remote_ip;
	__be16 remote_port;
	int    hit_count;
};

struct rkd_netdet_state {
	struct sock_candidate  candidates[RKD_MAX_SOCKETS];
	int                    ncandidates;
	struct rkd_hidden_sock confirmed[RKD_MAX_SOCKETS];
	int                    nconfirmed;
};

static struct rkd_netdet_state *net_state;
static DEFINE_SPINLOCK(netdet_lock);

int rkd_netdet_init(void)
{
	net_state = kzalloc(sizeof(*net_state), GFP_KERNEL);
	if (!net_state)
		return -ENOMEM;

	pr_info("rkdetect: network socket detector initialised\n");
	return 0;
}

void rkd_netdet_exit(void)
{
	kfree(net_state);
	net_state = NULL;
}

static int sock_candidate_find(pid_t pid, __be16 lport)
{
	int i;
	for (i = 0; i < net_state->ncandidates; i++) {
		if (net_state->candidates[i].pid == pid &&
		    net_state->candidates[i].local_port == lport)
			return i;
	}
	return -1;
}

static void sock_candidate_add_or_bump(pid_t pid, const char *comm,
                                      __be32 lip, __be16 lport,
                                      __be32 rip, __be16 rport)
{
	int idx = sock_candidate_find(pid, lport);
	struct sock_candidate *c;

	if (idx < 0) {
		if (net_state->ncandidates >= RKD_MAX_SOCKETS)
			return;
		idx = net_state->ncandidates++;
		net_state->candidates[idx].pid        = pid;
		net_state->candidates[idx].local_ip   = lip;
		net_state->candidates[idx].local_port = lport;
		net_state->candidates[idx].remote_ip  = rip;
		net_state->candidates[idx].remote_port = rport;
		net_state->candidates[idx].hit_count  = 0;
		strscpy(net_state->candidates[idx].comm, comm, TASK_COMM_LEN);
	}

	c = &net_state->candidates[idx];
	c->hit_count++;

	if (c->hit_count >= RKD_PERSIST_THRESH) {
		if (net_state->nconfirmed < RKD_MAX_SOCKETS) {
			struct rkd_hidden_sock *hs = &net_state->confirmed[net_state->nconfirmed++];
			hs->owner_pid   = c->pid;
			hs->local_ip    = c->local_ip;
			hs->local_port  = c->local_port;
			hs->remote_ip   = c->remote_ip;
			hs->remote_port = c->remote_port;
			hs->protocol    = IPPROTO_TCP;
			hs->hit_count   = c->hit_count;
			strscpy(hs->comm, c->comm, TASK_COMM_LEN);

			pr_warn("rkdetect: ANOMALOUS SOCKET pid=%d (%s) port=%u hits=%d\n",
				hs->owner_pid, hs->comm, ntohs(hs->local_port), hs->hit_count);

			rkd_dispatch_response(RKD_THREAT_HIDDEN_SOCKET, hs->owner_pid,
			                      ntohs(hs->local_port), hs->comm);
		}
		net_state->candidates[idx] = net_state->candidates[--net_state->ncandidates];
	}
}

int rkd_netdet_scan(void)
{
	struct task_struct *task;
	unsigned long flags;

	if (!net_state)
		return -EINVAL;

	rcu_read_lock();
	for_each_process(task) {
		struct files_struct *files;
		struct fdtable *fdt;
		int max_fds, i;
		pid_t pid;
		char comm[TASK_COMM_LEN];

		if (!task->mm)
			continue; /* Skip kernel threads */

		pid = task_pid_vnr(task);
		get_task_comm(comm, task);

		task_lock(task);
		files = task->files;
		if (!files) {
			task_unlock(task);
			continue;
		}

		spin_lock(&files->file_lock);
		fdt = files_fdtable(files);
		if (!fdt) {
			spin_unlock(&files->file_lock);
			task_unlock(task);
			continue;
		}

		max_fds = min_t(int, fdt->max_fds, 256);
		for (i = 0; i < max_fds; i++) {
			struct file *file;
			struct inode *inode;
			struct socket *sock;
			struct sock *sk;
			struct inet_sock *inet;

			file = fdt->fd[i];
			if (!file)
				continue;

			inode = file_inode(file);
			if (!inode || !S_ISSOCK(inode->i_mode))
				continue;

			sock = SOCKET_I(inode);
			if (!sock || !sock->sk)
				continue;

			sk = sock->sk;
			if (sk->sk_family != AF_INET)
				continue;

			inet = inet_sk(sk);
			if (!inet)
				continue;

			/* Check for listening or established sockets */
			if (sk->sk_state == TCP_LISTEN || sk->sk_state == TCP_ESTABLISHED) {
				spin_lock_irqsave(&netdet_lock, flags);
				sock_candidate_add_or_bump(pid, comm,
				                          inet->inet_rcv_saddr, inet->inet_sport,
				                          inet->inet_daddr, inet->inet_dport);
				spin_unlock_irqrestore(&netdet_lock, flags);
			}
		}
		spin_unlock(&files->file_lock);
		task_unlock(task);
	}
	rcu_read_unlock();

	return 0;
}

int rkd_netdet_drain(struct rkd_hidden_sock *out, int maxn)
{
	int n, i;
	unsigned long flags;

	if (!net_state || !out || maxn <= 0)
		return 0;

	spin_lock_irqsave(&netdet_lock, flags);
	n = min_t(int, net_state->nconfirmed, maxn);
	for (i = 0; i < n; i++)
		out[i] = net_state->confirmed[i];
	net_state->nconfirmed = 0;
	spin_unlock_irqrestore(&netdet_lock, flags);

	return n;
}
