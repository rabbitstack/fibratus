//go:build ignore

#include "common/events.h"
#include "bpf_core_read.h"
#include "bpf_tracing.h"

char LICENSE[] SEC("license") = "Dual MIT/GPL";

#define SIGNAL_GROUP_EXIT_FLAG 0x00000004

/* Exits are captured from sched_process_exit rather than the
 * syscalls/sys_exit_{exit,exit_group} tracepoints: those syscalls never
 * return, so their exit tracepoints never fire. The scheduler hook also
 * covers processes terminated by signals, which never enter exit_group.
 *
 * The kernel decrements signal->live before the tracepoint fires, so zero
 * means the whole thread group is gone. The leader may well exit first, while
 * other threads keep the process running. Threads that die concurrently can
 * both observe zero; userspace discards the duplicate.
 */
SEC("tp_btf/sched_process_exit")
int BPF_PROG(handle_sched_process_exit, struct task_struct *task)
{
	struct syscall_event *e;
	struct task_struct *leader;
	struct task_struct *parent;
	struct signal_struct *signal;
	const struct cred *cred;
	int group_dead;

	if (!task)
		return 0;
	if (!type_enabled(EVT_TYPE_EXIT))
		return 0;

	signal = task->signal;
	leader = task->group_leader;
	if (!signal || !leader)
		return 0;
	group_dead = signal->live.counter == 0;

	e = reserve_event();
	if (!e)
		return 0;

	e->type = group_dead ? EVT_TYPE_EXIT : EVT_TYPE_THREAD_EXIT;
	/* Raw wait status: (code << 8) | termination signal. */
	e->retval = task->exit_code;
	if (group_dead && (signal->flags & SIGNAL_GROUP_EXIT_FLAG))
		e->retval = signal->group_exit_code;
	e->pid = task->tgid;
	e->tid = task->pid;
	e->tgid = task->tgid;
	e->start_boottime = leader->start_boottime;
	__builtin_memcpy(&e->comm, leader->comm, sizeof(e->comm));

	parent = leader->real_parent;
	if (parent)
		e->ppid = parent->tgid;

	cred = task->real_cred;
	if (cred) {
		e->uid = cred->euid.val;
		e->gid = cred->egid.val;
	}

	bpf_ringbuf_submit(e, 0);
	return 0;
}
