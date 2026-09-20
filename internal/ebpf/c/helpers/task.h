#ifndef CONTEXT_H
#define CONTEXT_H

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "events.h"
#include "helpers/extract/extract_from_kernel.h"

/*
 * context.h -- copy the header and task_ctx into wherever the caller's
 * event is being built.
 *
 * Both interfaces/fixed_size_event.h (writing directly into a ring
 * buffer reservation) and interfaces/variable_size_event.h (writing
 * into the front of the arena's `data`) call these against a plain
 * `struct event_hdr *` / `struct task_ctx *` -- neither function cares
 * which one it turned out to be, so the fill logic exists exactly once.
 */

static __always_inline void event_header__fill(struct event_hdr *hdr, enum event_type type, s64 ret, u32 len)
{
	u64 pid_tgid = bpf_get_current_pid_tgid();

	hdr->ts    = bpf_ktime_get_boot_ns();
	hdr->len   = len;
	hdr->type  = type;
	hdr->flags = EVT_FLAG_NONE;
	hdr->ret   = ret;
	hdr->pid   = pid_tgid >> 32;
	hdr->tid   = pid_tgid & 0xffffffff;
	hdr->cpu   = bpf_get_smp_processor_id();
}

static __always_inline void task_ctx__fill(struct task_ctx *ctx)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();

	ctx->uid  = extract__uid();
	ctx->gid  = extract__gid();
	/* euid/egid: cheap approximation for v1 -- real and effective
	 * usually coincide outside of setuid binaries. Revisit via a
	 * BPF_CORE_READ of task->cred->{euid,egid} if detection rules end
	 * up needing the distinction. */
	ctx->euid = ctx->uid;
	ctx->egid = ctx->gid;

	ctx->ppid = extract__ppid(task);
	ctx->cgroup_id = extract__cgroup_id();
	ctx->mnt_ns_id = extract__mnt_ns_id(task);
	ctx->pid_ns_id = extract__pid_ns_id(task);

	bpf_get_current_comm(&ctx->comm, sizeof(ctx->comm));
}

#endif /* CONTEXT_H */
