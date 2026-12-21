#ifndef CONTEXT_H
#define CONTEXT_H

#include <definitions/events.h>
#include <helpers/common.h>
#include <helpers/task.h>

/*
 * context.h -- fill the header and the task context shared by all events.
 */

static __always_inline u32 shared_size__prefix(void)
{
  return sizeof(struct event_hdr) + sizeof(struct task_ctx);
}

static __always_inline void init__event_header(struct event_hdr *hdr,
                                               struct task_struct *task,
                                               event_type type, s64 ret,
                                               u32 len)
{
  hdr->ts    = bpf_ktime_get_boot_ns();
  hdr->ret   = ret;
  hdr->pid   = task->tgid;
  hdr->tid   = task->pid;
  hdr->type  = type;
  hdr->cpu   = bpf_get_smp_processor_id();
  hdr->flags = EVT_FLAG_NONE;
  hdr->len   = len;
}

static __always_inline void init__task_ctx(struct task_ctx *ctx,
                                           struct task_struct *task)
{
  const struct cred *cred = task->cred;

  ctx->cgroup_id      = extract__cgroup_id(task);
  ctx->start_boottime = extract__start_boottime(task);
  ctx->ppid           = extract__ppid(task);
  ctx->uid            = cred->uid.val;
  ctx->gid            = cred->gid.val;
  ctx->euid           = cred->euid.val;
  ctx->egid           = cred->egid.val;
  ctx->loginuid       = extract__loginuid(task);

  bpf_probe_read_kernel(&ctx->comm, sizeof(ctx->comm), &task->comm);
}

#endif /* CONTEXT_H */
