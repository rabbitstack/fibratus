#ifndef CONTEXT_H
#define CONTEXT_H

#include <bpf/bpf_helpers.h>
#include <definitions/events.h>
#include <helpers/task.h>

/*
 * context.h -- copy the header and task_ctx into wherever the caller's
 * event is being built.
 *
 * Both variable and fixed size programs call these against a plain
 * `struct event_hdr *` / `struct task_ctx *`. Neither function cares
 * which one it turned out to be, so the fill logic exists exactly once.
 */

/*
 * The one place that knows how big the header +
 * task_ctx prefix common to every event is. Both
 * helpers/interfaces/fixed_size_event.h (which adds this to a
 * compile-time-known body size before reserving) and
 * helpers/interfaces/variable_size_event.h (which adds it to
 * arena->payload_pos after the body's been collected) go through this
 * instead of hand-rolling the same `sizeof(...) + sizeof(...)` twice.
 */
static __always_inline u32 shared_size__prefix(void)
{
  return sizeof(struct event_hdr) + sizeof(struct task_ctx);
}

static __always_inline void
init__event_header(struct event_hdr *hdr, event_type type, s64 ret, u32 len)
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

static __always_inline void init__task_ctx(struct task_ctx *ctx)
{
  struct task_struct *task = (struct task_struct *)bpf_get_current_task();

  ctx->uid = extract__uid();
  ctx->gid = extract__gid();

  const struct cred *cred = extract__task_cred(task);
  if (cred)
  {
    ctx->euid = BPF_CORE_READ(task, cred, euid.val);
    ctx->egid = BPF_CORE_READ(task, cred, egid.val);
  }

  ctx->ppid           = extract__ppid(task);
  ctx->cgroup_id      = extract__cgroup_id();
  ctx->start_boottime = extract__start_boottime(task);
  ctx->loginuid       = extract__loginuid(task);

  bpf_get_current_comm(&ctx->comm, sizeof(ctx->comm));
}

#endif /* CONTEXT_H */
