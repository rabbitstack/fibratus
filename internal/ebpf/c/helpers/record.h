#ifndef RECORD_H
#define RECORD_H

#include <definitions/events.h>
#include <helpers/common.h>
#include <helpers/cred.h>

/*
 * record.h -- fill in the header and the task context shared by all records.
 */

#define RECORD_PREFIX_LEN (sizeof(struct event_hdr) + sizeof(struct task_ctx))

/*
 * The start time of the leader, not of the thread. It identifies the process
 * instance.
 */
static __always_inline u64 extract__start_boottime(struct task_struct *task)
{
  return task->group_leader->start_boottime;
}

static __always_inline u32 extract__ppid(struct task_struct *task)
{
  return task->real_parent->tgid;
}

/*
 * The leader of the process group or session, by its pid in the initial
 * namespace. Both live on after the leader has exited.
 */
static __always_inline u32 extract__leader(struct task_struct *task,
                                           enum pid_type type)
{
  return task->signal->pids[type]->numbers[0].nr;
}

static __always_inline void record__init_header(struct event_hdr *hdr,
                                                struct task_struct *task,
                                                enum event_type type, u16 nr,
                                                s64 ret, u32 len)
{
  hdr->ts        = bpf_ktime_get_boot_ns();
  hdr->ret       = ret;
  hdr->pid       = task->tgid;
  hdr->tid       = task->pid;
  hdr->ppid      = extract__ppid(task);
  hdr->len       = len;
  hdr->task_info = 0;
  hdr->type      = type;
  hdr->syscall   = nr;
  hdr->cpu       = bpf_get_smp_processor_id();
  hdr->flags     = 0;
}

static __always_inline void record__init_task(struct task_ctx *ctx,
                                              struct task_struct *task)
{
  const struct cred *cred = task->cred;
  const u64 *comm         = (const void *)&task->comm;

  ctx->start_boottime = extract__start_boottime(task);
  ctx->exec_id        = task->self_exec_id;
  ctx->cap_effective  = extract__caps(&cred->cap_effective);
  ctx->uid            = cred->uid.val;
  ctx->gid            = cred->gid.val;
  ctx->euid           = cred->euid.val;
  ctx->egid           = cred->egid.val;
  ctx->suid           = cred->suid.val;
  ctx->sgid           = cred->sgid.val;
  ctx->pgid           = extract__leader(task, PIDTYPE_PGID);
  ctx->sid            = extract__leader(task, PIDTYPE_SID);

  _Static_assert(COMM_LEN == 2 * sizeof(u64), "comm size");
  ((u64 *)ctx->comm)[0] = comm[0];
  ((u64 *)ctx->comm)[1] = comm[1];
}

#endif /* RECORD_H */
