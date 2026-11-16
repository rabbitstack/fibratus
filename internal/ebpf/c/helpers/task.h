#ifndef TASK_H
#define TASK_H

#include <definitions/events.h>
#include <helpers/common.h>

/*
 * task.h -- extract kernel process descriptor information.
 *
 * Nothing in this file knows about events, the ring buffer, or the
 * arena. It only knows how to pull a value out of `task_struct` /
 * `pt_regs` / `mm_struct`. helpers/store/*.h and the `*_x` programs are
 * the only callers -- if a value needs massaging into event-wire form
 * (e.g. splitting a u64 into uid/gid halves), that massaging belongs in
 * store, not here.
 */

#define MAX_ARGS 8 /* execve argv[] slots we bother capturing */
#define ARG_LEN 64 /* per-argv truncation length */

#define MAX_ENVS 64 /* execve envp[] slots we bother capturing */
#define ENV_LEN 265 /* per-envp truncation length */

#define PATH_BUF_LEN 1024 /* power of two */
#define PATH_MAX_DEPTH 24

/* ------------------------------------------------------------------ */
/* CO-RE flavors for fields that changed across kernel versions       */
/* ------------------------------------------------------------------ */
struct kernel_cap_struct___old
{
  __u32 cap[2];
};

/* Extractors */
static __always_inline u32 extract__uid(void)
{
  return bpf_get_current_uid_gid() & 0xffffffff;
}

static __always_inline u32 extract__gid(void)
{
  return bpf_get_current_uid_gid() >> 32;
}

static __always_inline u32 extract__ppid(struct task_struct *task)
{
  return BPF_CORE_READ(task, real_parent, tgid);
}

static __always_inline u64 extract__start_boottime(struct task_struct *task)
{
  return BPF_CORE_READ(task, start_boottime);
}

static __always_inline const struct cred *
extract__task_cred(struct task_struct *task)
{
  return BPF_CORE_READ(task, cred);
}

static __always_inline u64 extract__cgroup_id(void)
{
  return bpf_get_current_cgroup_id();
}

static __always_inline u64 extract__mnt_ns_id(struct task_struct *task)
{
  return BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);
}

static __always_inline u64 extract__pid_ns_id(struct task_struct *task)
{
  return BPF_CORE_READ(task, nsproxy, pid_ns_for_children, ns.inum);
}

static __always_inline u64 extract__mm_arg_start(struct task_struct *task)
{
  return BPF_CORE_READ(task, mm, arg_start);
}

static __always_inline u64 extract__mm_arg_end(struct task_struct *task)
{
  return BPF_CORE_READ(task, mm, arg_end);
}

static __always_inline u64 extract__mm_env_start(struct task_struct *task)
{
  return BPF_CORE_READ(task, mm, env_start);
}

static __always_inline u64 extract__mm_env_end(struct task_struct *task)
{
  return BPF_CORE_READ(task, mm, env_end);
}

static __always_inline u32 extract__tty(struct task_struct *task)
{
  struct tty_struct *tty = BPF_CORE_READ(task, signal, tty);
  struct tty_driver *drv;
  u32 major, minor;

  if (!tty)
    return 0;
  drv = BPF_CORE_READ(tty, driver);
  if (!drv)
    return 0;

  major = BPF_CORE_READ(drv, major);
  minor
      = (u32)BPF_CORE_READ(drv, minor_start) + (u32)BPF_CORE_READ(tty, index);

  /* encode device */
  return (minor & 0xff) | (major << 8) | ((minor & ~0xffU) << 12);
}

static __always_inline u64 extract__cap(const kernel_cap_t *p)
{
  const struct kernel_cap_struct___old *old = (const void *)p;

  /* kernel 6.3 changed the kernel_cap_struct member's type and renamed it */
  if (bpf_core_field_exists(old->cap))
  {
    u32 lo = 0, hi = 0;
    bpf_core_read(&lo, sizeof(lo), &old->cap[0]);
    bpf_core_read(&hi, sizeof(hi), &old->cap[1]);
    return ((u64)hi << 32) | lo;
  }

  u64 v = 0;
  bpf_core_read(&v, sizeof(v), p); /* kernel_cap_t { u64 val; } */
  return v;
}

static __always_inline u32 extract__loginuid(struct task_struct *task)
{
  if (bpf_core_field_exists(task->loginuid)) /* CONFIG_AUDIT */
    return BPF_CORE_READ(task, loginuid.val);
  return (u32)-1;
}

#endif /* TASK_H */
