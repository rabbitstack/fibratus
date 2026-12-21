#ifndef TASK_H
#define TASK_H

#include <helpers/common.h>

/*
 * task.h -- extract kernel process descriptor information.
 *
 * Nothing in this file knows about events, the ring buffer, or the arena. The
 * task must be a BTF pointer, which programs get from the tracepoint or
 * iterator context, or from bpf_get_current_task_btf(). Fields are then read
 * directly, without paying for a helper call.
 */

/* Kernel 6.3 turned kernel_cap_struct from u32[2] into u64. */
struct kernel_cap_struct___old
{
  __u32 cap[2];
};

/* Kernel threads and io_uring workers never run user code. They are left out
 * of the process state and none of their lifecycle events are reported. */
static __always_inline bool is_kernel_task(struct task_struct *task)
{
  return task->flags & (PF_KTHREAD | PF_IO_WORKER);
}

/* The start time of the leader, not of the thread. It identifies the process
 * instance. */
static __always_inline u64 extract__start_boottime(struct task_struct *task)
{
  return task->group_leader->start_boottime;
}

static __always_inline u32 extract__ppid(struct task_struct *task)
{
  return task->real_parent->tgid;
}

static __always_inline u64 extract__cgroup_id(struct task_struct *task)
{
  return task->cgroups->dfl_cgrp->kn->id;
}

static __always_inline u32 extract__loginuid(struct task_struct *task)
{
  if (bpf_core_field_exists(task->loginuid)) /* CONFIG_AUDIT */
    return task->loginuid.val;
  return (u32)-1;
}

static __always_inline u64 extract__cap_effective(struct task_struct *task)
{
  const struct cred *cred = task->cred;
  const struct kernel_cap_struct___old *old
      = (const void *)&cred->cap_effective;
  u64 v = 0;

  if (bpf_core_field_exists(old->cap))
  {
    /* cap[0] holds the lower 32 bits */
    u32 cap[2] = {};
    bpf_core_read(&cap, sizeof(cap), &old->cap);
    return ((u64)cap[1] << 32) | cap[0];
  }

  bpf_probe_read_kernel(&v, sizeof(v), old);
  return v;
}

/* The executable the kernel mapped, regardless of what argv[0] says. */
static __always_inline struct file *extract__exe_file(struct task_struct *task)
{
  struct mm_struct *mm = task->mm;

  return mm ? BPF_CORE_READ(mm, exe_file) : NULL;
}

/* The open file behind the descriptor, or NULL. */
static __always_inline struct file *extract__file(struct task_struct *task,
                                                  s32 fd)
{
  struct fdtable *fdt = BPF_CORE_READ(task, files, fdt);
  struct file **fds;
  struct file *file = NULL;

  if (fd < 0 || !fdt || (u32)fd >= BPF_CORE_READ(fdt, max_fds))
    return NULL;
  fds = BPF_CORE_READ(fdt, fd);
  bpf_probe_read_kernel(&file, sizeof(file), &fds[(u32)fd]);
  return file;
}

/* The socket behind the file, or NULL if it isn't one. */
static __always_inline struct sock *extract__sock(struct file *file)
{
  struct socket *sock;

  if (!file || (BPF_CORE_READ(file, f_inode, i_mode) & S_IFMT) != S_IFSOCK)
    return NULL;
  sock = (struct socket *)BPF_CORE_READ(file, private_data);
  /* guards against files that are not backed by a socket structure */
  if (!sock || BPF_CORE_READ(sock, file) != file)
    return NULL;
  return BPF_CORE_READ(sock, sk);
}

#endif /* TASK_H */
