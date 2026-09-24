#ifndef KERNEL_EXTRACT_H
#define KERNEL_EXTRACT_H

#include <definitions/events.h>
#include <helpers/common.h>

/*
 * kernel_extract.h -- extract kernel information.
 *
 * Nothing in this file knows about events, the ring buffer, or the
 * arena; it only knows how to pull a value out of `task_struct` /
 * `pt_regs` / `mm_struct`. helpers/store/*.h and the `*_x` programs are
 * the only callers -- if a value needs massaging into event-wire form
 * (e.g. splitting a u64 into uid/gid halves), that massaging belongs in
 * store, not here.
 */

/**
 * @brief Read the `idx`-th syscall argument register (0-based) out of
 * the entry trap frame. Centralizing this instead of scattering
 * `PT_REGS_PARMx_CORE()` calls through every handler means adding a
 * 6th-argument syscall later is a one-line change here, not a hunt
 * through every syscall program that might need it.
 */
static __always_inline unsigned long
extract__syscall_argument(struct pt_regs *regs, int idx)
{
  switch (idx)
  {
  case 0:
    return PT_REGS_PARM1_CORE(regs);
  case 1:
    return PT_REGS_PARM2_CORE(regs);
  case 2:
    return PT_REGS_PARM3_CORE(regs);
  case 3:
    return PT_REGS_PARM4_CORE(regs);
  case 4:
    return PT_REGS_PARM5_CORE(regs);
  case 5:
    return PT_REGS_PARM6_CORE(regs);
  default:
    return 0;
  }
}

static __always_inline long extract__syscall_id(struct pt_regs *regs)
{
  return BPF_CORE_READ(regs, orig_ax);
}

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

/* Byte range of the current task's own argv[] on its initial user
 * stack -- see the execve.bpf.c comment for why we read this instead
 * of the syscall's original argv pointer argument. */
static __always_inline u64 extract__mm_arg_start(struct task_struct *task)
{
  return BPF_CORE_READ(task, mm, arg_start);
}

static __always_inline u64 extract__mm_arg_end(struct task_struct *task)
{
  return BPF_CORE_READ(task, mm, arg_end);
}

#endif /* KERNEL_EXTRACT_H */
