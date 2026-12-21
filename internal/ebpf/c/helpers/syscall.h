#ifndef SYSCALL_H
#define SYSCALL_H

#include <helpers/common.h>

#define SYSCALL_ID extract__syscall_id(regs)

/**
 * @brief Read the `idx`-th syscall argument register (0-based) out of the trap
 * frame. The syscall ABI passes the fourth argument in r10, unlike the
 * function call ABI, hence the _SYSCALL accessors.
 */
static __always_inline unsigned long
extract__syscall_argument(struct pt_regs *regs, int idx)
{
  switch (idx)
  {
  case 0:
    return PT_REGS_PARM1_CORE_SYSCALL(regs);
  case 1:
    return PT_REGS_PARM2_CORE_SYSCALL(regs);
  case 2:
    return PT_REGS_PARM3_CORE_SYSCALL(regs);
  case 3:
    return PT_REGS_PARM4_CORE_SYSCALL(regs);
  case 4:
    return PT_REGS_PARM5_CORE_SYSCALL(regs);
  case 5:
    return PT_REGS_PARM6_CORE_SYSCALL(regs);
  default:
    return 0;
  }
}

static __always_inline u32 extract__syscall_id(struct pt_regs *regs)
{
  return (u32)BPF_CORE_READ(regs, orig_ax);
}

/* Whether the task is executing a syscall through the 32-bit entry points,
 * where the numbers and the argument registers have a different meaning. */
static __always_inline bool in_compat_syscall(struct task_struct *task)
{
  return task->thread_info.status & TS_COMPAT;
}

#endif /* SYSCALL_H */
