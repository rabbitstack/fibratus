#ifndef SYSCALL_H
#define SYSCALL_H

#include <helpers/common.h>

#define SYSCALL_ID extract__syscall_id(regs)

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

#endif /* SYSCALL_H */
