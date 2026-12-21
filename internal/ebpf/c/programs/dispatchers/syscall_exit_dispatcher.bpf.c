#include <helpers/common.h>
#include <helpers/syscall.h>
#include <maps/maps.h>

BTF_TRACEPOINT_SYS_EXIT(sys_exit_dispatch, struct pt_regs *regs, long ret)
{
  struct task_struct *task = bpf_get_current_task_btf();
  u32 syscall_id           = extract__syscall_id(regs);

  /* 32-bit syscalls use other numbers and registers. Decoding them as if they
   * were native would produce bogus events. */
  if (in_compat_syscall(task)
      || (syscall_id != (u32)-1 && syscall_id & X32_SYSCALL_BIT))
  {
    stats__account_compat();
    return 0;
  }

  /* also covers -1, which means that the syscall was skipped */
  if (syscall_id >= MAX_SYSCALL)
    return 0;

  /* Falls through if nothing is attached to this syscall. */
  bpf_tail_call(ctx, maps__get_syscall_exit_tail_table(), syscall_id);

  return 0;
}
