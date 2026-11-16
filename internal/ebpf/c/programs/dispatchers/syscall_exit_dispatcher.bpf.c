#include <helpers/common.h>
#include <helpers/syscall.h>
#include <maps/maps.h>

BTF_TRACEPOINT_SYS_EXIT(sys_exit_dispatch, struct pt_regs *regs, long ret)
{
  u32 syscall_id = extract__syscall_id(regs);

  if (syscall_id >= MAX_EVT)
    return 0;

  /* Falls through silently if no slot is populated for this syscall.
   * That's the expected case for every syscall we don't instrument. */
  bpf_tail_call(ctx, maps__get_syscall_exit_tail_table(), syscall_id);

  return 0;
}
