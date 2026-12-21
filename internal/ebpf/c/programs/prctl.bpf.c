/*
 * prctl.bpf.c -- prctl syscall
 *
 * The arguments are passed on verbatim. Interpreting the options belongs in
 * userspace.
 */

#include <helpers/common.h>
#include <helpers/ringbuf.h>
#include <helpers/syscall.h>

BTF_TRACEPOINT_SYS_EXIT(sys_prctl, struct pt_regs *regs, long ret)
{
  struct prctl_event *evt;

  evt = ringbuf__reserve_and_store(bpf_get_current_task_btf(),
                                   SYSCALL_ID,
                                   ret,
                                   sizeof(*evt));
  if (!evt)
    return 0;

  evt->option = extract__syscall_argument(regs, 0);
  evt->_pad   = 0;
  evt->arg2   = extract__syscall_argument(regs, 1);
  evt->arg3   = extract__syscall_argument(regs, 2);
  evt->arg4   = extract__syscall_argument(regs, 3);
  evt->arg5   = extract__syscall_argument(regs, 4);

  ringbuf__submit_event(evt);
  return 0;
}
