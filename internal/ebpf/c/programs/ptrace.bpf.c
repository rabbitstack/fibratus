/*
 * ptrace.bpf.c -- ptrace syscall
 *
 * The arguments are passed on verbatim. Interpreting the requests belongs in
 * userspace.
 */

#include <helpers/common.h>
#include <helpers/ringbuf.h>
#include <helpers/syscall.h>

BTF_TRACEPOINT_SYS_EXIT(sys_ptrace, struct pt_regs *regs, long ret)
{
  struct ptrace_event *evt;

  evt = ringbuf__reserve_and_store(bpf_get_current_task_btf(),
                                   SYSCALL_ID,
                                   ret,
                                   sizeof(*evt));
  if (!evt)
    return 0;

  evt->request    = extract__syscall_argument(regs, 0);
  evt->target_pid = extract__syscall_argument(regs, 1);
  evt->_pad       = 0;
  evt->addr       = extract__syscall_argument(regs, 2);
  evt->data       = extract__syscall_argument(regs, 3);

  ringbuf__submit_event(evt);
  return 0;
}
