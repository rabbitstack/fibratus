/*
 * prctl.bpf.c -- prctl syscall tracepoint
 *
 * option/arg2..arg5 all read straight off `regs` -- see the note at
 * the top of bpf/programs/dispatcher.bpf.c. Fixed-size event: every
 * field is a plain integer, so this goes through
 * helpers/interfaces/fixed_size_event.h rather than the arena.
 *
 * No attempt is made here to interpret which PR_* option was passed --
 * see struct prctl_evt's comment in include/events.h for why that
 * belongs in the userspace detection engine, same as ptrace's request
 * codes. A few options worth knowing this syscall covers, for context:
 * PR_SET_PTRACER (whitelists a specific debugger pid against Yama's
 * ptrace_scope), PR_SET_DUMPABLE (also gates /proc/pid/mem access and
 * ptrace-ability), PR_SET_NAME (process rename), PR_SET_SECCOMP.
 */

#include <helpers/common.h>
#include <helpers/ringbuf.h>
#include <helpers/syscall.h>

BTF_TRACEPOINT_SYS_EXIT(sys_prctl, struct pt_regs *regs, long ret)
{
  struct prctl_event *evt;

  evt = ringbuf__reserve_and_store(SYSCALL_ID, ret, sizeof(*evt));
  if (!evt)
    return 0;

  /* int prctl(int option, unsigned long arg2, unsigned long arg3,
   *           unsigned long arg4, unsigned long arg5) */
  evt->option = (s32)extract__syscall_argument(regs, 0);
  evt->_pad   = 0;
  evt->arg2   = extract__syscall_argument(regs, 1);
  evt->arg3   = extract__syscall_argument(regs, 2);
  evt->arg4   = extract__syscall_argument(regs, 3);
  evt->arg5   = extract__syscall_argument(regs, 4);

  ringbuf__submit_event(evt);
  return 0;
}
