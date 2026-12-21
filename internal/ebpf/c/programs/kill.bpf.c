/*
 * kill.bpf.c -- kill, tkill and tgkill syscalls
 */

#include <helpers/common.h>
#include <helpers/ringbuf.h>
#include <helpers/syscall.h>

static __always_inline int submit_kill(struct pt_regs *regs, long ret, s32 pid,
                                       s32 sig)
{
  struct kill_event *evt;

  evt = ringbuf__reserve_and_store(bpf_get_current_task_btf(),
                                   SYSCALL_ID,
                                   ret,
                                   sizeof(*evt));
  if (!evt)
    return 0;

  evt->pid = pid;
  evt->sig = sig;

  ringbuf__submit_event(evt);
  return 0;
}

/* int kill(pid_t pid, int sig)
 * int tkill(pid_t tid, int sig) */
BTF_TRACEPOINT_SYS_EXIT(sys_kill, struct pt_regs *regs, long ret)
{
  return submit_kill(regs,
                     ret,
                     extract__syscall_argument(regs, 0),
                     extract__syscall_argument(regs, 1));
}

/* int tgkill(pid_t tgid, pid_t tid, int sig) */
BTF_TRACEPOINT_SYS_EXIT(sys_tgkill, struct pt_regs *regs, long ret)
{
  return submit_kill(regs,
                     ret,
                     extract__syscall_argument(regs, 0),
                     extract__syscall_argument(regs, 2));
}
