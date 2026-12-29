/*
 * sched_process_exit.bpf.c -- termination of processes and threads
 *
 * exit and exit_group never return, so their syscall exits never fire. The
 * tracepoint also covers the tasks killed by a signal.
 *
 * There are no parameters. The header carries the wait status, which is the
 * exit code shifted by 8 bits, combined with the number of the signal.
 */

#include <helpers/callstack.h>
#include <helpers/common.h>
#include <helpers/preempt.h>
#include <helpers/ring.h>
#include <helpers/syscall.h>
#include <helpers/task.h>
#include <maps/maps.h>

#define SIGNAL_GROUP_EXIT 0x00000004

SEC("tp_btf/sched_process_exit")
int BPF_PROG(sched_process_exit, struct task_struct *task)
{
  preempt__guard();
  struct pt_regs *regs         = (struct pt_regs *)bpf_task_pt_regs(task);
  struct signal_struct *signal = task->signal;
  enum event_type type         = EVT_EXIT_THREAD;
  s64 status                   = task->exit_code;
  u32 nr                       = syscall__native_nr(task, regs);
  /*
   * The live counter is decremented before the tracepoint fires, so zero means
   * that the whole thread group is gone. The leader may well exit before other
   * threads do. Threads that die concurrently can both observe zero, and
   * userspace discards the duplicate.
   */
  const bool is_last = signal->live.counter == 0;
  struct ring ring;

  /*
   * The workers of io_uring count as threads of the process. They are not
   * reported, but the process may end with one of them.
   */
  if (task->flags & PF_KTHREAD || (is_kernel_task(task) && !is_last))
    return 0;
  callstack__clear_pending();
  /* a signal can strike in the middle of any syscall */
  if (nr != NR_EXIT && nr != NR_EXIT_GROUP)
    nr = 0;

  if (is_last)
  {
    type = EVT_EXIT;
    if (signal->flags & SIGNAL_GROUP_EXIT)
      status = signal->group_exit_code;
    maps__unfilter(task->tgid);
  }

  if (ring__reserve_event(&ring, task, type, nr, status, 0))
    ring__submit_event(&ring);
  return 0;
}
