/*
 * exit.bpf.c -- termination of processes and threads
 *
 * exit and exit_group never return, so their syscall exits never fire. The
 * scheduler tracepoint also covers tasks killed by a signal.
 *
 * The header carries the wait status: (code << 8) | termination signal. There
 * are no parameters.
 */

#include <helpers/common.h>
#include <helpers/ringbuf.h>

#define SIGNAL_GROUP_EXIT 0x00000004

SEC("tp_btf/sched_process_exit")
int BPF_PROG(sched_process_exit, struct task_struct *task)
{
  struct signal_struct *signal = task->signal;
  event_type type              = EVT_THREAD_EXIT;
  s64 status                   = task->exit_code;
  void *evt;

  if (is_kernel_task(task))
    return 0;

  /* The live counter is decremented before the tracepoint fires, so zero means
   * that the whole thread group is gone. The leader may well exit before other
   * threads do. Threads that die concurrently can both observe zero, and
   * userspace discards the duplicate. */
  if (signal->live.counter == 0)
  {
    type = EVT_PROC_EXIT;
    if (signal->flags & SIGNAL_GROUP_EXIT)
      status = signal->group_exit_code;
  }

  evt = ringbuf__reserve_and_store(task, type, status, 0);
  if (evt)
    ringbuf__submit_event(evt);
  return 0;
}
