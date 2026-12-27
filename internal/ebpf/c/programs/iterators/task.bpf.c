/*
 * task.bpf.c -- dump of the running processes and threads
 *
 * The records have the same layout as live events, but they are returned
 * through the iterator file descriptor instead of the ring buffer. Processes
 * carry their image and threads carry no parameters.
 *
 * The program is sleepable, because reading the memory of other processes may
 * have to page it in.
 */

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/image.h>
#include <helpers/task.h>

SEC("iter.s/task")
int iter_task(struct bpf_iter__task *ctx)
{
  struct task_struct *task = ctx->task;
  struct task_struct *leader;
  enum event_type type;
  struct arena *arena;
  u32 len;

  if (!task || is_kernel_task(task))
    return 0;

  /*
   * The exit was already reported. The leader is an exception, as it stays
   * around until the last thread of the process is gone.
   */
  if (task->signal->live.counter == 0)
    return 0;
  if (task->pid != task->tgid && task->flags & PF_EXITING)
    return 0;

  /*
   * A leader that exited early no longer has an address space. The image is
   * then attached to the records of the remaining threads.
   */
  leader = task->group_leader;
  type   = EVT_TASK_THREAD;
  if (task->pid == task->tgid || (!leader->mm && task->mm))
    type = EVT_TASK_PROCESS;

  arena = arena__try_get(ARENA_ITER_SLOT);
  if (!arena)
    return 0;

  if (type == EVT_TASK_PROCESS)
    arena__store_image(arena, task, task, task->real_parent, true, true);

  /* the reader needs to know what to call the process in its own syscalls */
  len = arena__finalize(arena, task, type, 0, extract__local_pid(leader));
  barrier_var(len);
  if (len <= ARENA_SIZE)
    bpf_seq_write(ctx->meta->seq, arena->data, len);

  arena__put(arena);
  return 0;
}
