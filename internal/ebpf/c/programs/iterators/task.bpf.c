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

/* The task that reads the iterator belongs to the sensor. */
static __always_inline void identify_sensor(void)
{
  struct task_struct *task = bpf_get_current_task_btf();
  u32 level                = BPF_CORE_READ(task, thread_pid, level);
  struct upid upid         = extract__upid(task, level);

  sensor.pid_ns       = (u64)upid.ns;
  sensor.pid_ns_level = level;
  sensor.tgid         = task->tgid;
}

SEC("iter.s/task")
int iter_task(struct bpf_iter__task *ctx)
{
  struct task_struct *task = ctx->task;
  struct task_struct *leader;
  enum event_type type;
  struct arena *arena;
  u32 len;

  if (ctx->meta->seq_num == 0)
    identify_sensor();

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
    arena__store_image(arena, task, task, true, true);

  len = arena__finalize(arena, task, type, 0, 0);
  barrier_var(len);
  if (len <= ARENA_SIZE)
    bpf_seq_write(ctx->meta->seq, arena->data, len);

  arena__put(arena);
  return 0;
}
