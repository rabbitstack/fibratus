/*
 * sched_process_fork.bpf.c -- creation of processes and threads
 *
 * The tracepoint fires exactly once, in the parent and before the child is
 * able to run. The syscall exits of parent and child would arrive in arbitrary
 * order, and in the case of vfork the parent only returns once the child is
 * gone. It also covers the processes started by the kernel itself.
 */

#include <helpers/arena.h>
#include <helpers/callstack.h>
#include <helpers/clone.h>
#include <helpers/common.h>
#include <helpers/preempt.h>
#include <helpers/syscall.h>
#include <helpers/task.h>

/* The syscall that creates the task, or zero. */
static __noinline u32 fork__nr(struct task_struct *task)
{
  u32 nr = syscall__native_nr(task, (struct pt_regs *)bpf_task_pt_regs(task));

  return nr == NR_CLONE || nr == NR_CLONE3 || nr == NR_FORK || nr == NR_VFORK
             ? nr
             : 0;
}

/*
 * Not inlined, so that the verifier forgets how it got through here before it
 * goes on to the callstack.
 */
static __noinline struct arena *fork__store_params(struct task_struct *task,
                                                   struct task_struct *child)
{
  struct pt_regs *regs = (struct pt_regs *)bpf_task_pt_regs(task);
  u64 arg              = in_ia32_syscall(task) ? (u32)regs->bx : regs->di;
  const bool is_thread = child->pid != child->tgid;
  struct arena *arena;
  u64 flags;

  /*
   * The flags of clone3 are read from user memory, which another thread can
   * alter. A thread must never be mistaken for a process or the reverse.
   */
  flags = clone__flags(fork__nr(task), arg) & ~(u64)CLONE_THREAD;
  if (is_thread)
    flags |= CLONE_THREAD;

  arena = arena__get(EVT_CLONE);
  if (!arena)
    return NULL;

  /* === Parameter 1: clone_flags ========================================== */
  arena__store_u64_param(arena, flags);

  /* threads share the task info of their process */
  if (!is_thread)
    arena__store_task_info(arena, child, task, task, false, false);
  return arena;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(sched_process_fork, struct task_struct *parent,
             struct task_struct *child)
{
  preempt__guard();
  struct task_struct *task = bpf_get_current_task_btf();
  struct arena *arena;
  u32 len;

  if (is_kernel_task(child))
    return 0;
  arena = fork__store_params(task, child);
  if (!arena)
    return 0;
  arena__store_callstack(arena, EVT_CLONE);

  /* the syscall returns the pid that the caller knows the child by */
  len = arena__finalize(arena,
                        child,
                        EVT_CLONE,
                        fork__nr(task),
                        extract__local_pid(child));
  /*
   * With CLONE_PARENT, the kernel makes the child a sibling of the process
   * that forked. The process must not get to hide that it created the child.
   */
  if (child->pid == child->tgid)
    arena->hdr.ppid = task->tgid;
  arena__output(arena, EVT_CLONE, len);
  return 0;
}
