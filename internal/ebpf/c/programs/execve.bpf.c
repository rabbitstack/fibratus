/*
 * execve.bpf.c -- program execution
 *
 * Successful executions are captured from the scheduler tracepoint instead of
 * the syscall exit. The kernel rewrites the syscall number when a 64-bit
 * process runs a 32-bit program, so the syscall exit can't be relied upon. The
 * tracepoint also covers programs started by the kernel itself. It fires
 * before the new image runs, so the process had no chance to alter its
 * arguments.
 *
 * Failed executions leave the address space of the caller intact, thus their
 * syscall arguments are still readable.
 */

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/image.h>
#include <helpers/path.h>
#include <helpers/syscall.h>

SEC("tp_btf/sched_process_exec")
int BPF_PROG(sched_process_exec, struct task_struct *p, pid_t old_pid,
             struct linux_binprm *bprm)
{
  struct task_struct *task = bpf_get_current_task_btf();
  struct arena *arena;

  arena = arena__get_and_store(task, EVT_EXEC, 0);
  if (!arena)
    return 0;

  arena__store_image_param(arena, task, task, true, false);

  arena__submit_event(arena);
  return 0;
}

#define MAX_FAILED_ARGS 64

struct argv_walk
{
  u64 argv;
  u32 slot;
  u32 start; /* offset of the first argument */
};

/* Appends one element of argv. Returns 1 at the end of the vector. */
static long argv__walk(u32 i, struct argv_walk *w)
{
  struct arena *arena = maps__get_arena(w->slot);
  u64 arg             = 0;
  u32 pos;
  long n;

  if (!arena)
    return 1;
  if (bpf_probe_read_user(&arg,
                          sizeof(arg),
                          (const void *)(w->argv + (u64)i * sizeof(arg)))
      || !arg)
    return 1;

  pos = arena__pos(arena);
  if (pos - w->start > ARGS_LEN - 1024)
  {
    arena__set_flag(arena, EVT_FLAG_TRUNCATED);
    return 1;
  }
  n = bpf_probe_read_user_str(&arena->data[pos], 1024, (const void *)arg);
  if (n <= 0)
  {
    arena__set_flag(arena, EVT_FLAG_UNREADABLE);
    return 1;
  }
  if (n == 1024)
    arena__set_flag(arena, EVT_FLAG_TRUNCATED);
  arena->pos = pos + (u32)n;
  return 0;
}

/* Parameters: s32 dirfd, string path, string base directory, blob arguments.
 */
static __always_inline int submit_failed_exec(struct pt_regs *regs, long ret,
                                              s32 dirfd, unsigned long path,
                                              u64 argv)
{
  struct task_struct *task = bpf_get_current_task_btf();
  struct argv_walk w       = { .argv = argv };
  struct arena *arena;
  u32 len_pos, len;

  /* zero is reported by sched_process_exec */
  if (ret >= 0)
    return 0;

  arena = arena__get_and_store(task, SYSCALL_ID, ret);
  if (!arena)
    return 0;

  arena__store_s32_param(arena, dirfd);
  arena__store_path_at_param(arena, task, dirfd, path);

  len_pos = arena__pos(arena);
  arena__store_u32_param(arena, 0); /* patched below */
  w.slot  = arena->slot;
  w.start = arena->pos;
  if (argv)
    bpf_loop(MAX_FAILED_ARGS, argv__walk, &w, 0);
  len = arena->pos - w.start;
  __builtin_memcpy(&arena->data[len_pos], &len, sizeof(len));

  arena__submit_event(arena);
  return 0;
}

BTF_TRACEPOINT_SYS_EXIT(sys_execve, struct pt_regs *regs, long ret)
{
  return submit_failed_exec(regs,
                            ret,
                            AT_FDCWD,
                            extract__syscall_argument(regs, 0),
                            extract__syscall_argument(regs, 1));
}

BTF_TRACEPOINT_SYS_EXIT(sys_execveat, struct pt_regs *regs, long ret)
{
  return submit_failed_exec(regs,
                            ret,
                            extract__syscall_argument(regs, 0),
                            extract__syscall_argument(regs, 1),
                            extract__syscall_argument(regs, 2));
}
