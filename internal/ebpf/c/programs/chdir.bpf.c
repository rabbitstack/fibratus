/*
 * chdir.bpf.c -- chdir and fchdir syscalls
 *
 * They only keep the working directory in the process state current and are
 * not surfaced as events. Parameters: string working directory.
 */

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/syscall.h>

BTF_TRACEPOINT_SYS_EXIT(sys_chdir, struct pt_regs *regs, long ret)
{
  struct task_struct *task = bpf_get_current_task_btf();
  struct arena *arena;

  if (ret != 0)
    return 0;

  arena = arena__get_and_store(task, SYSCALL_ID, ret);
  if (!arena)
    return 0;

  arena__store_cwd_param(arena, task);

  arena__submit_event(arena);
  return 0;
}
