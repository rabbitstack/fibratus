/*
 * unlink.bpf.c -- unlink and unlinkat syscalls
 *
 * Parameters: s32 dirfd, u32 flags, string path, string base directory.
 */

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/syscall.h>

static __always_inline int submit_unlink(struct pt_regs *regs, long ret,
                                         s32 dirfd, unsigned long path,
                                         u32 flags)
{
  struct task_struct *task = bpf_get_current_task_btf();
  struct arena *arena;

  arena = arena__get_and_store(task, SYSCALL_ID, ret);
  if (!arena)
    return 0;

  arena__store_s32_param(arena, dirfd);
  arena__store_u32_param(arena, flags);
  arena__store_path_at_param(arena, task, dirfd, path);

  arena__submit_event(arena);
  return 0;
}

BTF_TRACEPOINT_SYS_EXIT(sys_unlink, struct pt_regs *regs, long ret)
{
  return submit_unlink(regs,
                       ret,
                       AT_FDCWD,
                       extract__syscall_argument(regs, 0),
                       0);
}

BTF_TRACEPOINT_SYS_EXIT(sys_unlinkat, struct pt_regs *regs, long ret)
{
  return submit_unlink(regs,
                       ret,
                       extract__syscall_argument(regs, 0),
                       extract__syscall_argument(regs, 1),
                       extract__syscall_argument(regs, 2));
}
