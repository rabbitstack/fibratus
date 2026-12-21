/*
 * rename.bpf.c -- rename, renameat and renameat2 syscalls
 *
 * Parameters: s32 old dirfd, s32 new dirfd, u32 flags, string old path, string
 * old base directory, string new path, string new base directory.
 */

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/syscall.h>

static __always_inline int submit_rename(struct pt_regs *regs, long ret,
                                         s32 old_dirfd, unsigned long old_path,
                                         s32 new_dirfd, unsigned long new_path,
                                         u32 flags)
{
  struct task_struct *task = bpf_get_current_task_btf();
  struct arena *arena;

  arena = arena__get_and_store(task, SYSCALL_ID, ret);
  if (!arena)
    return 0;

  arena__store_s32_param(arena, old_dirfd);
  arena__store_s32_param(arena, new_dirfd);
  arena__store_u32_param(arena, flags);
  arena__store_path_at_param(arena, task, old_dirfd, old_path);
  arena__store_path_at_param(arena, task, new_dirfd, new_path);

  arena__submit_event(arena);
  return 0;
}

BTF_TRACEPOINT_SYS_EXIT(sys_rename, struct pt_regs *regs, long ret)
{
  return submit_rename(regs,
                       ret,
                       AT_FDCWD,
                       extract__syscall_argument(regs, 0),
                       AT_FDCWD,
                       extract__syscall_argument(regs, 1),
                       0);
}

BTF_TRACEPOINT_SYS_EXIT(sys_renameat, struct pt_regs *regs, long ret)
{
  return submit_rename(regs,
                       ret,
                       extract__syscall_argument(regs, 0),
                       extract__syscall_argument(regs, 1),
                       extract__syscall_argument(regs, 2),
                       extract__syscall_argument(regs, 3),
                       0);
}

BTF_TRACEPOINT_SYS_EXIT(sys_renameat2, struct pt_regs *regs, long ret)
{
  return submit_rename(regs,
                       ret,
                       extract__syscall_argument(regs, 0),
                       extract__syscall_argument(regs, 1),
                       extract__syscall_argument(regs, 2),
                       extract__syscall_argument(regs, 3),
                       extract__syscall_argument(regs, 4));
}
