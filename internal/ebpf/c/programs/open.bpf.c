/*
 * open.bpf.c -- open, creat, openat and openat2 syscalls
 *
 * Parameters: s32 dirfd, u64 flags, u32 mode, string path, string base
 * directory, string resolved path.
 *
 * On success the path is taken from the new descriptor. Unlike the string in
 * user memory, it can't be changed by another thread after the kernel read it,
 * and symbolic links are already followed.
 */

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/syscall.h>

static __always_inline int submit_open(struct pt_regs *regs, long ret,
                                       s32 dirfd, unsigned long path,
                                       u64 flags, u32 mode)
{
  struct task_struct *task = bpf_get_current_task_btf();
  struct arena *arena;

  arena = arena__get_and_store(task, SYSCALL_ID, ret);
  if (!arena)
    return 0;

  arena__store_s32_param(arena, dirfd);
  arena__store_u64_param(arena, flags);
  arena__store_u32_param(arena, mode);

  if (ret >= 0)
  {
    arena__store_user_str_param(arena, path);
    arena__store_empty_param(arena);
    arena__store_file_param(arena, extract__file(task, (s32)ret));
  }
  else
  {
    arena__store_path_at_param(arena, task, dirfd, path);
    arena__store_empty_param(arena);
  }

  arena__submit_event(arena);
  return 0;
}

BTF_TRACEPOINT_SYS_EXIT(sys_open, struct pt_regs *regs, long ret)
{
  return submit_open(regs,
                     ret,
                     AT_FDCWD,
                     extract__syscall_argument(regs, 0),
                     (u32)extract__syscall_argument(regs, 1),
                     extract__syscall_argument(regs, 2));
}

BTF_TRACEPOINT_SYS_EXIT(sys_creat, struct pt_regs *regs, long ret)
{
  return submit_open(regs,
                     ret,
                     AT_FDCWD,
                     extract__syscall_argument(regs, 0),
                     O_CREAT | O_WRONLY | O_TRUNC,
                     extract__syscall_argument(regs, 1));
}

BTF_TRACEPOINT_SYS_EXIT(sys_openat, struct pt_regs *regs, long ret)
{
  return submit_open(regs,
                     ret,
                     extract__syscall_argument(regs, 0),
                     extract__syscall_argument(regs, 1),
                     (u32)extract__syscall_argument(regs, 2),
                     extract__syscall_argument(regs, 3));
}

BTF_TRACEPOINT_SYS_EXIT(sys_openat2, struct pt_regs *regs, long ret)
{
  struct open_how how = {};

  bpf_probe_read_user(&how,
                      sizeof(how),
                      (const void *)extract__syscall_argument(regs, 2));
  return submit_open(regs,
                     ret,
                     extract__syscall_argument(regs, 0),
                     extract__syscall_argument(regs, 1),
                     how.flags,
                     how.mode);
}
