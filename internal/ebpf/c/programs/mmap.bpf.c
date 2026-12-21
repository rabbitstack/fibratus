/*
 * mmap.bpf.c -- mmap syscall
 *
 * Parameters: u64 address, u64 length, u32 prot, u32 flags, s32 fd, u64
 * offset, string path of the mapped file.
 */

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/syscall.h>

BTF_TRACEPOINT_SYS_EXIT(sys_mmap, struct pt_regs *regs, long ret)
{
  struct task_struct *task = bpf_get_current_task_btf();
  u32 flags                = extract__syscall_argument(regs, 3);
  s32 fd                   = extract__syscall_argument(regs, 4);
  struct arena *arena;
  u64 addr;

  arena = arena__get_and_store(task, SYSCALL_ID, ret);
  if (!arena)
    return 0;

  /* The address passed by the caller is a hint. Errors are the only negative
   * values close to zero. */
  addr = (unsigned long)ret >= (unsigned long)-4095
             ? extract__syscall_argument(regs, 0)
             : (u64)ret;

  arena__store_u64_param(arena, addr);
  arena__store_u64_param(arena, extract__syscall_argument(regs, 1));
  arena__store_u32_param(arena, extract__syscall_argument(regs, 2));
  arena__store_u32_param(arena, flags);
  arena__store_s32_param(arena, fd);
  arena__store_u64_param(arena, extract__syscall_argument(regs, 5));
  if (flags & MAP_ANONYMOUS)
    arena__store_empty_param(arena);
  else
    arena__store_file_param(arena, extract__file(task, fd));

  arena__submit_event(arena);
  return 0;
}
