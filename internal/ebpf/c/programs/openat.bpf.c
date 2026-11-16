/*
 * openat.bpf.c -- openat syscall tracepoint
 *
 * addr/length/prot/flags/fd/pgoff read straight off `regs` so
 * this is a fixed-sized event that goes through the ring buffer
 * rather than the arena.
 */

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/syscall.h>

BTF_TRACEPOINT_SYS_EXIT(sys_openat, struct pt_regs *regs, long ret)
{
  struct arena *arena;

  arena = arena__get_and_store(SYSCALL_ID, ret);
  if (!arena)
    return 0;

  /* === Parameter 1: fd ========== */
  arena__store_s64_param(arena, ret);

  /* === Parameter 2: dirfd ======= */
  int32_t dirfd = (int32_t)extract__syscall_argument(regs, 0);
  arena__store_s64_param(arena, (int64_t)dirfd);

  /* === Parameter 2: path ======== */
  unsigned long path = extract__syscall_argument(regs, 1);
  arena__store_charbuf_param(arena, path, MAX_PATH);

  /*================= Submit event  =============================*/

  arena__submit_event(arena);

  return 0;
}
