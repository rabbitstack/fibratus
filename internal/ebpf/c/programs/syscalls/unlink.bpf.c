/*
 * unlink.bpf.c -- unlink and unlinkat syscalls
 */

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/pending.h>
#include <helpers/syscall.h>

static __always_inline int submit_unlink(const struct syscall *sc, s32 dirfd,
                                         u64 path, u32 flags)
{
  struct arena *arena = arena__get(EVT_UNLINK);

  if (!arena)
    goto out;

  /* === Parameter 1: file_path ============================================ */
  if (!arena__store_pending_param(arena, PENDING_PATH))
    arena__store_path_at_param(arena, sc->task, dirfd, path, 0);

  /* === Parameter 2: dirfd ================================================ */
  arena__store_s32_param(arena, dirfd);

  /* === Parameter 3: file_flags =========================================== */
  arena__store_u32_param(arena, flags);

  arena__submit_event(arena, sc->task, EVT_UNLINK, sc->nr, sc->ret);
out:
  pending__clear_path(PENDING_PATH);
  return 0;
}

/* int unlink(const char *pathname) */
SYSCALL_EXIT(unlink, NR_UNLINK)
{
  return submit_unlink(sc, AT_FDCWD, syscall__arg(sc, 0), 0);
}

/* int unlinkat(int dirfd, const char *pathname, int flags) */
SYSCALL_EXIT(unlinkat, NR_UNLINKAT)
{
  return submit_unlink(sc,
                       syscall__arg(sc, 0),
                       syscall__arg(sc, 1),
                       syscall__arg(sc, 2));
}
