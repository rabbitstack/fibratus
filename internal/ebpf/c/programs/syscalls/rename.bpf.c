/*
 * rename.bpf.c -- rename, renameat and renameat2 syscalls
 */

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/pending.h>
#include <helpers/syscall.h>

static __always_inline int submit_rename(const struct syscall *sc,
                                         s32 old_dirfd, u64 old_path,
                                         s32 new_dirfd, u64 new_path,
                                         u32 flags)
{
  struct arena *arena = arena__get(EVT_RENAME);

  if (!arena)
    goto out;

  /* === Parameter 1: file_path ============================================ */
  if (!arena__store_pending_param(arena, PENDING_PATH))
    arena__store_path_at_param(arena, sc->task, old_dirfd, old_path, 0);

  /* === Parameter 2: file_new_path ======================================== */
  if (!arena__store_pending_param(arena, PENDING_NEW_PATH))
    arena__store_path_at_param(arena, sc->task, new_dirfd, new_path, 0);

  /* === Parameter 3: dirfd ================================================ */
  arena__store_s32_param(arena, old_dirfd);

  /* === Parameter 4: new_dirfd ============================================ */
  arena__store_s32_param(arena, new_dirfd);

  /* === Parameter 5: file_flags =========================================== */
  arena__store_u32_param(arena, flags);

  arena__submit_event(arena, sc->task, EVT_RENAME, sc->nr, sc->ret);
out:
  pending__clear_path(PENDING_PATH);
  pending__clear_path(PENDING_NEW_PATH);
  return 0;
}

/* int rename(const char *oldpath, const char *newpath) */
SYSCALL_EXIT(rename, NR_RENAME)
{
  return submit_rename(sc,
                       AT_FDCWD,
                       syscall__arg(sc, 0),
                       AT_FDCWD,
                       syscall__arg(sc, 1),
                       0);
}

/*
 * int renameat(int olddirfd, const char *oldpath, int newdirfd,
 *              const char *newpath)
 */
SYSCALL_EXIT(renameat, NR_RENAMEAT)
{
  return submit_rename(sc,
                       syscall__arg(sc, 0),
                       syscall__arg(sc, 1),
                       syscall__arg(sc, 2),
                       syscall__arg(sc, 3),
                       0);
}

/*
 * int renameat2(int olddirfd, const char *oldpath, int newdirfd,
 *               const char *newpath, unsigned int flags)
 */
SYSCALL_EXIT(renameat2, NR_RENAMEAT2)
{
  return submit_rename(sc,
                       syscall__arg(sc, 0),
                       syscall__arg(sc, 1),
                       syscall__arg(sc, 2),
                       syscall__arg(sc, 3),
                       syscall__arg(sc, 4));
}
