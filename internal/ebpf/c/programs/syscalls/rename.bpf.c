/*
 * rename.bpf.c -- rename, renameat and renameat2 syscalls
 */

#include <helpers/approver.h>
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
  struct approval approval;
  struct arena *arena;
  u32 pos;

  if (!approval__begin(&approval, EVT_RENAME, sc->ret))
    goto out;
  arena = arena__get(EVT_RENAME);
  if (!arena)
    goto out;

  /* === Parameter 1: file_path ============================================ */
  if (!arena__store_pending_param(arena, PENDING_PATH))
    arena__store_path_at_param(arena, sc->task, old_dirfd, old_path, 0);
  if (!approval__check_str(&approval,
                           ATTR_FILE_PATH,
                           arena,
                           RECORD_PREFIX_LEN))
    goto out;

  /* === Parameter 2: file_new_path ======================================== */
  pos = arena__pos(arena);
  if (!arena__store_pending_param(arena, PENDING_NEW_PATH))
    arena__store_path_at_param(arena, sc->task, new_dirfd, new_path, 0);
  if (!approval__check_str(&approval, ATTR_FILE_PATH_TARGET, arena, pos))
    goto out;

  /* === Parameter 3: dirfd ================================================ */
  arena__store_s32_param(arena, old_dirfd);

  /* === Parameter 4: new_dirfd ============================================ */
  arena__store_s32_param(arena, new_dirfd);

  /* === Parameter 5: file_flags =========================================== */
  arena__store_u32_param(arena, flags);

  arena__submit_event(arena, sc->task, EVT_RENAME, sc->nr, sc->ret);
out:
  pending__clear_str(PENDING_PATH);
  pending__clear_str(PENDING_NEW_PATH);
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
