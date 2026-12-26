/*
 * unlink.bpf.c -- unlink, unlinkat and rmdir syscalls
 */

#include <helpers/approver.h>
#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/pending.h>
#include <helpers/syscall.h>

static __always_inline int submit_unlink(const struct syscall *sc,
                                         enum event_type type, s32 dirfd,
                                         u64 path)
{
  struct approval approval;
  struct arena *arena;

  if (!approval__begin(&approval, type, sc->ret))
    goto out;
  arena = arena__get(type);
  if (!arena)
    goto out;

  /* === Parameter 1: file_path ============================================ */
  if (!arena__store_pending_param(arena, PENDING_PATH))
    arena__store_path_at_param(arena, sc->task, dirfd, path, 0);
  if (!approval__check_str(&approval,
                           ATTR_FILE_PATH,
                           arena,
                           RECORD_PREFIX_LEN))
    goto out;

  /* === Parameter 2: dirfd ================================================ */
  arena__store_s32_param(arena, dirfd);

  arena__submit_event(arena, sc->task, type, sc->nr, sc->ret);
out:
  pending__clear_str(PENDING_PATH);
  return 0;
}

/* int unlink(const char *pathname) */
SYSCALL_EXIT(unlink, NR_UNLINK)
{
  return submit_unlink(sc, EVT_UNLINK, AT_FDCWD, syscall__arg(sc, 0));
}

/* int unlinkat(int dirfd, const char *pathname, int flags) */
SYSCALL_EXIT(unlinkat, NR_UNLINKAT)
{
  return submit_unlink(sc,
                       syscall__arg(sc, 2) & AT_REMOVEDIR ? EVT_RMDIR
                                                          : EVT_UNLINK,
                       syscall__arg(sc, 0),
                       syscall__arg(sc, 1));
}

/* int rmdir(const char *pathname) */
SYSCALL_EXIT(rmdir, NR_RMDIR)
{
  return submit_unlink(sc, EVT_RMDIR, AT_FDCWD, syscall__arg(sc, 0));
}
