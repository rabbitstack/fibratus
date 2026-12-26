/*
 * symlink.bpf.c -- symlink and symlinkat syscalls
 */

#include <helpers/approver.h>
#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/pending.h>
#include <helpers/syscall.h>

static __always_inline int submit_symlink(const struct syscall *sc, u64 target,
                                          s32 dirfd, u64 path)
{
  struct approval approval;
  struct arena *arena;
  u32 pos;

  if (!approval__begin(&approval, EVT_SYMLINK, sc->ret))
    goto out;
  arena = arena__get(EVT_SYMLINK);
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

  /* === Parameter 2: link_target ========================================== */
  pos = arena__pos(arena);
  if (!arena__store_pending_param(arena, PENDING_LINK_TARGET))
    arena__store_user_str_param(arena, target);
  /* userspace turns the relative ones into absolute paths */
  if (arena->data[pos] == '/'
      && !approval__check_str(&approval, ATTR_FILE_PATH_TARGET, arena, pos))
    goto out;

  /* === Parameter 3: dirfd ================================================ */
  arena__store_s32_param(arena, dirfd);

  arena__submit_event(arena, sc->task, EVT_SYMLINK, sc->nr, sc->ret);
out:
  pending__clear_str(PENDING_PATH);
  pending__clear_str(PENDING_LINK_TARGET);
  return 0;
}

/* int symlink(const char *target, const char *linkpath) */
SYSCALL_EXIT(symlink, NR_SYMLINK)
{
  return submit_symlink(sc,
                        syscall__arg(sc, 0),
                        AT_FDCWD,
                        syscall__arg(sc, 1));
}

/* int symlinkat(const char *target, int newdirfd, const char *linkpath) */
SYSCALL_EXIT(symlinkat, NR_SYMLINKAT)
{
  return submit_symlink(sc,
                        syscall__arg(sc, 0),
                        syscall__arg(sc, 1),
                        syscall__arg(sc, 2));
}
