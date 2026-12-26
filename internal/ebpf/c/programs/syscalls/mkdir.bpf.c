/*
 * mkdir.bpf.c -- mkdir and mkdirat syscalls
 */

#include <helpers/approver.h>
#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/pending.h>
#include <helpers/syscall.h>

static __always_inline int submit_mkdir(const struct syscall *sc, s32 dirfd,
                                        u64 path, u32 mode)
{
  struct approval approval;
  struct arena *arena;

  if (!approval__begin(&approval, EVT_MKDIR, sc->ret))
    goto out;
  arena = arena__get(EVT_MKDIR);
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

  /* === Parameter 3: file_mode ============================================ */
  arena__store_s32_param(arena, mode & S_IALLUGO);

  arena__submit_event(arena, sc->task, EVT_MKDIR, sc->nr, sc->ret);
out:
  pending__clear_str(PENDING_PATH);
  return 0;
}

/* int mkdir(const char *pathname, mode_t mode) */
SYSCALL_EXIT(mkdir, NR_MKDIR)
{
  return submit_mkdir(sc, AT_FDCWD, syscall__arg(sc, 0), syscall__arg(sc, 1));
}

/* int mkdirat(int dirfd, const char *pathname, mode_t mode) */
SYSCALL_EXIT(mkdirat, NR_MKDIRAT)
{
  return submit_mkdir(sc,
                      syscall__arg(sc, 0),
                      syscall__arg(sc, 1),
                      syscall__arg(sc, 2));
}
