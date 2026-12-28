#ifndef CHMOD_H
#define CHMOD_H

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/pending.h>
#include <helpers/syscall.h>
#include <maps/maps.h>

/*
 * chmod.h -- report that the permissions of a file were changed, no matter by
 * which syscall.
 */

static __always_inline int chmod__submit(const struct syscall *sc, s32 dirfd,
                                         u64 path, u32 flags, u32 mode)
{
  struct arena *arena = NULL;

  if (maps__is_wanted(EVT_CHMOD, sc->task->tgid))
    arena = arena__get(EVT_CHMOD);
  if (!arena)
    goto out;

  /* === Parameter 1: file_path ============================================ */
  if (!arena__store_pending_param(arena, PENDING_PATH))
    arena__store_path_at_param(arena, sc->task, dirfd, path, flags);

  /* === Parameter 2: file_mode ============================================ */
  arena__store_s32_param(arena, mode & S_IALLUGO);

  arena__submit_event(arena, sc->task, EVT_CHMOD, sc->nr, sc->ret);
out:
  pending__clear_str(PENDING_PATH);
  return 0;
}

#endif /* CHMOD_H */
