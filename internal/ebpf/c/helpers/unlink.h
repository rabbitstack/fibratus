#ifndef UNLINK_H
#define UNLINK_H

#include <helpers/approver.h>
#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/pending.h>
#include <helpers/syscall.h>

/*
 * unlink.h -- report that a file or a directory was removed. Which one of them
 * it is depends on the event type.
 */

static __always_inline int unlink__submit(const struct syscall *sc,
                                          enum event_type type, s32 dirfd,
                                          u64 path)
{
  struct approval approval;
  struct arena *arena;

  if (!approval__begin(&approval, type, sc))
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

#endif /* UNLINK_H */
