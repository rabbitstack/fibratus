#ifndef CHOWN_H
#define CHOWN_H

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/pending.h>
#include <helpers/syscall.h>
#include <maps/maps.h>

/*
 * chown.h -- report that the owner of a file was changed, no matter by which
 * syscall.
 */

static __always_inline int chown__submit(const struct syscall *sc, s32 dirfd,
                                         u64 path, u32 flags, u32 uid, u32 gid)
{
  const u32 key       = bpf_get_current_pid_tgid();
  struct arena *arena = NULL;
  const struct pending_owner *owner;

  if (maps__is_wanted(EVT_CHOWN, sc->task->tgid))
    arena = arena__get(EVT_CHOWN);
  if (!arena)
    goto out;

  owner = bpf_map_lookup_elem(&pending_owners, &key);
  if (owner)
  {
    uid = owner->uid;
    gid = owner->gid;
  }

  /* === Parameter 1: file_path ============================================ */
  if (!arena__store_pending_param(arena, PENDING_PATH))
    arena__store_path_at_param(arena, sc->task, dirfd, path, flags);

  /* === Parameter 2: file_uid ============================================= */
  arena__store_u32_param(arena, uid);

  /* === Parameter 3: file_gid ============================================= */
  arena__store_u32_param(arena, gid);

  arena__submit_event(arena, sc->task, EVT_CHOWN, sc->nr, sc->ret);
out:
  pending__clear_str(PENDING_PATH);
  bpf_map_delete_elem(&pending_owners, &key);
  return 0;
}

#endif /* CHOWN_H */
