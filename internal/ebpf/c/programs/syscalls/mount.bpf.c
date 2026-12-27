/*
 * mount.bpf.c -- mount and move_mount syscalls
 */

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/mount.h>
#include <helpers/path.h>
#include <helpers/pending.h>
#include <helpers/syscall.h>
#include <maps/maps.h>

static __always_inline void mount__clear_pending(void)
{
  u32 key = bpf_get_current_pid_tgid();

  pending__clear_str(PENDING_MOUNT_SOURCE);
  pending__clear_str(PENDING_MOUNT_TARGET);
  pending__clear_str(PENDING_MOUNT_TYPE);
  bpf_map_delete_elem(&pending_mounts, &key);
}

/*
 * int mount(const char *source, const char *target, const char
 * *filesystemtype, unsigned long mountflags, const void *data)
 */
SYSCALL_EXIT(mount, NR_MOUNT)
{
  u64 flags           = mount__strip_magic(syscall__arg(sc, 3));
  enum mount_op op    = mount__op(flags);
  struct arena *arena = NULL;

  if (maps__is_wanted(EVT_MOUNT, sc->task->tgid))
    arena = arena__get(EVT_MOUNT);
  if (!arena)
    goto out;

  /* === Parameter 1: mount_source ========================================= */
  if (!arena__store_pending_param(arena, PENDING_MOUNT_SOURCE))
  {
    if (op == MOUNT_NEW)
      arena__store_user_str_param(arena, syscall__arg(sc, 0));
    else if (op == MOUNT_REUSE)
      arena__store_path_at_param(arena,
                                 sc->task,
                                 AT_FDCWD,
                                 syscall__arg(sc, 0),
                                 0);
    else
      arena__store_empty_param(arena);
  }

  /* === Parameter 2: mount_target ========================================= */
  if (!arena__store_pending_param(arena, PENDING_MOUNT_TARGET))
    arena__store_path_at_param(arena,
                               sc->task,
                               AT_FDCWD,
                               syscall__arg(sc, 1),
                               0);

  /* === Parameter 3: mount_type =========================================== */
  if (!arena__store_pending_param(arena, PENDING_MOUNT_TYPE))
  {
    if (op == MOUNT_NEW)
      arena__store_user_str_param(arena, syscall__arg(sc, 2));
    else
      arena__store_empty_param(arena);
  }

  /* === Parameter 4: mount_flags ========================================== */
  arena__store_u64_param(arena, flags);

  arena__submit_event(arena, sc->task, EVT_MOUNT, sc->nr, sc->ret);
out:
  mount__clear_pending();
  return 0;
}

/*
 * int move_mount(int from_dirfd, const char *from_pathname, int to_dirfd,
 *                const char *to_pathname, unsigned int flags)
 */
SYSCALL_EXIT(move_mount, NR_MOVE_MOUNT)
{
  u32 key             = bpf_get_current_pid_tgid();
  u32 flags           = syscall__arg(sc, 4);
  struct arena *arena = NULL;
  struct pending_mount *m;

  /* the exception that doesn't move anything */
  if (!(flags & MOVE_MOUNT_SET_GROUP)
      && maps__is_wanted(EVT_MOUNT, sc->task->tgid))
    arena = arena__get(EVT_MOUNT);
  if (!arena)
    goto out;

  /* === Parameter 1: mount_source ========================================= */
  if (!arena__store_pending_param(arena, PENDING_MOUNT_SOURCE))
    arena__store_path_at_param(arena,
                               sc->task,
                               syscall__arg(sc, 0),
                               syscall__arg(sc, 1),
                               flags & MOVE_MOUNT_F_EMPTY_PATH ? AT_EMPTY_PATH
                                                               : 0);

  /* === Parameter 2: mount_target ========================================= */
  if (!arena__store_pending_param(arena, PENDING_MOUNT_TARGET))
    arena__store_path_at_param(arena,
                               sc->task,
                               syscall__arg(sc, 2),
                               syscall__arg(sc, 3),
                               flags & MOVE_MOUNT_T_EMPTY_PATH ? AT_EMPTY_PATH
                                                               : 0);

  /* === Parameter 3: mount_type =========================================== */
  if (!arena__store_pending_param(arena, PENDING_MOUNT_TYPE))
    arena__store_empty_param(arena);

  /* === Parameter 4: mount_flags ========================================== */
  m = bpf_map_lookup_elem(&pending_mounts, &key);
  arena__store_u64_param(arena, m ? m->flags : 0);

  arena__submit_event(arena, sc->task, EVT_MOUNT, sc->nr, sc->ret);
out:
  mount__clear_pending();
  return 0;
}
