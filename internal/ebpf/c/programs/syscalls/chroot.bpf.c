/*
 * chroot.bpf.c -- chroot syscall
 */

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/syscall.h>
#include <maps/maps.h>

/* int chroot(const char *path) */
SYSCALL_EXIT(chroot, NR_CHROOT)
{
  struct fs_struct *fs = sc->task->fs;
  struct arena *arena;

  if (!maps__is_wanted(EVT_CHROOT, sc->task->tgid))
    return 0;
  arena = arena__get(EVT_CHROOT);
  if (!arena)
    return 0;

  /* === Parameter 1: file_path ============================================ */
  if (!sc->ret && fs)
    arena__store_path_param(arena, &fs->root);
  else
    arena__store_path_at_param(arena,
                               sc->task,
                               AT_FDCWD,
                               syscall__arg(sc, 0),
                               0);

  arena__submit_event(arena, sc->task, EVT_CHROOT, sc->nr, sc->ret);
  return 0;
}
