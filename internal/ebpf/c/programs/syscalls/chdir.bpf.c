/*
 * chdir.bpf.c -- chdir and fchdir syscalls
 *
 * They only keep the working directory in the process state current. Failures
 * don't change it, hence they are of no interest.
 */

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/syscall.h>

static __always_inline int submit_chdir(const struct syscall *sc)
{
  struct arena *arena;

  if (sc->ret != 0)
    return 0;
  arena = arena__get(EVT_CHDIR);
  if (!arena)
    return 0;

  /* === Parameter 1: file_path ============================================ */
  arena__store_cwd_param(arena, sc->task);

  arena__submit_event(arena, sc->task, EVT_CHDIR, sc->nr, sc->ret);
  return 0;
}

/* int chdir(const char *path) */
SYSCALL_EXIT(chdir, NR_CHDIR) { return submit_chdir(sc); }

/* int fchdir(int fd) */
SYSCALL_EXIT(fchdir, NR_FCHDIR) { return submit_chdir(sc); }
