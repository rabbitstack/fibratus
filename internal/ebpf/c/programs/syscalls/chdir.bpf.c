/*
 * chdir.bpf.c -- syscalls that change the working directory
 *
 * They only keep the working directory in the process state current. Failures
 * don't change it, hence they are of no interest. Neither are the threads that
 * have unshared their working directory from the rest of the process.
 */

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/syscall.h>

static __always_inline int submit_chdir(const struct syscall *sc)
{
  struct fs_struct *fs = sc->task->group_leader->fs;
  struct arena *arena;

  if (sc->ret != 0)
    return 0;
  /* a leader that exited early has none */
  if (fs && fs != sc->task->fs)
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

/*
 * int setns(int fd, int nstype)
 *
 * Another mount namespace puts the process into its root directory.
 */
SYSCALL_EXIT(setns, NR_SETNS) { return submit_chdir(sc); }

/*
 * int pivot_root(const char *new_root, const char *put_old)
 *
 * The process stays where it is, unless that was the root. But the path of the
 * directory is another one.
 */
SYSCALL_EXIT(pivot_root, NR_PIVOT_ROOT) { return submit_chdir(sc); }
