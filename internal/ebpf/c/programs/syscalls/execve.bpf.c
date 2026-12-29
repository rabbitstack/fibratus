/*
 * execve.bpf.c -- execve and execveat syscalls
 *
 * Only failures are reported in here. They leave the address space of the
 * caller intact, thus the arguments are still readable. The scheduler
 * tracepoint reports the programs that were started.
 */

#include <helpers/arena.h>
#include <helpers/callstack.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/syscall.h>
#include <maps/maps.h>

#define MAX_FAILED_ARGS 64
#define MAX_FAILED_ARG_LEN 1024

struct argv_walk
{
  u64 argv;
  u32 slot;
  u32 start; /* offset of the first argument */
  u32 ptr32;
  u32 _pad;
};

/* Appends one element of argv. Returns 1 at the end of the vector. */
static long argv__walk(u32 i, struct argv_walk *w)
{
  struct arena *arena = maps__get_arena(w->slot);
  u64 arg             = read_user_ptr(w->argv, i, w->ptr32);
  u32 pos;
  long n;

  if (!arena || !arg)
    return 1;

  pos = arena__pos(arena);
  if (pos - w->start > ARGS_LEN - MAX_FAILED_ARG_LEN)
  {
    arena->flags |= EVT_FLAG_TRUNCATED;
    return 1;
  }
  n = bpf_probe_read_user_str(&arena->data[pos],
                              MAX_FAILED_ARG_LEN,
                              (const void *)arg);
  if (n <= 0)
  {
    arena->flags |= EVT_FLAG_UNREADABLE;
    return 1;
  }
  if (n == MAX_FAILED_ARG_LEN)
    arena->flags |= EVT_FLAG_TRUNCATED;
  arena->pos = pos + (u32)n;
  return 0;
}

static __always_inline void arena__store_argv_param(struct arena *arena,
                                                    u64 argv, bool ptr32)
{
  struct argv_walk w = {
    .argv  = argv,
    .slot  = arena->slot,
    .start = arena__begin_blob(arena),
    .ptr32 = ptr32,
  };

  if (argv)
    bpf_loop(MAX_FAILED_ARGS, argv__walk, &w, 0);
  arena__end_blob(arena, w.start);
}

static __always_inline int submit_failed_exec(const struct syscall *sc,
                                              s32 dirfd, u64 path, u64 argv,
                                              u32 flags)
{
  struct arena *arena;

  callstack__clear_pending();
  if (sc->ret >= 0 || !maps__is_wanted(EVT_EXECVE, sc->task->tgid))
    return 0;
  arena = arena__get(EVT_EXECVE);
  if (!arena)
    return 0;

  /* === Parameter 1: exe ================================================== */
  arena__store_path_at_param(arena, sc->task, dirfd, path, flags);

  /* === Parameter 2: cmdline ============================================== */
  arena__store_argv_param(arena, argv, sc->ptr32);

  arena__store_callstack(arena, EVT_EXECVE);
  arena__submit_event(arena, sc->task, EVT_EXECVE, sc->nr, sc->ret);
  return 0;
}

/* int execve(const char *pathname, char *const argv[], char *const envp[]) */
SYSCALL_EXIT(execve, NR_EXECVE)
{
  return submit_failed_exec(sc,
                            AT_FDCWD,
                            syscall__arg(sc, 0),
                            syscall__arg(sc, 1),
                            0);
}

/*
 * int execveat(int dirfd, const char *pathname, char *const argv[],
 *              char *const envp[], int flags)
 */
SYSCALL_EXIT(execveat, NR_EXECVEAT)
{
  return submit_failed_exec(sc,
                            syscall__arg(sc, 0),
                            syscall__arg(sc, 1),
                            syscall__arg(sc, 2),
                            syscall__arg(sc, 4));
}
