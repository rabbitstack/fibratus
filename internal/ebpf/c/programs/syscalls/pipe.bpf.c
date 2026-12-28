/*
 * pipe.bpf.c -- pipe and pipe2 syscalls
 */

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/syscall.h>
#include <helpers/task.h>
#include <maps/maps.h>

static __always_inline int submit_pipe(const struct syscall *sc, u32 flags)
{
  s32 fds[2] = {};
  struct arena *arena;

  if (!maps__is_wanted(EVT_PIPE, sc->task->tgid))
    return 0;
  arena = arena__get(EVT_PIPE);
  if (!arena)
    return 0;

  /* the kernel only writes the descriptors if it has created the pipe */
  if (sc->ret
      || bpf_probe_read_user(fds,
                             sizeof(fds),
                             (const void *)syscall__arg(sc, 0)))
    fds[0] = fds[1] = -1;

  /* === Parameter 1: file_path ============================================ */
  arena__store_file_param(arena, extract__file(sc->task, fds[0]));

  /* === Parameter 2: read_fd ============================================== */
  arena__store_s32_param(arena, fds[0]);

  /* === Parameter 3: write_fd ============================================= */
  arena__store_s32_param(arena, fds[1]);

  /* === Parameter 4: file_flags =========================================== */
  arena__store_u32_param(arena, flags);

  arena__submit_event(arena, sc->task, EVT_PIPE, sc->nr, sc->ret);
  return 0;
}

/* int pipe(int pipefd[2]) */
SYSCALL_EXIT(pipe, NR_PIPE) { return submit_pipe(sc, 0); }

/* int pipe2(int pipefd[2], int flags) */
SYSCALL_EXIT(pipe2, NR_PIPE2) { return submit_pipe(sc, syscall__arg(sc, 1)); }
