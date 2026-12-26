/*
 * open.bpf.c -- open, creat, openat and openat2 syscalls
 *
 * On success, the path is taken from the new descriptor. In contrast to the
 * string in user memory, no other thread can change it after the fact, and the
 * symbolic links are already followed.
 */

#include <helpers/approver.h>
#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/syscall.h>

static __always_inline int submit_open(const struct syscall *sc, s32 dirfd,
                                       u64 path, u64 flags, u32 mode)
{
  struct approval approval;
  struct arena *arena;

  if (!approval__begin(&approval, EVT_OPENAT, sc->ret)
      || !approval__check_flags(&approval, ATTR_FILE_FLAGS, flags))
    return 0;
  arena = arena__get(EVT_OPENAT);
  if (!arena)
    return 0;

  /* === Parameter 1: file_path ============================================ */
  if (sc->ret >= 0)
    arena__store_file_param(arena, extract__file(sc->task, sc->ret));
  else
    arena__store_path_at_param(arena, sc->task, dirfd, path, 0);
  if (!approval__check_str(&approval,
                           ATTR_FILE_PATH,
                           arena,
                           RECORD_PREFIX_LEN))
    return 0;

  /* === Parameter 2: dirfd ================================================ */
  arena__store_s32_param(arena, dirfd);

  /* === Parameter 3: file_flags =========================================== */
  arena__store_u64_param(arena, flags);

  /* === Parameter 4: file_mode ============================================ */
  /* the argument is garbage unless the syscall may create the file */
  arena__store_s32_param(arena,
                         flags & (O_CREAT | __O_TMPFILE) ? mode & S_IALLUGO
                                                         : -1);

  arena__submit_event(arena, sc->task, EVT_OPENAT, sc->nr, sc->ret);
  return 0;
}

/* int open(const char *pathname, int flags, mode_t mode) */
SYSCALL_EXIT(open, NR_OPEN)
{
  return submit_open(sc,
                     AT_FDCWD,
                     syscall__arg(sc, 0),
                     (u32)syscall__arg(sc, 1),
                     syscall__arg(sc, 2));
}

/* int creat(const char *pathname, mode_t mode) */
SYSCALL_EXIT(creat, NR_CREAT)
{
  return submit_open(sc,
                     AT_FDCWD,
                     syscall__arg(sc, 0),
                     O_CREAT | O_WRONLY | O_TRUNC,
                     syscall__arg(sc, 1));
}

/* int openat(int dirfd, const char *pathname, int flags, mode_t mode) */
SYSCALL_EXIT(openat, NR_OPENAT)
{
  return submit_open(sc,
                     syscall__arg(sc, 0),
                     syscall__arg(sc, 1),
                     (u32)syscall__arg(sc, 2),
                     syscall__arg(sc, 3));
}

/*
 * long openat2(int dirfd, const char *pathname, struct open_how *how,
 *              size_t size)
 */
SYSCALL_EXIT(openat2, NR_OPENAT2)
{
  struct open_how how = {};

  bpf_probe_read_user(&how, sizeof(how), (const void *)syscall__arg(sc, 2));
  return submit_open(sc,
                     syscall__arg(sc, 0),
                     syscall__arg(sc, 1),
                     how.flags,
                     how.mode);
}
