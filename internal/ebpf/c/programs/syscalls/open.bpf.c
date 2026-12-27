/*
 * open.bpf.c -- open, openat and openat2 syscalls
 */

#include <helpers/common.h>
#include <helpers/open.h>
#include <helpers/syscall.h>

/* int open(const char *pathname, int flags, mode_t mode) */
SYSCALL_EXIT(open, NR_OPEN)
{
  return open__submit(sc,
                      AT_FDCWD,
                      syscall__arg(sc, 0),
                      (u32)syscall__arg(sc, 1),
                      syscall__arg(sc, 2));
}

/* int openat(int dirfd, const char *pathname, int flags, mode_t mode) */
SYSCALL_EXIT(openat, NR_OPENAT)
{
  return open__submit(sc,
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
  return open__submit(sc,
                      syscall__arg(sc, 0),
                      syscall__arg(sc, 1),
                      how.flags,
                      how.mode);
}
