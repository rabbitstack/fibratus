/*
 * fchmod.bpf.c -- fchmod, fchmodat and fchmodat2 syscalls
 */

#include <helpers/chmod.h>
#include <helpers/common.h>
#include <helpers/syscall.h>

/* int fchmod(int fd, mode_t mode) */
SYSCALL_EXIT(fchmod, NR_FCHMOD)
{
  return chmod__submit(sc,
                       syscall__arg(sc, 0),
                       0,
                       AT_EMPTY_PATH,
                       syscall__arg(sc, 1));
}

/* int fchmodat(int dirfd, const char *pathname, mode_t mode) */
SYSCALL_EXIT(fchmodat, NR_FCHMODAT)
{
  return chmod__submit(sc,
                       syscall__arg(sc, 0),
                       syscall__arg(sc, 1),
                       0,
                       syscall__arg(sc, 2));
}

/*
 * int fchmodat2(int dirfd, const char *pathname, mode_t mode,
 *               unsigned int flags)
 */
SYSCALL_EXIT(fchmodat2, NR_FCHMODAT2)
{
  return chmod__submit(sc,
                       syscall__arg(sc, 0),
                       syscall__arg(sc, 1),
                       syscall__arg(sc, 3),
                       syscall__arg(sc, 2));
}
