/*
 * fchown.bpf.c -- fchown and fchownat syscalls
 */

#include <helpers/chown.h>
#include <helpers/common.h>
#include <helpers/syscall.h>

/* int fchown(int fd, uid_t owner, gid_t group) */
SYSCALL_EXIT(fchown, NR_FCHOWN)
{
  return chown__submit(sc,
                       syscall__arg(sc, 0),
                       0,
                       AT_EMPTY_PATH,
                       syscall__arg(sc, 1),
                       syscall__arg(sc, 2));
}

/*
 * int fchownat(int dirfd, const char *pathname, uid_t owner, gid_t group,
 *              int flags)
 */
SYSCALL_EXIT(fchownat, NR_FCHOWNAT)
{
  return chown__submit(sc,
                       syscall__arg(sc, 0),
                       syscall__arg(sc, 1),
                       syscall__arg(sc, 4),
                       syscall__arg(sc, 2),
                       syscall__arg(sc, 3));
}
