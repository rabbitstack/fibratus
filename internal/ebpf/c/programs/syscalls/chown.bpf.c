/*
 * chown.bpf.c -- chown and lchown syscalls
 */

#include <helpers/chown.h>
#include <helpers/common.h>
#include <helpers/syscall.h>

/* int chown(const char *pathname, uid_t owner, gid_t group) */
SYSCALL_EXIT(chown, NR_CHOWN)
{
  return chown__submit(sc,
                       AT_FDCWD,
                       syscall__arg(sc, 0),
                       0,
                       syscall__arg(sc, 1),
                       syscall__arg(sc, 2));
}

/* int lchown(const char *pathname, uid_t owner, gid_t group) */
SYSCALL_EXIT(lchown, NR_LCHOWN)
{
  return chown__submit(sc,
                       AT_FDCWD,
                       syscall__arg(sc, 0),
                       0,
                       syscall__arg(sc, 1),
                       syscall__arg(sc, 2));
}
