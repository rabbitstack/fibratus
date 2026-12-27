/*
 * unlink.bpf.c -- unlink and unlinkat syscalls
 */

#include <helpers/common.h>
#include <helpers/syscall.h>
#include <helpers/unlink.h>

/* int unlink(const char *pathname) */
SYSCALL_EXIT(unlink, NR_UNLINK)
{
  return unlink__submit(sc, EVT_UNLINK, AT_FDCWD, syscall__arg(sc, 0));
}

/* int unlinkat(int dirfd, const char *pathname, int flags) */
SYSCALL_EXIT(unlinkat, NR_UNLINKAT)
{
  return unlink__submit(sc,
                        syscall__arg(sc, 2) & AT_REMOVEDIR ? EVT_RMDIR
                                                           : EVT_UNLINK,
                        syscall__arg(sc, 0),
                        syscall__arg(sc, 1));
}
