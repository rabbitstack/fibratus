/*
 * rmdir.bpf.c -- rmdir syscall
 */

#include <helpers/common.h>
#include <helpers/syscall.h>
#include <helpers/unlink.h>

static __always_inline int submit_rmdir(const struct syscall *sc)
{
  return unlink__submit(sc, EVT_RMDIR, AT_FDCWD, syscall__arg(sc, 0));
}

/* int rmdir(const char *pathname) */
SYSCALL_EXIT(rmdir, NR_RMDIR) { return submit_rmdir(sc); }
