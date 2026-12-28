/*
 * chmod.bpf.c -- chmod syscall
 */

#include <helpers/chmod.h>
#include <helpers/common.h>
#include <helpers/syscall.h>

/* int chmod(const char *pathname, mode_t mode) */
SYSCALL_EXIT(chmod, NR_CHMOD)
{
  return chmod__submit(sc,
                       AT_FDCWD,
                       syscall__arg(sc, 0),
                       0,
                       syscall__arg(sc, 1));
}
