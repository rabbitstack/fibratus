/*
 * creat.bpf.c -- creat syscall
 *
 * It does the same as open with a fixed set of flags, so it is reported as the
 * same event. Otherwise, it would be a way around the rules on opened files.
 */

#include <helpers/common.h>
#include <helpers/open.h>
#include <helpers/syscall.h>

static __always_inline int submit_creat(const struct syscall *sc)
{
  return open__submit(sc,
                      AT_FDCWD,
                      syscall__arg(sc, 0),
                      O_CREAT | O_WRONLY | O_TRUNC,
                      syscall__arg(sc, 1));
}

/* int creat(const char *pathname, mode_t mode) */
SYSCALL_EXIT(creat, NR_CREAT) { return submit_creat(sc); }
