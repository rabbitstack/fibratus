/*
 * fcntl.bpf.c -- fcntl syscall
 *
 * Only the operations that duplicate a descriptor are of interest. They are
 * reported as dup events. Otherwise, they would be a way around the rules on
 * these.
 */

#include <helpers/common.h>
#include <helpers/dup.h>
#include <helpers/syscall.h>

static __always_inline int submit_fcntl(const struct syscall *sc)
{
  const u32 op = syscall__arg(sc, 1);

  if (op != F_DUPFD && op != F_DUPFD_CLOEXEC)
    return 0;
  return dup__submit(sc, op == F_DUPFD_CLOEXEC ? O_CLOEXEC : 0);
}

/* int fcntl(int fd, int op, int arg) */
SYSCALL_EXIT(fcntl, NR_FCNTL) { return submit_fcntl(sc); }
