/*
 * clone.bpf.c -- clone, clone3, fork and vfork syscalls
 *
 * Only failures are reported in here. The scheduler tracepoint reports the
 * tasks that were created.
 */

#include <helpers/clone.h>
#include <helpers/common.h>
#include <helpers/ring.h>
#include <helpers/syscall.h>
#include <maps/maps.h>

static __always_inline int submit_failed_clone(const struct syscall *sc)
{
  struct ring ring;

  if (sc->ret >= 0 || !maps__is_wanted(EVT_CLONE, sc->task->tgid))
    return 0;
  if (!ring__reserve_event(&ring,
                           sc->task,
                           EVT_CLONE,
                           sc->nr,
                           sc->ret,
                           sizeof(u64)))
    return 0;

  /* === Parameter 1: clone_flags ========================================== */
  ring__store_u64_param(&ring, clone__flags(sc->nr, syscall__arg(sc, 0)));

  ring__submit_event(&ring);
  return 0;
}

/* long clone(unsigned long flags, void *stack, ...) */
SYSCALL_EXIT(clone, NR_CLONE) { return submit_failed_clone(sc); }

/* long clone3(struct clone_args *cl_args, size_t size) */
SYSCALL_EXIT(clone3, NR_CLONE3) { return submit_failed_clone(sc); }

/* pid_t fork(void) */
SYSCALL_EXIT(fork, NR_FORK) { return submit_failed_clone(sc); }

/* pid_t vfork(void) */
SYSCALL_EXIT(vfork, NR_VFORK) { return submit_failed_clone(sc); }
