/*
 * seccomp.bpf.c -- seccomp syscall
 */

#include <helpers/common.h>
#include <helpers/ring.h>
#include <helpers/syscall.h>
#include <maps/maps.h>

/* int seccomp(unsigned int operation, unsigned int flags, void *args) */
SYSCALL_EXIT(seccomp, NR_SECCOMP)
{
  struct ring ring;

  if (!maps__is_wanted(EVT_SECCOMP, sc->task->tgid)
      || !ring__reserve_event(&ring,
                              sc->task,
                              EVT_SECCOMP,
                              sc->nr,
                              sc->ret,
                              2 * sizeof(u32)))
    return 0;

  /* === Parameter 1: seccomp_operation ==================================== */
  ring__store_u32_param(&ring, syscall__arg(sc, 0));

  /* === Parameter 2: seccomp_flags ======================================== */
  ring__store_u32_param(&ring, syscall__arg(sc, 1));

  ring__submit_event(&ring);
  return 0;
}
