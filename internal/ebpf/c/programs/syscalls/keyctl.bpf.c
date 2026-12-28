/*
 * keyctl.bpf.c -- keyctl syscall
 *
 * The meaning of the arguments depends on the operation. They are passed on
 * verbatim, as interpreting them belongs in userspace.
 */

#include <helpers/common.h>
#include <helpers/ring.h>
#include <helpers/syscall.h>
#include <maps/maps.h>

/*
 * long keyctl(int operation, unsigned long arg2, unsigned long arg3,
 *             unsigned long arg4, unsigned long arg5)
 */
SYSCALL_EXIT(keyctl, NR_KEYCTL)
{
  struct ring ring;

  if (!maps__is_wanted(EVT_KEYCTL, sc->task->tgid)
      || !ring__reserve_event(&ring,
                              sc->task,
                              EVT_KEYCTL,
                              sc->nr,
                              sc->ret,
                              sizeof(s32) + 4 * sizeof(u64)))
    return 0;

  /* === Parameter 1: keyctl_operation ===================================== */
  ring__store_s32_param(&ring, syscall__arg(sc, 0));

  /* === Parameter 2: keyctl_arg2 ========================================== */
  ring__store_u64_param(&ring, syscall__arg(sc, 1));

  /* === Parameter 3: keyctl_arg3 ========================================== */
  ring__store_u64_param(&ring, syscall__arg(sc, 2));

  /* === Parameter 4: keyctl_arg4 ========================================== */
  ring__store_u64_param(&ring, syscall__arg(sc, 3));

  /* === Parameter 5: keyctl_arg5 ========================================== */
  ring__store_u64_param(&ring, syscall__arg(sc, 4));

  ring__submit_event(&ring);
  return 0;
}
