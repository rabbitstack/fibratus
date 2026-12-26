/*
 * prctl.bpf.c -- prctl syscall
 *
 * The meaning of the arguments depends on the option. They are passed on
 * verbatim, as interpreting them belongs in userspace.
 */

#include <helpers/approver.h>
#include <helpers/common.h>
#include <helpers/ring.h>
#include <helpers/syscall.h>

/*
 * int prctl(int option, unsigned long arg2, unsigned long arg3,
 *           unsigned long arg4, unsigned long arg5)
 */
SYSCALL_EXIT(prctl, NR_PRCTL)
{
  const s32 option = syscall__arg(sc, 0);
  struct approval approval;
  struct ring ring;

  if (!approval__begin(&approval, EVT_PRCTL, sc->ret)
      || !approval__check_number(&approval, ATTR_PRCTL_OPTION, option))
    return 0;
  if (!ring__reserve_event(&ring,
                           sc->task,
                           EVT_PRCTL,
                           sc->nr,
                           sc->ret,
                           sizeof(s32) + 4 * sizeof(u64)))
    return 0;

  /* === Parameter 1: prctl_option ========================================= */
  ring__store_s32_param(&ring, option);

  /* === Parameter 2: prctl_arg2 =========================================== */
  ring__store_u64_param(&ring, syscall__arg(sc, 1));

  /* === Parameter 3: prctl_arg3 =========================================== */
  ring__store_u64_param(&ring, syscall__arg(sc, 2));

  /* === Parameter 4: prctl_arg4 =========================================== */
  ring__store_u64_param(&ring, syscall__arg(sc, 3));

  /* === Parameter 5: prctl_arg5 =========================================== */
  ring__store_u64_param(&ring, syscall__arg(sc, 4));

  ring__submit_event(&ring);
  return 0;
}
