/*
 * kill.bpf.c -- kill, tkill and tgkill syscalls
 */

#include <helpers/approver.h>
#include <helpers/common.h>
#include <helpers/ring.h>
#include <helpers/syscall.h>
#include <helpers/task.h>

static __always_inline int submit_kill(const struct syscall *sc, s32 pid,
                                       s32 sig)
{
  struct approval approval;
  struct ring ring;

  if (!approval__begin(&approval, EVT_KILL, sc)
      || !approval__check_number(&approval, ATTR_SIGNAL, sig))
    return 0;
  if (!ring__reserve_event(&ring,
                           sc->task,
                           EVT_KILL,
                           sc->nr,
                           sc->ret,
                           2 * sizeof(s32)))
    return 0;

  /* === Parameter 1: target_pid =========================================== */
  ring__store_s32_param(&ring, extract__target_pid(sc->task, pid));

  /* === Parameter 2: signal =============================================== */
  ring__store_s32_param(&ring, sig);

  ring__submit_event(&ring);
  return 0;
}

/* int kill(pid_t pid, int sig) */
SYSCALL_EXIT(kill, NR_KILL)
{
  return submit_kill(sc, syscall__arg(sc, 0), syscall__arg(sc, 1));
}

/* int tkill(pid_t tid, int sig) */
SYSCALL_EXIT(tkill, NR_TKILL)
{
  return submit_kill(sc, syscall__arg(sc, 0), syscall__arg(sc, 1));
}

/* int tgkill(pid_t tgid, pid_t tid, int sig) */
SYSCALL_EXIT(tgkill, NR_TGKILL)
{
  return submit_kill(sc, syscall__arg(sc, 0), syscall__arg(sc, 2));
}
