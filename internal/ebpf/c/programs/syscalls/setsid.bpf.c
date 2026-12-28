/*
 * setsid.bpf.c -- setsid syscall
 *
 * It has no arguments, and the new session goes by the pid of the task.
 */

#include <helpers/common.h>
#include <helpers/ring.h>
#include <helpers/syscall.h>
#include <maps/maps.h>

/* pid_t setsid(void) */
SYSCALL_EXIT(setsid, NR_SETSID)
{
  struct ring ring;

  if (maps__is_wanted(EVT_SETSID, sc->task->tgid)
      && ring__reserve_event(&ring, sc->task, EVT_SETSID, sc->nr, sc->ret, 0))
    ring__submit_event(&ring);
  return 0;
}
