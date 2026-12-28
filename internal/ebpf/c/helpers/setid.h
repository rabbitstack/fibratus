#ifndef SETID_H
#define SETID_H

#include <helpers/common.h>
#include <helpers/ring.h>
#include <helpers/syscall.h>
#include <maps/maps.h>

/*
 * setid.h -- report that a task has changed its user or group, no matter by
 * which syscall.
 */

struct ids
{
  u32 real;
  u32 effective;
  u32 saved;
};

/*
 * The arguments don't tell what the task ends up with. That depends on its
 * privileges, and they are identifiers of the user namespace. They only step
 * in if the syscall fails.
 */
static __always_inline int setid__submit(const struct syscall *sc,
                                         enum event_type type, struct ids ids)
{
  const struct cred *cred = sc->task->cred;
  struct ring ring;

  if (!maps__is_wanted(type, sc->task->tgid)
      || !ring__reserve_event(&ring,
                              sc->task,
                              type,
                              sc->nr,
                              sc->ret,
                              3 * sizeof(u32)))
    return 0;

  if (!sc->ret && type == EVT_SETUID)
  {
    ids.real      = cred->uid.val;
    ids.effective = cred->euid.val;
    ids.saved     = cred->suid.val;
  }
  else if (!sc->ret)
  {
    ids.real      = cred->gid.val;
    ids.effective = cred->egid.val;
    ids.saved     = cred->sgid.val;
  }

  /* === Parameter 1: new_uid or new_gid =================================== */
  ring__store_u32_param(&ring, ids.real);

  /* === Parameter 2: new_euid or new_egid ================================= */
  ring__store_u32_param(&ring, ids.effective);

  /* === Parameter 3: new_suid or new_sgid ================================= */
  ring__store_u32_param(&ring, ids.saved);

  ring__submit_event(&ring);
  return 0;
}

#endif /* SETID_H */
