/*
 * setuid.bpf.c -- setuid syscall
 */

#include <helpers/common.h>
#include <helpers/setid.h>
#include <helpers/syscall.h>

/* int setuid(uid_t uid) */
SYSCALL_EXIT(setuid, NR_SETUID)
{
  const u32 uid = syscall__arg(sc, 0);

  return setid__submit(sc, EVT_SETUID, (struct ids){ uid, uid, uid });
}
