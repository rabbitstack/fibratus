/*
 * setgid.bpf.c -- setgid syscall
 */

#include <helpers/common.h>
#include <helpers/setid.h>
#include <helpers/syscall.h>

/* int setgid(gid_t gid) */
SYSCALL_EXIT(setgid, NR_SETGID)
{
  const u32 gid = syscall__arg(sc, 0);

  return setid__submit(sc, EVT_SETGID, (struct ids){ gid, gid, gid });
}
