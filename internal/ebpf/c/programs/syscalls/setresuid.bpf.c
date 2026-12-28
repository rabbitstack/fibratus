/*
 * setresuid.bpf.c -- setreuid, setregid, setresuid and setresgid syscalls
 *
 * All bits are set for the identifiers that are to be left alone.
 */

#include <helpers/common.h>
#include <helpers/setid.h>
#include <helpers/syscall.h>

static __always_inline struct ids setre__ids(const struct syscall *sc)
{
  return (struct ids){ syscall__arg(sc, 0), syscall__arg(sc, 1), -1 };
}

static __always_inline struct ids setres__ids(const struct syscall *sc)
{
  return (struct ids){ syscall__arg(sc, 0),
                       syscall__arg(sc, 1),
                       syscall__arg(sc, 2) };
}

/* int setreuid(uid_t ruid, uid_t euid) */
SYSCALL_EXIT(setreuid, NR_SETREUID)
{
  return setid__submit(sc, EVT_SETUID, setre__ids(sc));
}

/* int setregid(gid_t rgid, gid_t egid) */
SYSCALL_EXIT(setregid, NR_SETREGID)
{
  return setid__submit(sc, EVT_SETGID, setre__ids(sc));
}

/* int setresuid(uid_t ruid, uid_t euid, uid_t suid) */
SYSCALL_EXIT(setresuid, NR_SETRESUID)
{
  return setid__submit(sc, EVT_SETUID, setres__ids(sc));
}

/* int setresgid(gid_t rgid, gid_t egid, gid_t sgid) */
SYSCALL_EXIT(setresgid, NR_SETRESGID)
{
  return setid__submit(sc, EVT_SETGID, setres__ids(sc));
}
