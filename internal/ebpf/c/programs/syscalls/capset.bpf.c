/*
 * capset.bpf.c -- capset syscall
 */

#include <helpers/common.h>
#include <helpers/ring.h>
#include <helpers/syscall.h>
#include <helpers/task.h>
#include <maps/maps.h>

/* The first version of the interface, whose sets have 32 bits. */
#define _LINUX_CAPABILITY_VERSION_1 0x19980330

struct caps
{
  u64 effective;
  u64 permitted;
  u64 inheritable;
};

/*
 * The sets that the caller has asked for. The lower halves of all of them come
 * first, followed by the upper ones.
 */
static __always_inline void capset__read_args(const struct syscall *sc,
                                              struct caps *caps)
{
  struct __user_cap_data_struct half[2] = {};
  u32 version                           = 0;

  bpf_probe_read_user(&version,
                      sizeof(version),
                      (const void *)syscall__arg(sc, 0));
  bpf_probe_read_user(half,
                      version == _LINUX_CAPABILITY_VERSION_1 ? sizeof(half[0])
                                                             : sizeof(half),
                      (const void *)syscall__arg(sc, 1));
  caps->effective   = (u64)half[1].effective << 32 | half[0].effective;
  caps->permitted   = (u64)half[1].permitted << 32 | half[0].permitted;
  caps->inheritable = (u64)half[1].inheritable << 32 | half[0].inheritable;
}

/* int capset(cap_user_header_t hdrp, const cap_user_data_t datap) */
SYSCALL_EXIT(capset, NR_CAPSET)
{
  const struct cred *cred = sc->task->cred;
  struct caps caps;
  struct ring ring;

  if (!maps__is_wanted(EVT_CAPSET, sc->task->tgid)
      || !ring__reserve_event(&ring,
                              sc->task,
                              EVT_CAPSET,
                              sc->nr,
                              sc->ret,
                              3 * sizeof(u64)))
    return 0;

  if (sc->ret)
    capset__read_args(sc, &caps);
  else
  {
    caps.effective   = extract__caps(&cred->cap_effective);
    caps.permitted   = extract__caps(&cred->cap_permitted);
    caps.inheritable = extract__caps(&cred->cap_inheritable);
  }

  /* === Parameter 1: cap_effective ======================================== */
  ring__store_u64_param(&ring, caps.effective);

  /* === Parameter 2: cap_permitted ======================================== */
  ring__store_u64_param(&ring, caps.permitted);

  /* === Parameter 3: cap_inheritable ====================================== */
  ring__store_u64_param(&ring, caps.inheritable);

  ring__submit_event(&ring);
  return 0;
}
