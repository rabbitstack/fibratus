#ifndef DUP_H
#define DUP_H

#include <helpers/approver.h>
#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/sock.h>
#include <helpers/syscall.h>
#include <helpers/task.h>

/*
 * dup.h -- report that a descriptor was duplicated, no matter by which
 * syscall.
 */

static __always_inline int dup__submit(const struct syscall *sc, u32 flags)
{
  s32 fd                = syscall__arg(sc, 0);
  s32 new_fd            = sc->ret >= 0 ? sc->ret : 0;
  struct endpoint local = {}, remote = {};
  struct approval approval;
  struct arena *arena;
  struct file *file;
  struct sock *sk;
  u16 family = 0;

  if (!approval__begin(&approval, EVT_DUP, sc)
      || !approval__check_number(&approval, ATTR_FD_TARGET, new_fd))
    return 0;

  /* another thread may have closed the original descriptor */
  file = extract__file(sc->task, sc->ret >= 0 ? sc->ret : fd);
  sk   = extract__sock(file);
  if (sk)
    family = sock__endpoints(sk, &local, &remote);
  if (!approval__check_number(&approval, ATTR_NET_FAMILY, family))
    return 0;
  arena = arena__get(EVT_DUP);
  if (!arena)
    return 0;

  /* === Parameter 1: file_path ============================================ */
  arena__store_file_param(arena, file);
  if (!approval__check_str(&approval,
                           ATTR_FILE_PATH,
                           arena,
                           RECORD_PREFIX_LEN))
    return 0;

  /* === Parameter 2: fd =================================================== */
  arena__store_s32_param(arena, fd);

  /* === Parameter 3: file_flags =========================================== */
  arena__store_u32_param(arena, flags);

  /* === Parameter 4: sock_family ========================================== */
  arena__store_u16_param(arena, family);

  /* === Parameters 5 and 6: net_dip, net_dport ============================ */
  arena__store_endpoint_params(arena, family, &remote);

  /* === Parameters 7 and 8: net_sip, net_sport ============================ */
  arena__store_endpoint_params(arena, family, &local);

  arena__submit_event(arena, sc->task, EVT_DUP, sc->nr, sc->ret);
  return 0;
}

#endif /* DUP_H */
