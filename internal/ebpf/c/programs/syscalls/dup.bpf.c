/*
 * dup.bpf.c -- dup, dup2 and dup3 syscalls, and what fcntl has in common
 */

#include <helpers/approver.h>
#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/sock.h>
#include <helpers/syscall.h>

static __always_inline int submit_dup(const struct syscall *sc, u32 flags)
{
  s32 fd                = syscall__arg(sc, 0);
  s32 new_fd            = sc->ret >= 0 ? sc->ret : 0;
  struct endpoint local = {}, remote = {};
  struct approval approval;
  struct arena *arena;
  struct file *file;
  struct sock *sk;
  u16 family = 0;

  if (!approval__begin(&approval, EVT_DUP, sc->ret)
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

/* int dup(int oldfd) */
SYSCALL_EXIT(dup, NR_DUP) { return submit_dup(sc, 0); }

/* int dup2(int oldfd, int newfd) */
SYSCALL_EXIT(dup2, NR_DUP2) { return submit_dup(sc, 0); }

/* int dup3(int oldfd, int newfd, int flags) */
SYSCALL_EXIT(dup3, NR_DUP3) { return submit_dup(sc, syscall__arg(sc, 2)); }

/* int fcntl(int fd, int op, int arg) */
SYSCALL_EXIT(fcntl, NR_FCNTL)
{
  u32 op = syscall__arg(sc, 1);

  if (op != F_DUPFD && op != F_DUPFD_CLOEXEC)
    return 0;
  return submit_dup(sc, op == F_DUPFD_CLOEXEC ? O_CLOEXEC : 0);
}
