/*
 * accept.bpf.c -- accept and accept4 syscalls
 */

#include <helpers/approver.h>
#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/sock.h>
#include <helpers/syscall.h>

static __always_inline int submit_accept(const struct syscall *sc, u32 flags)
{
  s32 fd                = sock__arg(sc, 0);
  struct endpoint local = {}, remote = {};
  struct approval approval;
  struct arena *arena;
  struct sock *sk;
  u16 family = 0;
  u32 pos;

  if (!approval__begin(&approval, EVT_ACCEPT, sc))
    return 0;

  /*
   * The accepted socket knows its peer even if the caller didn't ask for the
   * address. A failure leaves nothing but the listening socket.
   */
  sk = extract__sock(extract__file(sc->task, sc->ret >= 0 ? sc->ret : fd));
  if (sk)
    family = sock__endpoints(sk, &local, &remote);
  if (!approval__check_number(&approval, ATTR_NET_FAMILY, family)
      || !approval__check_number(&approval, ATTR_NET_DPORT, local.port)
      || !approval__check_number(&approval, ATTR_NET_SPORT, remote.port))
    return 0;
  arena = arena__get(EVT_ACCEPT);
  if (!arena)
    return 0;

  /* === Parameter 1: sock_family ========================================== */
  arena__store_u16_param(arena, family);

  /* === Parameters 2 and 3: net_dip, net_dport ============================ */
  arena__store_endpoint_params(arena, family, &local);

  /* === Parameters 4 and 5: net_sip, net_sport ============================ */
  arena__store_endpoint_params(arena, family, &remote);

  /* === Parameter 6: sock_path ============================================ */
  pos = arena__pos(arena);
  arena__store_unix_path_param(arena, family == AF_UNIX ? sk : NULL, NULL, 0);
  if (!approval__check_str(&approval, ATTR_NET_UNIX_PATH, arena, pos))
    return 0;

  /* === Parameter 7: fd =================================================== */
  arena__store_s32_param(arena, fd);

  /* === Parameter 8: sock_flags =========================================== */
  arena__store_u32_param(arena, flags);

  arena__submit_event(arena, sc->task, EVT_ACCEPT, sc->nr, sc->ret);
  return 0;
}

/* int accept(int sockfd, struct sockaddr *addr, socklen_t *addrlen) */
SYSCALL_EXIT(accept, NR_ACCEPT) { return submit_accept(sc, 0); }

/*
 * int accept4(int sockfd, struct sockaddr *addr, socklen_t *addrlen,
 *             int flags)
 */
SYSCALL_EXIT(accept4, NR_ACCEPT4)
{
  return submit_accept(sc, sock__arg(sc, 3));
}
