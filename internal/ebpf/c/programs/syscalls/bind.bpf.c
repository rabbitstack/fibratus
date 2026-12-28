/*
 * bind.bpf.c -- bind syscall
 */

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/sock.h>
#include <helpers/syscall.h>
#include <maps/maps.h>

/* int bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen) */
SYSCALL_EXIT(bind, NR_BIND)
{
  const s32 fd          = sock__arg(sc, 0);
  const u32 addrlen     = sock__arg(sc, 2);
  struct sock *sk       = extract__sock(extract__file(sc->task, fd));
  struct endpoint local = {};
  union sockaddr_any addr;
  struct arena *arena;
  u16 family;

  if (!maps__is_wanted(EVT_BIND, sc->task->tgid))
    return 0;
  arena = arena__get(EVT_BIND);
  if (!arena)
    return 0;

  /*
   * The socket knows what it is bound to, including the port if the kernel has
   * picked it. The argument only tells what was asked for.
   */
  sock__read_addr(&addr, sock__arg(sc, 1), addrlen);
  family = sk ? sock__family(sk) : addr.family;
  if (sc->ret || !sk)
    sock__parse_addr(&addr, family, &local);
  else if (family == AF_INET || family == AF_INET6)
    sock__local(sk, &local);

  /* === Parameter 1: sock_family ========================================== */
  arena__store_u16_param(arena, family);

  /* === Parameters 2 and 3: net_sip, net_sport ============================ */
  arena__store_endpoint_params(arena, family, &local);

  /* === Parameter 4: sock_path ============================================ */
  arena__store_unix_path_param(arena,
                               !sc->ret && family == AF_UNIX ? sk : NULL,
                               &addr,
                               addrlen);

  /* === Parameter 5: fd =================================================== */
  arena__store_s32_param(arena, fd);

  arena__submit_event(arena, sc->task, EVT_BIND, sc->nr, sc->ret);
  return 0;
}
