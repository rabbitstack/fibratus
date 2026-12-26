/*
 * connect.bpf.c -- connect syscall
 */

#include <helpers/approver.h>
#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/sock.h>
#include <helpers/syscall.h>

/*
 * Retrieves the address passed to the syscall. The copy kept by the security
 * hook is the one the kernel has used, so it takes precedence.
 */
static __always_inline void connect__addr(union sockaddr_any *addr, u64 ptr,
                                          u32 len)
{
  u32 key                  = bpf_get_current_pid_tgid();
  union sockaddr_any *kept = bpf_map_lookup_elem(&pending_addrs, &key);

  if (kept)
  {
    *addr = *kept;
    bpf_map_delete_elem(&pending_addrs, &key);
    return;
  }

  __builtin_memset(addr, 0, sizeof(*addr));
  if (len > sizeof(*addr))
    len = sizeof(*addr);
  barrier_var(len);
  if (ptr && len <= sizeof(*addr))
    bpf_probe_read_user(addr, len, (const void *)ptr);
}

/* int connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) */
SYSCALL_EXIT(connect, NR_CONNECT)
{
  s32 fd                = sock__arg(sc, 0);
  u32 addrlen           = sock__arg(sc, 2);
  struct sock *sk       = extract__sock(extract__file(sc->task, fd));
  struct sock *peer     = NULL;
  struct endpoint local = {}, remote = {};
  struct approval approval;
  union sockaddr_any addr;
  struct arena *arena;
  u16 family;
  u32 pos;

  connect__addr(&addr, sock__arg(sc, 1), addrlen);
  if (!approval__begin(&approval, EVT_CONNECT, sc->ret))
    return 0;

  family = sk ? sock__endpoints(sk, &local, &remote) : addr.family;
  /* the socket has no peer after a failed attempt */
  if (!remote.port && addr.family == family)
  {
    if (family == AF_INET)
    {
      remote.addr.in6_u.u6_addr32[0] = addr.in.sin_addr.s_addr;
      remote.port                    = bpf_ntohs(addr.in.sin_port);
    }
    else if (family == AF_INET6)
    {
      remote.addr = addr.in6.sin6_addr;
      remote.port = bpf_ntohs(addr.in6.sin6_port);
    }
  }
  if (!approval__check_number(&approval, ATTR_NET_FAMILY, family)
      || !approval__check_number(&approval, ATTR_NET_DPORT, remote.port)
      || !approval__check_number(&approval, ATTR_NET_SPORT, local.port))
    return 0;
  arena = arena__get(EVT_CONNECT);
  if (!arena)
    return 0;
  /* the name of interest is the one the peer is bound to */
  if (sk && family == AF_UNIX)
    peer = BPF_CORE_READ((struct unix_sock *)sk, peer);

  /* === Parameter 1: sock_family ========================================== */
  arena__store_u16_param(arena, family);

  /* === Parameters 2 and 3: net_dip, net_dport ============================ */
  arena__store_endpoint_params(arena, family, &remote);

  /* === Parameters 4 and 5: net_sip, net_sport ============================ */
  arena__store_endpoint_params(arena, family, &local);

  /* === Parameter 6: sock_path ============================================ */
  pos = arena__pos(arena);
  arena__store_unix_path_param(arena, peer, &addr, addrlen);
  if (!approval__check_str(&approval, ATTR_NET_UNIX_PATH, arena, pos))
    return 0;

  /* === Parameter 7: fd =================================================== */
  arena__store_s32_param(arena, fd);

  arena__submit_event(arena, sc->task, EVT_CONNECT, sc->nr, sc->ret);
  return 0;
}
