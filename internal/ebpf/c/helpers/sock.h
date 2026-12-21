#ifndef SOCK_H
#define SOCK_H

#include <bpf/bpf_endian.h>
#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/task.h>

/*
 * sock.h -- describe the endpoints of a socket.
 *
 * Layout: u16 address family, followed by
 *   AF_INET:  local address (4 bytes), u16 local port,
 *             remote address (4 bytes), u16 remote port
 *   AF_INET6: same, with 16 byte addresses
 *   AF_UNIX:  string. Abstract names start with '@'
 * Nothing follows for other families. Ports are in host byte order.
 */

/* Socket address passed by the user. */
union user_sockaddr
{
  u16 family;
  struct sockaddr_in in;
  struct sockaddr_in6 in6;
  struct sockaddr_un un;
};

static __always_inline void read_user_sockaddr(union user_sockaddr *addr,
                                               unsigned long ptr, u32 len)
{
  __builtin_memset(addr, 0, sizeof(*addr));
  if (!ptr || len < sizeof(addr->family))
    return;
  if (len > sizeof(*addr))
    len = sizeof(*addr);
  barrier_var(len);
  len &= 127;
  if (len > sizeof(*addr))
    return;
  bpf_probe_read_user(addr, len, (const void *)ptr);
}

#define PUSH_IP_PARAM(arena, addr)                                            \
  do                                                                          \
  {                                                                           \
    u32 __pos = arena__pos(arena);                                            \
    __builtin_memcpy(&(arena)->data[__pos], &(addr), sizeof(addr));           \
    (arena)->pos = __pos + sizeof(addr);                                      \
  }                                                                           \
  while (0)

/* Appends the name of a UNIX socket from a buffer in kernel memory. */
static __always_inline void
arena__store_sun_path_param(struct arena *arena, const char *path, u32 len)
{
  u32 pos    = arena__pos(arena);
  char first = 0;
  long n;

  if (len == 0)
  {
    arena__store_empty_param(arena);
    return;
  }
  if (len > sizeof(((struct sockaddr_un *)0)->sun_path))
    len = sizeof(((struct sockaddr_un *)0)->sun_path);

  bpf_probe_read_kernel(&first, 1, path);
  if (!first)
  {
    arena->data[pos] = '@';
    pos              = (pos + 1) & (ARENA_SIZE - 1);
    path++;
    len--;
  }
  /* names are not necessarily terminated, the helper takes care of that */
  len += 1;
  barrier_var(len);
  if (len > 128)
    len = 128;
  n = bpf_probe_read_kernel_str(&arena->data[pos], len, path);
  if (n <= 0)
  {
    arena->data[pos] = '\0';
    n                = 1;
  }
  arena->pos = pos + (u32)n;
}

static __always_inline void
arena__store_unix_addr_param(struct arena *arena, struct sock *sk,
                             const union user_sockaddr *fallback, u32 addrlen)
{
  struct unix_address *addr = NULL;

  if (sk)
    addr = BPF_CORE_READ((struct unix_sock *)sk, addr);
  if (addr)
  {
    int len = BPF_CORE_READ(addr, len);

    arena__store_sun_path_param(
        arena,
        (const char *)addr + bpf_core_field_offset(struct unix_address, name)
            + sizeof(u16),
        len > 2 ? len - 2 : 0);
    return;
  }
  if (fallback && fallback->family == AF_UNIX && addrlen > 2)
  {
    arena__store_sun_path_param(arena, fallback->un.sun_path, addrlen - 2);
    return;
  }
  arena__store_empty_param(arena);
}

/**
 * @brief Append the local and the remote endpoint of the socket. The kernel
 * socket is the source of truth. The remote address given by the caller only
 * fills in when the socket doesn't have one, such as after a failed connect.
 *
 * @param unix_sk socket that holds the interesting UNIX address
 * @param remote address passed to connect(2), or NULL
 */
static __always_inline void
arena__store_sock_param(struct arena *arena, struct sock *sk,
                        struct sock *unix_sk,
                        const union user_sockaddr *remote, u32 addrlen)
{
  u16 family = 0;
  u16 lport = 0, rport = 0;

  if (sk)
  {
    family = BPF_CORE_READ(sk, __sk_common.skc_family);
    lport  = BPF_CORE_READ(sk, __sk_common.skc_num);
    rport  = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
  }
  else if (remote)
    family = remote->family;

  arena__store_u16_param(arena, family);

  if (family == AF_INET)
  {
    u32 laddr = 0, raddr = 0;

    if (sk)
    {
      laddr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
      raddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
    }
    if (!rport && remote && remote->family == AF_INET)
    {
      raddr = remote->in.sin_addr.s_addr;
      rport = bpf_ntohs(remote->in.sin_port);
    }
    PUSH_IP_PARAM(arena, laddr);
    arena__store_u16_param(arena, lport);
    PUSH_IP_PARAM(arena, raddr);
    arena__store_u16_param(arena, rport);
  }
  else if (family == AF_INET6)
  {
    struct in6_addr laddr = {}, raddr = {};

    if (sk)
    {
      BPF_CORE_READ_INTO(&laddr, sk, __sk_common.skc_v6_rcv_saddr);
      BPF_CORE_READ_INTO(&raddr, sk, __sk_common.skc_v6_daddr);
    }
    if (!rport && remote && remote->family == AF_INET6)
    {
      raddr = remote->in6.sin6_addr;
      rport = bpf_ntohs(remote->in6.sin6_port);
    }
    PUSH_IP_PARAM(arena, laddr);
    arena__store_u16_param(arena, lport);
    PUSH_IP_PARAM(arena, raddr);
    arena__store_u16_param(arena, rport);
  }
  else if (family == AF_UNIX)
    arena__store_unix_addr_param(arena, unix_sk, remote, addrlen);
}

#endif /* SOCK_H */
