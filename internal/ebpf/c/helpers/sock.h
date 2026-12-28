#ifndef SOCK_H
#define SOCK_H

#include <bpf/bpf_endian.h>
#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/syscall.h>

/*
 * sock.h -- describe the endpoints of a socket.
 */

struct endpoint
{
  struct in6_addr addr; /* IPv4 addresses take the first 4 bytes */
  u16 port;             /* host byte order */
};

/*
 * The argument of a socket syscall. Old 32-bit programs make all of them
 * through socketcall, which gets a pointer to the actual arguments.
 */
static __always_inline u64 sock__arg(const struct syscall *sc, int index)
{
  if (sc->ia32 && (u32)sc->regs->orig_ax == NR_IA32_SOCKETCALL)
    return read_user_ptr(syscall__arg(sc, 1), index, true);
  return syscall__arg(sc, index);
}

/* The socket behind the file, or NULL if it isn't one. */
static __always_inline struct sock *extract__sock(struct file *file)
{
  struct socket *sock;

  if (!file || (BPF_CORE_READ(file, f_inode, i_mode) & S_IFMT) != S_IFSOCK)
    return NULL;
  sock = (struct socket *)BPF_CORE_READ(file, private_data);
  /* guards against files that are not backed by a socket structure */
  if (!sock || BPF_CORE_READ(sock, file) != file)
    return NULL;
  return BPF_CORE_READ(sock, sk);
}

static __always_inline u16 sock__family(struct sock *sk)
{
  return BPF_CORE_READ(sk, __sk_common.skc_family);
}

static __always_inline void sock__local(struct sock *sk, struct endpoint *ep)
{
  if (sock__family(sk) == AF_INET6)
    BPF_CORE_READ_INTO(&ep->addr, sk, __sk_common.skc_v6_rcv_saddr);
  else
    ep->addr.in6_u.u6_addr32[0] = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
  ep->port = BPF_CORE_READ(sk, __sk_common.skc_num);
}

static __always_inline void sock__remote(struct sock *sk, struct endpoint *ep)
{
  if (sock__family(sk) == AF_INET6)
    BPF_CORE_READ_INTO(&ep->addr, sk, __sk_common.skc_v6_daddr);
  else
    ep->addr.in6_u.u6_addr32[0] = BPF_CORE_READ(sk, __sk_common.skc_daddr);
  ep->port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
}

/* Copies the address that the caller has passed to the syscall. */
static __always_inline void sock__read_addr(union sockaddr_any *addr, u64 ptr,
                                            u32 len)
{
  __builtin_memset(addr, 0, sizeof(*addr));
  if (len > sizeof(*addr))
    len = sizeof(*addr);
  barrier_var(len);
  if (ptr && len <= sizeof(*addr))
    bpf_probe_read_user(addr, len, (const void *)ptr);
}

/* Fills in the endpoint unless the address belongs to another family. */
static __always_inline void sock__parse_addr(const union sockaddr_any *addr,
                                             u16 family, struct endpoint *ep)
{
  if (addr->family != family)
    return;
  if (family == AF_INET)
  {
    ep->addr.in6_u.u6_addr32[0] = addr->in.sin_addr.s_addr;
    ep->port                    = bpf_ntohs(addr->in.sin_port);
  }
  else if (family == AF_INET6)
  {
    ep->addr = addr->in6.sin6_addr;
    ep->port = bpf_ntohs(addr->in6.sin6_port);
  }
}

/*
 * Fills in both endpoints and returns the family of the socket. Families other
 * than AF_INET and AF_INET6 have no endpoints.
 */
static __always_inline u16 sock__endpoints(struct sock *sk,
                                           struct endpoint *local,
                                           struct endpoint *remote)
{
  u16 family = sock__family(sk);

  if (family == AF_INET || family == AF_INET6)
  {
    sock__local(sk, local);
    sock__remote(sk, remote);
  }
  return family;
}

/* == parameters ========================================================= */

/*
 * Appends the address and the port of an endpoint. Families other than AF_INET
 * and AF_INET6 have no endpoints, so there is nothing to append.
 */
static __always_inline void
arena__store_endpoint_params(struct arena *arena, u16 family,
                             const struct endpoint *ep)
{
  const u32 *addr = ep->addr.in6_u.u6_addr32;

  if (family == AF_INET)
    arena__store_u32_param(arena, addr[0]);
  else if (family == AF_INET6)
  {
    arena__store_u64_param(arena, (u64)addr[1] << 32 | addr[0]);
    arena__store_u64_param(arena, (u64)addr[3] << 32 | addr[2]);
  }
  else
    return;

  arena__store_u16_param(arena, ep->port);
}

/*
 * Appends the name of a UNIX socket from a buffer in kernel memory. Abstract
 * names start with NUL, which is rendered as '@'.
 */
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

/*
 * Appends the name the UNIX socket is bound to. The address given by the
 * caller steps in if the socket is missing or not bound.
 */
static __always_inline void
arena__store_unix_path_param(struct arena *arena, struct sock *sk,
                             const union sockaddr_any *fallback, u32 addrlen)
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

#endif /* SOCK_H */
