#ifndef STREAM_H
#define STREAM_H

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/sock.h>

/*
 * stream.h -- describe what the standard streams are connected to.
 */

/* All three paths have to fit into the record, so they are cut early. */
#define STREAM_PATH_LEN 1024

/*
 * Appends the family of the socket, or zero if there is none. The protocol and
 * the addresses that the family has follow.
 */
static __always_inline void arena__store_socket_params(struct arena *arena,
                                                       struct sock *sk)
{
  struct endpoint local = {}, remote = {};
  const u16 family = sk ? sock__endpoints(sk, &local, &remote) : 0;

  arena__store_u16_param(arena, family);
  if (!family)
    return;
  arena__store_u16_param(arena, BPF_CORE_READ(sk, sk_protocol));
  if (family == AF_UNIX)
  {
    /* clients are hardly ever bound to a name, but their server is */
    if (!BPF_CORE_READ((struct unix_sock *)sk, addr))
      sk = BPF_CORE_READ((struct unix_sock *)sk, peer);
    arena__store_unix_path_param(arena, sk, NULL, 0);
    return;
  }
  arena__store_endpoint_params(arena, family, &local);
  arena__store_endpoint_params(arena, family, &remote);
}

/*
 * Not inlined, so whatever it leaves on the stack is gone when it returns. The
 * verifier of kernel 6.19 would otherwise examine a stream again for every
 * outcome of the one before it, and run into its limit.
 */
#define arena__store_stream_params UNIQUE(arena__store_stream_params)

/*
 * Appends the mode, the flags, the inode and the path of the file, followed by
 * the socket. If the stream is closed, the mode is zero and nothing follows.
 */
static __noinline void arena__store_stream_params(struct arena *arena,
                                                  struct file *file)
{
  const u16 mode = file ? BPF_CORE_READ(file, f_inode, i_mode) : 0;
  u32 start;

  arena__store_u16_param(arena, mode);
  if (!mode)
    return;
  arena__store_u32_param(arena, BPF_CORE_READ(file, f_flags));
  arena__store_u64_param(arena, BPF_CORE_READ(file, f_inode, i_ino));
  start = path__resolve(arena,
                        BPF_CORE_READ(file, f_path.dentry),
                        BPF_CORE_READ(file, f_path.mnt));
  arena__store_kernel_strn_param(arena, &arena->path[start], STREAM_PATH_LEN);
  arena__store_socket_params(arena, extract__sock(file));
}

#endif /* STREAM_H */
