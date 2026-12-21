/*
 * socket.bpf.c -- connect, accept and accept4 syscalls
 *
 * Parameters: s32 fd, u32 flags and the endpoints described in helpers/sock.h.
 */

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/sock.h>
#include <helpers/syscall.h>

BTF_TRACEPOINT_SYS_EXIT(sys_connect, struct pt_regs *regs, long ret)
{
  struct task_struct *task = bpf_get_current_task_btf();
  s32 fd                   = extract__syscall_argument(regs, 0);
  u32 addrlen              = extract__syscall_argument(regs, 2);
  struct sock *peer        = NULL;
  union user_sockaddr addr;
  struct arena *arena;
  struct sock *sk;

  arena = arena__get_and_store(task, SYSCALL_ID, ret);
  if (!arena)
    return 0;

  read_user_sockaddr(&addr, extract__syscall_argument(regs, 1), addrlen);
  sk = extract__sock(extract__file(task, fd));
  /* the name of interest is the one the peer is bound to */
  if (sk && BPF_CORE_READ(sk, __sk_common.skc_family) == AF_UNIX)
    peer = BPF_CORE_READ((struct unix_sock *)sk, peer);

  arena__store_s32_param(arena, fd);
  arena__store_u32_param(arena, 0);
  arena__store_sock_param(arena, sk, peer, &addr, addrlen);

  arena__submit_event(arena);
  return 0;
}

static __always_inline int submit_accept(struct pt_regs *regs, long ret,
                                         u32 flags)
{
  struct task_struct *task = bpf_get_current_task_btf();
  s32 fd                   = extract__syscall_argument(regs, 0);
  struct arena *arena;
  struct sock *sk;

  arena = arena__get_and_store(task, SYSCALL_ID, ret);
  if (!arena)
    return 0;

  /* The accepted socket knows its peer even if the caller didn't ask for the
   * address. */
  sk = extract__sock(extract__file(task, ret >= 0 ? (s32)ret : fd));

  arena__store_s32_param(arena, fd);
  arena__store_u32_param(arena, flags);
  arena__store_sock_param(arena, sk, sk, NULL, 0);

  arena__submit_event(arena);
  return 0;
}

BTF_TRACEPOINT_SYS_EXIT(sys_accept, struct pt_regs *regs, long ret)
{
  return submit_accept(regs, ret, 0);
}

BTF_TRACEPOINT_SYS_EXIT(sys_accept4, struct pt_regs *regs, long ret)
{
  return submit_accept(regs, ret, extract__syscall_argument(regs, 3));
}
