/*
 * socket.bpf.c -- the address that the kernel is asked to connect to
 *
 * See helpers/pending.h for the purpose of the hook. The address given by the
 * caller matters if the connection fails, as the socket forgets it then.
 */

#include <helpers/common.h>
#include <helpers/pending.h>
#include <helpers/preempt.h>

SEC("fentry/security_socket_connect")
int BPF_PROG(security_socket_connect, struct socket *sock,
             struct sockaddr *address, int addrlen)
{
  preempt__guard();
  u32 key                 = bpf_get_current_pid_tgid();
  union sockaddr_any addr = {};
  u32 len                 = addrlen;

  if (pending__syscall() != NR_CONNECT)
    return 0;

  if (len > sizeof(addr))
    len = sizeof(addr);
  barrier_var(len);
  if (len > sizeof(addr) || bpf_probe_read_kernel(&addr, len, address))
    return 0;
  bpf_map_update_elem(&pending_addrs, &key, &addr, BPF_ANY);
  return 0;
}
