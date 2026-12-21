/*
 * process_vm.bpf.c -- process_vm_readv and process_vm_writev syscalls
 */

#include <helpers/common.h>
#include <helpers/ringbuf.h>
#include <helpers/syscall.h>

BTF_TRACEPOINT_SYS_EXIT(sys_process_vm, struct pt_regs *regs, long ret)
{
  struct process_vm_event *evt;
  struct iovec iov = {};

  evt = ringbuf__reserve_and_store(bpf_get_current_task_btf(),
                                   SYSCALL_ID,
                                   ret,
                                   sizeof(*evt));
  if (!evt)
    return 0;

  /* ssize_t process_vm_readv(pid_t pid,
   *                          const struct iovec *lvec, unsigned long liovcnt,
   *                          const struct iovec *rvec, unsigned long riovcnt,
   *                          unsigned long flags) */
  bpf_probe_read_user(&iov,
                      sizeof(iov),
                      (const void *)extract__syscall_argument(regs, 3));

  evt->pid    = extract__syscall_argument(regs, 0);
  evt->_pad   = 0;
  evt->addr   = (u64)iov.iov_base;
  evt->length = iov.iov_len;
  evt->flags  = extract__syscall_argument(regs, 5);

  ringbuf__submit_event(evt);
  return 0;
}
