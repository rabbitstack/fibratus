#ifndef MMAP_BPF
#define MMAP_BPF

/*
 * mmap.bpf.c -- mmap(2) syscall tracepoint
 *
 * addr/length/prot/flags/fd/pgoff read straight off `regs` so
 * this is a fixed-sized event that goes through the ring buffer
 * rather than the arena.
 */

#include <helpers/common.h>
#include <helpers/kernel_extract.h>
#include <helpers/ringbuf.h>

TRACEPOINT_BTF(sys_mmap, struct pt_regs *regs, long ret)
{
  struct mmap_event *evt;
  u32 syscall_id = extract__syscall_id(regs);

  evt = ringbuf__reserve_and_store(syscall_id, ret, sizeof(*evt));
  if (!evt)
    return 0;

  /* void *mmap(void *addr, size_t length, int prot, int flags, int fd, off_t
   * offset) */
  evt->addr   = extract__syscall_argument(regs, 0);
  evt->length = extract__syscall_argument(regs, 1);
  evt->prot   = (s32)extract__syscall_argument(regs, 2);
  evt->flags  = (s32)extract__syscall_argument(regs, 3);
  evt->fd     = (s32)extract__syscall_argument(regs, 4);
  evt->pgoff  = extract__syscall_argument(regs, 5);

  /* A successful mmap() returns the mapped address. The
   * caller's `addr` was only ever a hint so we prefer
   * the kernel-resolved one when we have it. */
  if (ret > 0)
    evt->addr = (u64)ret;

  ringbuf__submit(evt);

  return 0;
}

#endif /* MMAP_BPF */
