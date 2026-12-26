#ifndef CLONE_H
#define CLONE_H

#include <definitions/syscalls.h>
#include <helpers/common.h>

/*
 * The clone flags the syscall amounts to, given its first argument. As in
 * clone(2), the lowest byte is the signal the parent gets when the child
 * exits.
 */
static __always_inline u64 clone__flags(u16 nr, u64 arg)
{
  struct clone_args args = {};

  switch (nr)
  {
  case NR_CLONE:
    return arg;
  case NR_CLONE3:
    /* the first version of the structure is 64 bytes long */
    bpf_probe_read_user(&args, 64, (const void *)arg);
    return args.flags | (args.exit_signal & 0xff);
  case NR_VFORK:
    return CLONE_VFORK | CLONE_VM;
  default:
    return 0;
  }
}

#endif /* CLONE_H */
