#ifndef MMAP_H
#define MMAP_H

#include <helpers/common.h>
#include <helpers/syscall.h>

/*
 * mmap.h -- the arguments of mmap.
 */

struct mmap_args
{
  u64 addr;
  u64 len;
  u32 prot;
  u32 flags;
  s32 fd;
  u64 offset;
};

/*
 * 32-bit programs have two variants of the syscall. The old one gets a pointer
 * to the arguments, and the new one counts the offset in pages.
 */
static __always_inline void mmap__read_args(const struct syscall *sc,
                                            struct mmap_args *args)
{
  const u32 nr = sc->regs->orig_ax;

  if (sc->ia32 && nr == NR_IA32_MMAP)
  {
    const u64 ptr = syscall__arg(sc, 0);

    args->addr   = read_user_ptr(ptr, 0, true);
    args->len    = read_user_ptr(ptr, 1, true);
    args->prot   = read_user_ptr(ptr, 2, true);
    args->flags  = read_user_ptr(ptr, 3, true);
    args->fd     = read_user_ptr(ptr, 4, true);
    args->offset = read_user_ptr(ptr, 5, true);
    return;
  }

  args->addr   = syscall__arg(sc, 0);
  args->len    = syscall__arg(sc, 1);
  args->prot   = syscall__arg(sc, 2);
  args->flags  = syscall__arg(sc, 3);
  args->fd     = syscall__arg(sc, 4);
  args->offset = syscall__arg(sc, 5);
  if (sc->ia32)
    args->offset <<= 12;
}

#endif /* MMAP_H */
