/*
 * mremap.bpf.c -- mremap syscall
 *
 * It only keeps the mappings in the process state current. The hooks notice
 * that memory disappears, but not where it has gone.
 */

#include <helpers/common.h>
#include <helpers/mapping.h>
#include <helpers/syscall.h>

/*
 * void *mremap(void *old_address, size_t old_size, size_t new_size, int flags,
 *              void *new_address)
 */
SYSCALL_EXIT(mremap, NR_MREMAP)
{
  if (!IS_ERR(sc->ret))
    mapping__submit_at(sc->task, sc->ret);
  return 0;
}
