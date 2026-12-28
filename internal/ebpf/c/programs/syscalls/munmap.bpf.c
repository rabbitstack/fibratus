/*
 * munmap.bpf.c -- munmap syscall
 */

#include <helpers/common.h>
#include <helpers/ring.h>
#include <helpers/syscall.h>
#include <maps/maps.h>

/* int munmap(void *addr, size_t length) */
SYSCALL_EXIT(munmap, NR_MUNMAP)
{
  struct ring ring;

  if (!maps__is_wanted(EVT_MUNMAP, sc->task->tgid)
      || !ring__reserve_event(&ring,
                              sc->task,
                              EVT_MUNMAP,
                              sc->nr,
                              sc->ret,
                              2 * sizeof(u64)))
    return 0;

  /* === Parameter 1: base_address ========================================= */
  ring__store_u64_param(&ring, syscall__arg(sc, 0));

  /* === Parameter 2: region_size ========================================== */
  ring__store_u64_param(&ring, syscall__arg(sc, 1));

  ring__submit_event(&ring);
  return 0;
}
