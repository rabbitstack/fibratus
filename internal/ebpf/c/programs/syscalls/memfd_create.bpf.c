/*
 * memfd_create.bpf.c -- memfd_create syscall
 */

#include <helpers/arena.h>
#include <helpers/callstack.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/syscall.h>
#include <maps/maps.h>

/* int memfd_create(const char *name, unsigned int flags) */
SYSCALL_EXIT(memfd_create, NR_MEMFD_CREATE)
{
  const char *name = NULL;
  struct arena *arena;
  struct file *file;

  if (!maps__is_wanted(EVT_MEMFD_CREATE, sc->task->tgid))
    return 0;
  arena = arena__get(EVT_MEMFD_CREATE);
  if (!arena)
    return 0;

  file = extract__file(sc->task, sc->ret);
  if (file)
    name = memfd__name(file);

  /* === Parameter 1: memfd_name =========================================== */
  if (name)
    arena__store_kernel_str_param(arena, name);
  else
    arena__store_user_str_param(arena, syscall__arg(sc, 0));

  /* === Parameter 2: memfd_flags ========================================== */
  arena__store_u32_param(arena, syscall__arg(sc, 1));

  arena__store_callstack(arena, EVT_MEMFD_CREATE);
  arena__submit_event(arena, sc->task, EVT_MEMFD_CREATE, sc->nr, sc->ret);
  return 0;
}
