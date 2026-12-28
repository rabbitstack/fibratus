/*
 * delete_module.bpf.c -- delete_module syscall
 */

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/pending.h>
#include <helpers/syscall.h>
#include <maps/maps.h>

/* int delete_module(const char *name, unsigned int flags) */
SYSCALL_EXIT(delete_module, NR_DELETE_MODULE)
{
  struct arena *arena = NULL;

  if (maps__is_wanted(EVT_DELETE_MODULE, sc->task->tgid))
    arena = arena__get(EVT_DELETE_MODULE);
  if (!arena)
    goto out;

  /* === Parameter 1: module_name ========================================== */
  if (!arena__store_pending_param(arena, PENDING_MODULE_NAME))
    arena__store_user_str_param(arena, syscall__arg(sc, 0));

  /* === Parameter 2: module_flags ========================================= */
  arena__store_u32_param(arena, syscall__arg(sc, 1));

  arena__submit_event(arena, sc->task, EVT_DELETE_MODULE, sc->nr, sc->ret);
out:
  pending__clear_str(PENDING_MODULE_NAME);
  return 0;
}
