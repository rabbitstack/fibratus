/*
 * init_module.bpf.c -- init_module and finit_module syscalls
 */

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/pending.h>
#include <helpers/syscall.h>
#include <maps/maps.h>

/* The file is absent if the module was loaded from memory. */
static __always_inline int submit_init_module(const struct syscall *sc,
                                              struct file *file, u64 params,
                                              u32 flags)
{
  struct arena *arena = NULL;

  if (maps__is_wanted(EVT_INIT_MODULE, sc->task->tgid))
    arena = arena__get(EVT_INIT_MODULE);
  if (!arena)
    goto out;

  /* === Parameter 1: module_name ========================================== */
  /* the kernel only knows it once it has accepted the module */
  if (!arena__store_pending_param(arena, PENDING_MODULE_NAME))
    arena__store_empty_param(arena);

  /* === Parameter 2: module_params ======================================== */
  arena__store_user_str_param(arena, params);

  /* === Parameter 3: file_path ============================================ */
  if (!arena__store_pending_param(arena, PENDING_PATH))
    arena__store_file_param(arena, file);

  /* === Parameter 4: module_flags ========================================= */
  arena__store_u32_param(arena, flags);

  arena__submit_event(arena, sc->task, EVT_INIT_MODULE, sc->nr, sc->ret);
out:
  pending__clear_str(PENDING_MODULE_NAME);
  pending__clear_str(PENDING_PATH);
  return 0;
}

/*
 * int init_module(void *module_image, unsigned long len,
 *                 const char *param_values)
 */
SYSCALL_EXIT(init_module, NR_INIT_MODULE)
{
  return submit_init_module(sc, NULL, syscall__arg(sc, 2), 0);
}

/* int finit_module(int fd, const char *param_values, int flags) */
SYSCALL_EXIT(finit_module, NR_FINIT_MODULE)
{
  return submit_init_module(sc,
                            extract__file(sc->task, syscall__arg(sc, 0)),
                            syscall__arg(sc, 1),
                            syscall__arg(sc, 2));
}
