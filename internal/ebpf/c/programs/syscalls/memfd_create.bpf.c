/*
 * memfd_create.bpf.c -- memfd_create syscall
 */

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/syscall.h>
#include <helpers/task.h>
#include <maps/maps.h>

#define MEMFD_PREFIX "memfd:"
#define MEMFD_PREFIX_LEN (sizeof(MEMFD_PREFIX) - 1)

/*
 * The name that the kernel has given to the file, without the prefix that it
 * puts in front. The result is NULL if the file is something else.
 */
static __always_inline const char *memfd__name(struct file *file)
{
  const unsigned char *name = BPF_CORE_READ(file, f_path.dentry, d_name.name);
  char prefix[MEMFD_PREFIX_LEN] = {};

  bpf_probe_read_kernel(prefix, sizeof(prefix), name);
  if (bpf_strncmp(prefix, sizeof(prefix), MEMFD_PREFIX))
    return NULL;
  return (const char *)name + MEMFD_PREFIX_LEN;
}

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

  arena__submit_event(arena, sc->task, EVT_MEMFD_CREATE, sc->nr, sc->ret);
  return 0;
}
