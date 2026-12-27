#ifndef PENDING_H
#define PENDING_H

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/syscall.h>
#include <helpers/task.h>
#include <maps/maps.h>

/*
 * pending.h -- hand over what the kernel acted on to the program that runs on
 * the exit of the syscall.
 *
 * The arguments of a syscall are a poor description of the file. Any directory
 * in the path may be a symbolic link, and another thread can rewrite the path
 * as soon as the kernel has copied it. The programs in programs/hooks see the
 * file that the kernel has found, but the outcome is not known by then.
 *
 * The hooks don't run if the syscall fails early, and not every kernel has
 * them. The programs then fall back on the arguments.
 */

/* What a string stands for. */
enum pending_str_kind
{
  PENDING_PATH,     /* the file the syscall is about */
  PENDING_NEW_PATH, /* what it is renamed to */
  PENDING_LINK_TARGET,
  PENDING_MOUNT_SOURCE,
  PENDING_MOUNT_TARGET,
  PENDING_MOUNT_TYPE,
  PENDING_MODULE_NAME,
};

static __always_inline u64 pending__key(enum pending_str_kind kind)
{
  return (u64)kind << 32 | (u32)bpf_get_current_pid_tgid();
}

/* == hook side ========================================================== */

/*
 * The syscall that led to the hook, or zero if no program is going to pick up
 * what the hook leaves behind.
 */
static __always_inline u32 pending__syscall(void)
{
  struct task_struct *task = bpf_get_current_task_btf();

  if (is_kernel_task(task) || maps__is_filtered(task->tgid))
    return 0;
  return syscall__native_nr(task, (struct pt_regs *)bpf_task_pt_regs(task));
}

/* Without a mount, the path starts at the root of the file system. */
static __always_inline void pending__keep_path(enum pending_str_kind kind,
                                               struct vfsmount *mnt,
                                               struct dentry *dentry)
{
  struct arena *arena = arena__acquire();
  u64 key             = pending__key(kind);
  u32 start;

  if (!arena)
    return;
  start = path__resolve(arena, dentry, mnt);
  if (!(arena->flags & EVT_FLAG_TRUNCATED))
    bpf_map_update_elem(&pending_strs, &key, &arena->path[start], BPF_ANY);
  arena__put(arena);
}

/* Keeps a string in kernel memory, unless it is absent or too long. */
static __always_inline void pending__keep_str(enum pending_str_kind kind,
                                              const char *str)
{
  struct arena *arena = arena__acquire();
  u64 key             = pending__key(kind);
  long n;

  if (!arena)
    return;
  n = bpf_probe_read_kernel_str(arena->path, PATH_BUF_LEN, str);
  if (n > 0 && n < PATH_BUF_LEN)
    bpf_map_update_elem(&pending_strs, &key, arena->path, BPF_ANY);
  arena__put(arena);
}

/* == exit side ========================================================== */

/* Appends the string kept by the hook. Returns false if there is none. */
static __always_inline bool
arena__store_pending_param(struct arena *arena, enum pending_str_kind kind)
{
  u64 key               = pending__key(kind);
  struct pending_str *p = bpf_map_lookup_elem(&pending_strs, &key);

  if (!p)
    return false;
  arena__store_kernel_str_param(arena, p->str);
  return true;
}

/*
 * Discards what is left of the syscall. It has to happen every time a syscall
 * with a hook returns, or else the next one could pick it up.
 */
static __always_inline void pending__clear_str(enum pending_str_kind kind)
{
  u64 key = pending__key(kind);

  bpf_map_delete_elem(&pending_strs, &key);
}

#endif /* PENDING_H */
