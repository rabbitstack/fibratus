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
 * as soon as the kernel has copied it. The security hooks see the file that
 * the kernel has found, but they are called before the outcome is known.
 *
 * The hooks don't run if the syscall fails early, and not every kernel has
 * them. The programs then fall back on the arguments.
 */

/* Positions of the strings. */
#define PENDING_PATH 0
#define PENDING_NEW_PATH 1

static __always_inline u64 pending__key(u32 index)
{
  return (u64)index << 32 | (u32)bpf_get_current_pid_tgid();
}

/* == hook side ========================================================== */

/*
 * The syscall that led to the hook, or zero if no program is going to pick up
 * what the hook leaves behind.
 */
static __always_inline u32 pending__syscall(void)
{
  struct task_struct *task = bpf_get_current_task_btf();

  if (is_kernel_task(task) || is_sensor(task))
    return 0;
  return syscall__native_nr(task, (struct pt_regs *)bpf_task_pt_regs(task));
}

static __always_inline void pending__keep_path(u32 index, struct vfsmount *mnt,
                                               struct dentry *dentry)
{
  struct arena *arena = arena__acquire();
  u64 key             = pending__key(index);
  u32 start;

  if (!arena)
    return;
  start = path__resolve(arena, dentry, mnt);
  if (!(arena->flags & EVT_FLAG_TRUNCATED))
    bpf_map_update_elem(&pending_strs, &key, &arena->path[start], BPF_ANY);
  arena__put(arena);
}

/* == exit side ========================================================== */

/* Appends the string kept by the hook. Returns false if there is none. */
static __always_inline bool arena__store_pending_param(struct arena *arena,
                                                       u32 index)
{
  u32 pos               = arena__pos(arena);
  u64 key               = pending__key(index);
  struct pending_str *p = bpf_map_lookup_elem(&pending_strs, &key);

  if (!p)
    return false;
  arena__commit_str(arena,
                    pos,
                    bpf_probe_read_kernel_str(&arena->data[pos],
                                              PATH_BUF_LEN,
                                              p->str),
                    PATH_BUF_LEN + 1);
  return true;
}

/*
 * Discards what is left of the syscall. It has to happen every time a syscall
 * with a hook returns, or else the next one could pick it up.
 */
static __always_inline void pending__clear_path(u32 index)
{
  u64 key = pending__key(index);

  bpf_map_delete_elem(&pending_strs, &key);
}

#endif /* PENDING_H */
