#ifndef PATH_H
#define PATH_H

#include <definitions/events.h>
#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/task.h>

/*
 * path.h -- turn kernel files and descriptors into paths.
 *
 * bpf_d_path() is not callable from our hooks, so the dentry tree is walked by
 * hand. The walk crosses mount points and ends at the root of the mount
 * namespace. It deliberately ignores chroot, so a process can't hide the real
 * location of a file behind one.
 */

/* Components and mount crossings. PATH_BUF_LEN is usually hit first. */
#define PATH_MAX_DEPTH 1024

struct path_walk
{
  struct dentry *dentry;
  struct vfsmount *mnt;
  u32 slot;
  u32 pos; /* first byte of the path assembled so far */
  u32 done;
  u32 _pad;
};

#define path__walk_component UNIQUE(path__walk_component)

/* Prepend one component. Returns 1 to end the walk. */
static long path__walk_component(u32 i, struct path_walk *w)
{
  struct dentry *dentry = w->dentry;
  struct vfsmount *mnt  = w->mnt;
  struct dentry *parent;
  const unsigned char *name;
  struct arena *arena;
  u32 len, pos;

  if (dentry == BPF_CORE_READ(mnt, mnt_root))
  {
    const u64 off       = bpf_core_field_offset(struct mount, mnt);
    struct mount *mount = (void *)mnt - off;
    struct mount *up    = BPF_CORE_READ(mount, mnt_parent);

    if (!up || up == mount)
    {
      w->done = 1;
      return 1;
    }
    w->dentry = BPF_CORE_READ(mount, mnt_mountpoint);
    w->mnt    = (void *)up + off;
    return 0;
  }

  arena = maps__get_arena(w->slot);
  if (!arena)
    return 1;

  parent = BPF_CORE_READ(dentry, d_parent);
  name   = BPF_CORE_READ(dentry, d_name.name);
  len    = BPF_CORE_READ(dentry, d_name.len);
  pos    = w->pos;
  if (len > 255 || pos < len + 1)
    return 1;

  pos -= len;
  barrier_var(pos);
  pos &= PATH_BUF_LEN - 1;
  len &= 255;
  if (len && bpf_probe_read_kernel(&arena->path[pos], len, name))
    return 1;
  pos -= 1;
  barrier_var(pos);
  pos &= PATH_BUF_LEN - 1;
  arena->path[pos] = '/';

  w->pos    = pos;
  w->dentry = parent;
  if (dentry == parent)
  {
    /* pseudo files, such as memfd, hang off no directory */
    w->done = 1;
    return 1;
  }
  return 0;
}

/**
 * @brief Append the absolute path of a kernel struct path. If it is too long,
 * the leading components are lost and the event is flagged as truncated.
 */
static __always_inline void arena__store_path_param(struct arena *arena,
                                                    const struct path *path)
{
  struct path_walk w = { .slot = arena->slot, .pos = PATH_BUF_LEN - 1 };
  u32 pos, start, n;

  w.dentry = BPF_CORE_READ(path, dentry);
  w.mnt    = BPF_CORE_READ(path, mnt);
  if (!w.dentry || !w.mnt)
  {
    arena__store_empty_param(arena);
    return;
  }

  arena->path[PATH_BUF_LEN - 1] = '\0';
  bpf_loop(PATH_MAX_DEPTH, path__walk_component, &w, 0);
  if (!w.done)
    arena__set_flag(arena, EVT_FLAG_TRUNCATED);

  start = w.pos;
  if (start == PATH_BUF_LEN - 1)
  {
    arena->path[PATH_BUF_LEN - 2] = '/';
    start                         = PATH_BUF_LEN - 2;
  }
  barrier_var(start);
  start &= PATH_BUF_LEN - 1;
  n = PATH_BUF_LEN - start;
  barrier_var(n);
  if (n == 0 || n > PATH_BUF_LEN)
    n = 1;

  pos = arena__pos(arena);
  /* the string helper stops at the terminator, so it never reads the slack */
  if (bpf_probe_read_kernel_str(&arena->data[pos], n, &arena->path[start])
      <= 0)
  {
    arena__store_empty_param(arena);
    return;
  }
  arena->pos = pos + n;
}

/**
 * @brief Append the path of an open file, or an empty string for NULL.
 */
static __always_inline void arena__store_file_param(struct arena *arena,
                                                    struct file *file)
{
  if (file)
    arena__store_path_param(arena,
                            __builtin_preserve_access_index(&file->f_path));
  else
    arena__store_empty_param(arena);
}

static __always_inline void arena__store_cwd_param(struct arena *arena,
                                                   struct task_struct *task)
{
  struct fs_struct *fs = task->fs;

  if (fs)
    arena__store_path_param(arena, __builtin_preserve_access_index(&fs->pwd));
  else
    arena__store_empty_param(arena);
}

/**
 * @brief Append two strings: the path as given by the caller and the directory
 * it is relative to. The latter is empty for absolute paths.
 */
static __always_inline void
arena__store_path_at_param(struct arena *arena, struct task_struct *task,
                           s32 dirfd, unsigned long ptr)
{
  u32 pos = arena__pos(arena);

  arena__store_user_str_param(arena, ptr);
  barrier_var(pos);
  pos &= ARENA_SIZE - 1;

  if (arena->data[pos] == '/')
    arena__store_empty_param(arena);
  else if (dirfd == AT_FDCWD)
    arena__store_cwd_param(arena, task);
  else
    arena__store_file_param(arena, extract__file(task, dirfd));
}

#endif /* PATH_H */
