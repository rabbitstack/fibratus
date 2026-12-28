#ifndef PATH_H
#define PATH_H

#include <definitions/events.h>
#include <helpers/arena.h>
#include <helpers/common.h>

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

/* Longest name of a file outside of the directory tree. */
#define PSEUDO_NAME_LEN 128

struct path_walk
{
  struct dentry *dentry;
  struct dentry *root; /* where the walk leaves the mount */
  struct mount *mount;
  u32 slot;
  u32 pos;    /* first byte of the path assembled so far */
  u32 done;   /* the walk has reached the top */
  u32 pseudo; /* the file hangs off no directory */
};

/* The open file behind the descriptor, or NULL. */
static __always_inline struct file *extract__file(struct task_struct *task,
                                                  s32 fd)
{
  struct fdtable *fdt = BPF_CORE_READ(task, files, fdt);
  struct file **fds;
  struct file *file = NULL;

  if (fd < 0 || !fdt || (u32)fd >= BPF_CORE_READ(fdt, max_fds))
    return NULL;
  fds = BPF_CORE_READ(fdt, fd);
  bpf_probe_read_kernel(&file, sizeof(file), &fds[(u32)fd]);
  return file;
}

#define MEMFD_PREFIX "memfd:"
#define MEMFD_PREFIX_LEN (sizeof(MEMFD_PREFIX) - 1)

/*
 * The name that was passed to memfd_create, which the kernel has put a prefix
 * in front of. The result is NULL if the file is something else.
 */
static __always_inline const char *memfd__name(struct file *file)
{
  struct dentry *dentry         = BPF_CORE_READ(file, f_path.dentry);
  const unsigned char *name     = BPF_CORE_READ(dentry, d_name.name);
  char prefix[MEMFD_PREFIX_LEN] = {};

  /* a file in a directory may go by any name */
  if (dentry != BPF_CORE_READ(dentry, d_parent))
    return NULL;
  bpf_probe_read_kernel(prefix, sizeof(prefix), name);
  if (bpf_strncmp(prefix, sizeof(prefix), MEMFD_PREFIX))
    return NULL;
  return (const char *)name + MEMFD_PREFIX_LEN;
}

/* The mount that embeds the structure most of the kernel refers to. */
static __always_inline struct mount *mount__of(struct vfsmount *mnt)
{
  return (void *)mnt - bpf_core_field_offset(struct mount, mnt);
}

#define path__walk_component UNIQUE(path__walk_component)

/* Prepends one component. Returns 1 to end the walk. */
static long path__walk_component(u32 i, struct path_walk *w)
{
  struct dentry *dentry = w->dentry;
  struct dentry *parent;
  struct qstr name = {};
  struct arena *arena;
  u32 len, pos;

  if (dentry == w->root)
  {
    struct mount *mount = w->mount;
    struct mount *up    = BPF_CORE_READ(mount, mnt_parent);

    if (!up || up == mount)
    {
      w->done = 1;
      return 1;
    }
    w->dentry = BPF_CORE_READ(mount, mnt_mountpoint);
    w->root   = BPF_CORE_READ(up, mnt.mnt_root);
    w->mount  = up;
    return 0;
  }

  arena = maps__get_arena(w->slot);
  if (!arena)
    return 1;

  parent = BPF_CORE_READ(dentry, d_parent);
  if (dentry == parent && i > 0)
  {
    /* the root of the file system contributes nothing but a separator */
    w->done = 1;
    return 1;
  }

  BPF_CORE_READ_INTO(&name, dentry, d_name);
  len = name.len;
  pos = w->pos;
  if (len > 255 || pos < len + 1)
    return 1;

  pos -= len;
  barrier_var(pos);
  pos &= PATH_BUF_LEN - 1;
  len &= 255;
  if (len && bpf_probe_read_kernel(&arena->path[pos], len, name.name))
    return 1;
  pos -= 1;
  barrier_var(pos);
  pos &= PATH_BUF_LEN - 1;
  arena->path[pos] = '/';

  w->pos    = pos;
  w->dentry = parent;
  if (dentry == parent)
  {
    w->done   = 1;
    w->pseudo = 1;
    return 1;
  }
  return 0;
}

/*
 * Pipes, sockets and the like exist outside of the directory tree. They are
 * named after their kind and inode, in the same way as in /proc/<pid>/fd. The
 * name found by the walk stands for the ones that have a name of their own,
 * such as memfd. Returns the offset of the first byte.
 */
static __always_inline u32 path__name_pseudo(struct arena *arena,
                                             struct dentry *dentry, u32 start)
{
  struct inode *inode = BPF_CORE_READ(dentry, d_inode);
  u64 ino             = BPF_CORE_READ(inode, i_ino);
  struct ns_common *ns;
  const char *name;

  switch (BPF_CORE_READ(dentry, d_sb, s_magic))
  {
  case PIPEFS_MAGIC:
    BPF_SNPRINTF((char *)arena->path, PSEUDO_NAME_LEN, "pipe:[%llu]", ino);
    return 0;
  case SOCKFS_MAGIC:
    BPF_SNPRINTF((char *)arena->path, PSEUDO_NAME_LEN, "socket:[%llu]", ino);
    return 0;
  case NSFS_MAGIC:
    ns   = BPF_CORE_READ(inode, i_private);
    name = BPF_CORE_READ(ns, ops, name);
    BPF_SNPRINTF((char *)arena->path, PSEUDO_NAME_LEN, "%s:[%llu]", name, ino);
    return 0;
  case ANON_INODE_FS_MAGIC:
    name = (const char *)BPF_CORE_READ(dentry, d_name.name);
    BPF_SNPRINTF((char *)arena->path, PSEUDO_NAME_LEN, "anon_inode:%s", name);
    return 0;
  default:
    return start;
  }
}

/*
 * Assembles the absolute path of the dentry in arena->path and returns the
 * offset of its first byte. If the path is too long, the leading components
 * are lost and the record is flagged as truncated. Without a mount, the path
 * starts at the root of the file system.
 */
static __always_inline u32 path__resolve(struct arena *arena,
                                         struct dentry *dentry,
                                         struct vfsmount *mnt)
{
  struct path_walk w = {
    .dentry = dentry,
    .root   = mnt ? BPF_CORE_READ(mnt, mnt_root) : NULL,
    .mount  = mount__of(mnt),
    .slot   = arena->slot,
    .pos    = PATH_BUF_LEN - 1 + zero,
  };
  u32 start;

  arena->path[PATH_BUF_LEN - 1] = '\0';
  bpf_loop(PATH_MAX_DEPTH, path__walk_component, &w, 0);
  if (!w.done)
    arena->flags |= EVT_FLAG_TRUNCATED;

  start = w.pos;
  if (w.pseudo)
    start = path__name_pseudo(arena, dentry, start);
  if (start == PATH_BUF_LEN - 1)
  {
    /* no component at all is the root directory */
    start              = PATH_BUF_LEN - 2;
    arena->path[start] = '/';
  }
  barrier_var(start);
  return start & (PATH_BUF_LEN - 1);
}

/* Appends the absolute path of a kernel struct path. */
static __always_inline void arena__store_path_param(struct arena *arena,
                                                    const struct path *path)
{
  struct dentry *dentry = BPF_CORE_READ(path, dentry);
  struct vfsmount *mnt  = BPF_CORE_READ(path, mnt);
  u32 start;

  if (!dentry || !mnt)
  {
    arena__store_empty_param(arena);
    return;
  }

  start = path__resolve(arena, dentry, mnt);
  arena__store_kernel_str_param(arena, &arena->path[start]);
}

/*
 * Appends what an open file refers to, or an empty string for NULL. Userspace
 * doesn't track the descriptors, so they have to be resolved in here.
 */
static __always_inline void arena__store_file_param(struct arena *arena,
                                                    struct file *file)
{
  if (file)
    arena__store_path_param(arena, &file->f_path);
  else
    arena__store_empty_param(arena);
}

/*
 * The path by which a process knows the file it has mapped. Since Linux 6.8,
 * overlayfs maps the file of a layer in place of its own. The path of that one
 * leads nowhere, because the mount of the layer is internal. The kernel keeps
 * the other path for /proc/<pid>/maps.
 */
static __always_inline const struct path *mapped_file__path(struct file *file)
{
  struct backing_file *backing = (struct backing_file *)file;
  struct dentry *dentry        = BPF_CORE_READ(file, f_path.dentry);
  struct mount *mount          = mount__of(BPF_CORE_READ(file, f_path.mnt));

  /*
   * The flag of these files differs between kernels. Shared memory has an
   * internal mount too, but it is not in a directory.
   */
  if (bpf_core_field_exists(backing->user_path)
      && IS_ERR(BPF_CORE_READ(mount, mnt_ns))
      && dentry != BPF_CORE_READ(dentry, d_parent))
    return &backing->user_path;
  return &file->f_path;
}

/* Appends the file behind a mapping, or an empty string for NULL. */
static __always_inline void arena__store_mapped_file_param(struct arena *arena,
                                                           struct file *file)
{
  if (file)
    arena__store_path_param(arena, mapped_file__path(file));
  else
    arena__store_empty_param(arena);
}

static __always_inline void arena__store_cwd_param(struct arena *arena,
                                                   struct task_struct *task)
{
  struct fs_struct *fs = task->fs;

  if (fs)
    arena__store_path_param(arena, &fs->pwd);
  else
    arena__store_empty_param(arena);
}

/*
 * Appends the path as the caller spelled it, prefixed by the directory that
 * the kernel starts at. That is the descriptor or the working directory for a
 * relative path, and the root of the process otherwise. AT_EMPTY_PATH stands
 * for the descriptor itself.
 *
 * The file may be somewhere else, because the symbolic links are not followed.
 * Only use it if the kernel didn't get to resolve the path.
 */
static __always_inline void
arena__store_path_at_param(struct arena *arena, struct task_struct *task,
                           s32 dirfd, u64 ptr, u32 flags)
{
  struct fs_struct *fs = task->fs;
  u32 start            = arena__pos(arena);
  char first           = '\0';
  bool found;
  u32 end;

  if (ptr && bpf_probe_read_user(&first, sizeof(first), (const void *)ptr))
    arena->flags |= EVT_FLAG_UNREADABLE;
  if (!first && !(flags & AT_EMPTY_PATH))
  {
    arena__store_empty_param(arena);
    return;
  }

  if (first == '/' && fs)
    arena__store_path_param(arena, &fs->root);
  else if (dirfd == AT_FDCWD)
    arena__store_cwd_param(arena, task);
  else
    arena__store_file_param(arena, extract__file(task, dirfd));
  if (!first)
    return;

  /* the string takes the place of the terminator */
  arena->flags |= EVT_FLAG_USER_PATH;
  end   = arena->pos - 1;
  found = end != start; /* there is no directory behind a bad descriptor */
  if (end == start + 1)
    end = start; /* the root directory already is a separator */
  barrier_var(end);
  end &= ARENA_SIZE - 1;
  if (first != '/' && found)
  {
    arena->data[end] = '/';
    end++;
  }
  arena->pos = end;
  arena__store_user_str_param(arena, ptr);
}

#endif /* PATH_H */
