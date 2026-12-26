/*
 * mount.bpf.c -- what the kernel is asked to mount
 *
 * See helpers/pending.h for the purpose of the hooks.
 */

#include <helpers/common.h>
#include <helpers/mount.h>
#include <helpers/pending.h>
#include <helpers/preempt.h>

SEC("fentry/security_sb_mount")
int BPF_PROG(security_sb_mount, const char *source, const struct path *target,
             const char *type, unsigned long flags)
{
  preempt__guard();
  struct pending_mount m = { .flags = flags };
  u32 key                = bpf_get_current_pid_tgid();

  if (pending__syscall() != NR_MOUNT)
    return 0;

  switch (mount__op(flags))
  {
  case MOUNT_NEW:
    pending__keep_str(PENDING_MOUNT_SOURCE, source);
    pending__keep_str(PENDING_MOUNT_TYPE, type);
    break;
  case MOUNT_REUSE:
    /* the kernel has yet to look it up */
    m.source = (u64)source;
    break;
  default:
    break;
  }
  pending__keep_path(PENDING_MOUNT_TARGET, target->mnt, target->dentry);
  bpf_map_update_elem(&pending_mounts, &key, &m, BPF_ANY);
  return 0;
}

/* Runs when the kernel has looked up a path that it was given by name. */
SEC("fexit/kern_path")
int BPF_PROG(kern_path, const char *name, unsigned int flags,
             struct path *path, int ret)
{
  preempt__guard();
  u32 key                 = bpf_get_current_pid_tgid();
  struct pending_mount *m = bpf_map_lookup_elem(&pending_mounts, &key);

  if (m && !ret && m->source == (u64)name)
    pending__keep_path(PENDING_MOUNT_SOURCE, path->mnt, path->dentry);
  return 0;
}

/*
 * The newer interface makes a mount that is not part of the tree yet, refers
 * to it by a descriptor and then moves it in place.
 */
SEC("fentry/security_move_mount")
int BPF_PROG(security_move_mount, const struct path *from,
             const struct path *to)
{
  preempt__guard();
  struct vfsmount *mnt   = from->mnt, *original;
  struct dentry *root    = from->dentry;
  struct mount *mount    = mount__of(mnt);
  struct pending_mount m = {};
  u32 key                = bpf_get_current_pid_tgid();

  if (pending__syscall() != NR_MOVE_MOUNT)
    return 0;

  m.flags  = mount__flags(mnt);
  original = mount__original(mnt);
  if (BPF_CORE_READ(mount, mnt_parent) != mount)
  {
    m.flags |= MS_MOVE;
    pending__keep_path(PENDING_MOUNT_SOURCE, mnt, root);
  }
  else if (original || root != BPF_CORE_READ(mnt, mnt_sb, s_root))
  {
    /*
     * Only a part of the file system is mounted, or it is mounted somewhere
     * else. If that place is unknown, the path is relative to the file system.
     */
    m.flags |= MS_BIND;
    pending__keep_path(PENDING_MOUNT_SOURCE, original, root);
  }
  else
  {
    pending__keep_str(PENDING_MOUNT_SOURCE, BPF_CORE_READ(mount, mnt_devname));
    pending__keep_str(PENDING_MOUNT_TYPE,
                      BPF_CORE_READ(mnt, mnt_sb, s_type, name));
  }
  pending__keep_path(PENDING_MOUNT_TARGET, to->mnt, to->dentry);
  bpf_map_update_elem(&pending_mounts, &key, &m, BPF_ANY);
  return 0;
}
