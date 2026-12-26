#ifndef MOUNT_H
#define MOUNT_H

#include <helpers/common.h>
#include <helpers/path.h>

/*
 * mount.h -- tell what is being mounted.
 */

/* == flags ============================================================== */

#define MS_RDONLY 1
#define MS_NOSUID 2
#define MS_NODEV 4
#define MS_NOEXEC 8
#define MS_REMOUNT 32
#define MS_NOSYMFOLLOW 256
#define MS_NOATIME 1024
#define MS_NODIRATIME 2048
#define MS_BIND 4096
#define MS_MOVE 8192
#define MS_UNBINDABLE (1 << 17)
#define MS_PRIVATE (1 << 18)
#define MS_SLAVE (1 << 19)
#define MS_SHARED (1 << 20)

/* Old programs set the upper half to a magic number, which has no meaning. */
#define MS_MGC_VAL 0xC0ED0000
#define MS_MGC_MSK 0xffff0000

#define MOVE_MOUNT_F_EMPTY_PATH 0x00000004
#define MOVE_MOUNT_T_EMPTY_PATH 0x00000040
#define MOVE_MOUNT_SET_GROUP 0x00000100

static __always_inline u64 mount__strip_magic(u64 flags)
{
  return (flags & MS_MGC_MSK) == MS_MGC_VAL ? flags & ~(u64)MS_MGC_MSK : flags;
}

/* What mount does with its arguments. */
enum mount_op
{
  MOUNT_NEW,    /* mounts a file system. The source is the name of a device,
                   or anything else the file system understands */
  MOUNT_REUSE,  /* binds or moves the directory given by the source */
  MOUNT_CHANGE, /* alters the mount at the target. The source is ignored */
};

/* The kernel looks at the flags in the same order. */
static __always_inline enum mount_op mount__op(u64 flags)
{
  if (flags & MS_REMOUNT)
    return MOUNT_CHANGE;
  if (flags & MS_BIND)
    return MOUNT_REUSE;
  if (flags & (MS_SHARED | MS_PRIVATE | MS_SLAVE | MS_UNBINDABLE))
    return MOUNT_CHANGE;
  return flags & MS_MOVE ? MOUNT_REUSE : MOUNT_NEW;
}

/* == mounts ============================================================= */

/*
 * The arguments of mount that would lead to the given mount. MS_RELATIME is
 * left out, since it is what every mount gets by default.
 */
static __always_inline u64 mount__flags(struct vfsmount *mnt)
{
  int f     = BPF_CORE_READ(mnt, mnt_flags);
  u64 flags = 0;

  if (f & MNT_READONLY)
    flags |= MS_RDONLY;
  if (f & MNT_NOSUID)
    flags |= MS_NOSUID;
  if (f & MNT_NODEV)
    flags |= MS_NODEV;
  if (f & MNT_NOEXEC)
    flags |= MS_NOEXEC;
  if (f & MNT_NOSYMFOLLOW)
    flags |= MS_NOSYMFOLLOW;
  if (f & MNT_NOATIME)
    flags |= MS_NOATIME;
  if (f & MNT_NODIRATIME)
    flags |= MS_NODIRATIME;
  return flags;
}

/*
 * The mount that the given one was cloned from, or NULL. A clone becomes a
 * peer of the original and is put right behind it. Private mounts don't have
 * peers, so there is no way to tell in that case.
 */
static __always_inline struct vfsmount *mount__original(struct vfsmount *mnt)
{
  void *m                = mount__of(mnt);
  const u32 off          = bpf_core_field_offset(struct mount, mnt_share);
  struct list_head *peer = BPF_CORE_READ((struct mount *)m, mnt_share.prev);

  if (!peer || (void *)peer == m + off)
    return NULL;
  return (void *)peer - off + bpf_core_field_offset(struct mount, mnt);
}

#endif /* MOUNT_H */
