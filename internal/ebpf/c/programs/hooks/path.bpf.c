/*
 * path.bpf.c -- the paths that the kernel resolved
 *
 * See helpers/pending.h for the purpose of the hooks. They are the entry
 * points of the security framework, so they exist regardless of the security
 * modules in use.
 */

#include <helpers/common.h>
#include <helpers/pending.h>
#include <helpers/preempt.h>

SEC("fentry/security_path_mkdir")
int BPF_PROG(security_path_mkdir, const struct path *dir,
             struct dentry *dentry)
{
  preempt__guard();
  u32 nr = pending__syscall();

  if (nr == NR_MKDIR || nr == NR_MKDIRAT)
    pending__keep_path(PENDING_PATH, dir->mnt, dentry);
  return 0;
}

SEC("fentry/security_path_rmdir")
int BPF_PROG(security_path_rmdir, const struct path *dir,
             struct dentry *dentry)
{
  preempt__guard();
  u32 nr = pending__syscall();

  if (nr == NR_RMDIR || nr == NR_UNLINKAT)
    pending__keep_path(PENDING_PATH, dir->mnt, dentry);
  return 0;
}

SEC("fentry/security_path_unlink")
int BPF_PROG(security_path_unlink, const struct path *dir,
             struct dentry *dentry)
{
  preempt__guard();
  u32 nr = pending__syscall();

  if (nr == NR_UNLINK || nr == NR_UNLINKAT)
    pending__keep_path(PENDING_PATH, dir->mnt, dentry);
  return 0;
}

SEC("fentry/security_path_chmod")
int BPF_PROG(security_path_chmod, const struct path *path)
{
  preempt__guard();
  u32 nr = pending__syscall();

  if (nr == NR_CHMOD || nr == NR_FCHMOD || nr == NR_FCHMODAT
      || nr == NR_FCHMODAT2)
    pending__keep_path(PENDING_PATH, path->mnt, path->dentry);
  return 0;
}

SEC("fentry/security_path_rename")
int BPF_PROG(security_path_rename, const struct path *old_dir,
             struct dentry *old_dentry, const struct path *new_dir,
             struct dentry *new_dentry)
{
  preempt__guard();
  u32 nr = pending__syscall();

  if (nr != NR_RENAME && nr != NR_RENAMEAT && nr != NR_RENAMEAT2)
    return 0;
  pending__keep_path(PENDING_PATH, old_dir->mnt, old_dentry);
  pending__keep_path(PENDING_NEW_PATH, new_dir->mnt, new_dentry);
  return 0;
}

SEC("fentry/security_path_symlink")
int BPF_PROG(security_path_symlink, const struct path *dir,
             struct dentry *dentry, const char *target)
{
  preempt__guard();
  u32 nr = pending__syscall();

  if (nr != NR_SYMLINK && nr != NR_SYMLINKAT)
    return 0;
  pending__keep_path(PENDING_PATH, dir->mnt, dentry);
  pending__keep_str(PENDING_LINK_TARGET, target);
  return 0;
}
