/*
 * path.bpf.c -- the paths that the kernel resolved
 *
 * See helpers/pending.h for the purpose of the hooks. They are the entry
 * points of the security framework, so they exist regardless of the security
 * modules in use.
 */

#include <helpers/common.h>
#include <helpers/pending.h>

SEC("fentry/security_path_unlink")
int BPF_PROG(security_path_unlink, const struct path *dir,
             struct dentry *dentry)
{
  u32 nr = pending__syscall();

  if (nr == NR_UNLINK || nr == NR_UNLINKAT)
    pending__keep_path(PENDING_PATH, dir->mnt, dentry);
  return 0;
}

SEC("fentry/security_path_rename")
int BPF_PROG(security_path_rename, const struct path *old_dir,
             struct dentry *old_dentry, const struct path *new_dir,
             struct dentry *new_dentry)
{
  u32 nr = pending__syscall();

  if (nr != NR_RENAME && nr != NR_RENAMEAT && nr != NR_RENAMEAT2)
    return 0;
  pending__keep_path(PENDING_PATH, old_dir->mnt, old_dentry);
  pending__keep_path(PENDING_NEW_PATH, new_dir->mnt, new_dentry);
  return 0;
}
