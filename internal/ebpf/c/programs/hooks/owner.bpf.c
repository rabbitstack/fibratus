/*
 * owner.bpf.c -- the file whose owner is changed
 *
 * See helpers/pending.h for the purpose of the hook.
 */

#include <helpers/common.h>
#include <helpers/pending.h>
#include <helpers/preempt.h>

/*
 * The caller goes by the identifiers of its user namespace, whereas the file
 * has the ones of the host. All bits are set for the one to be left alone.
 */
SEC("fexit/chown_common")
int BPF_PROG(chown_common, const struct path *path, uid_t uid, gid_t gid,
             int ret)
{
  preempt__guard();
  struct inode *inode        = path->dentry->d_inode;
  struct pending_owner owner = { .uid = uid, .gid = gid };
  u32 key                    = bpf_get_current_pid_tgid();
  u32 nr                     = pending__syscall();

  if (nr != NR_CHOWN && nr != NR_LCHOWN && nr != NR_FCHOWN
      && nr != NR_FCHOWNAT)
    return 0;

  if (!ret && uid != (uid_t)-1)
    owner.uid = inode->i_uid.val;
  if (!ret && gid != (gid_t)-1)
    owner.gid = inode->i_gid.val;
  pending__keep_path(PENDING_PATH, path->mnt, path->dentry);
  bpf_map_update_elem(&pending_owners, &key, &owner, BPF_ANY);
  return 0;
}
