#ifndef CRED_H
#define CRED_H

#include <helpers/common.h>

/*
 * cred.h -- tell what the credentials of a task permit.
 */

/*
 * Turns a set of capabilities into a bitmask. Kernel 6.3 replaced the two
 * integers it was made of by a single one, but the bytes are still the same.
 * Only what a BTF pointer refers to can be read this way.
 */
static __always_inline u64 extract__caps(const kernel_cap_t *set)
{
  return *(const u64 *)set;
}

/* The steps it takes to find one out of 65536 groups, which is the limit. */
#define GROUP_SEARCH_DEPTH 17

struct group_search
{
  const void *gids;
  u32 gid;
  u32 left;  /* first candidate */
  u32 right; /* behind the last candidate */
  bool found;
};

#define cred__visit_group UNIQUE(cred__visit_group)

/* Halves the number of candidates. Returns 1 to end the search. */
static long cred__visit_group(u32 i, struct group_search *s)
{
  const u32 middle = (s->left + s->right) / 2;
  u32 gid          = 0;

  if (s->left >= s->right)
    return 1;
  bpf_probe_read_kernel(&gid,
                        sizeof(gid),
                        s->gids + (u64)middle * sizeof(gid));
  if (gid == s->gid)
  {
    s->found = true;
    return 1;
  }
  if (gid < s->gid)
    s->left = middle + 1;
  else
    s->right = middle;
  return 0;
}

/* Whether the real user is in the group. The kernel keeps them sorted. */
static __always_inline bool cred__in_group(const struct cred *cred, u32 gid)
{
  const struct group_info *info = BPF_CORE_READ(cred, group_info);
  struct group_search search    = { .gid = gid };

  if (cred->gid.val == gid)
    return true;
  search.gids  = (const void *)info + bpf_core_field_offset(info->gid);
  search.right = BPF_CORE_READ(info, ngroups);
  bpf_loop(GROUP_SEARCH_DEPTH, cred__visit_group, &search, 0);
  return search.found;
}

/*
 * Whether the real user is able to alter the file. The effective one doesn't
 * count, because whoever starts a setuid program can't modify it. Neither do
 * the capabilities that the program was granted. Access control lists and user
 * namespaces are not taken into account.
 */
static __always_inline bool cred__can_write(const struct cred *cred,
                                            struct file *file)
{
  struct inode *inode = BPF_CORE_READ(file, f_inode);
  const u16 mode      = BPF_CORE_READ(inode, i_mode);
  const u32 uid       = cred->uid.val;
  u64 caps;

  if (BPF_CORE_READ(inode, i_sb, s_flags) & SB_RDONLY
      || BPF_CORE_READ(file, f_path.mnt, mnt_flags) & MNT_READONLY
      || BPF_CORE_READ(inode, i_flags) & S_IMMUTABLE)
    return false;

  /* the owner may lack the permission, but is free to change that */
  if (uid == BPF_CORE_READ(inode, i_uid.val))
    return true;
  if (uid == 0)
    caps = extract__caps(&cred->cap_effective);
  else
    caps = extract__caps(&cred->cap_ambient);
  if (caps & (1 << CAP_DAC_OVERRIDE | 1 << CAP_FOWNER))
    return true;

  if (cred__in_group(cred, BPF_CORE_READ(inode, i_gid.val)))
    return mode & S_IWGRP;
  return mode & S_IWOTH;
}

#endif /* CRED_H */
