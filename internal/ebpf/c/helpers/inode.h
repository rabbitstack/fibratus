#ifndef INODE_H
#define INODE_H

#include <helpers/common.h>

/*
 * inode.h -- extract the timestamps of a file.
 */

#define NSEC_PER_SEC 1000000000LL

/* Since kernel 6.13, the top bit tells whether somebody has seen the time. */
#define NSEC_MASK 0x7fffffff

/* What the timestamps were called before kernel 6.11. */
struct inode___former
{
  struct timespec64 i_ctime;
  struct timespec64 __i_ctime; /* since 6.6 */
  struct timespec64 i_mtime;
  struct timespec64 __i_mtime; /* since 6.7 */
} __attribute__((preserve_access_index));

/* Defines extract__<name>, which returns the nanoseconds since the epoch. */
#define DEFINE_EXTRACT_TIME(name)                                             \
  static __always_inline s64 extract__##name(struct inode *inode)             \
  {                                                                           \
    struct inode___former *former = (void *)inode;                            \
    struct timespec64 time        = {};                                       \
                                                                              \
    if (bpf_core_field_exists(former->i_##name))                              \
      time = BPF_CORE_READ(former, i_##name);                                 \
    else if (bpf_core_field_exists(former->__i_##name))                       \
      time = BPF_CORE_READ(former, __i_##name);                               \
    else                                                                      \
    {                                                                         \
      time.tv_sec  = BPF_CORE_READ(inode, i_##name##_sec);                    \
      time.tv_nsec = BPF_CORE_READ(inode, i_##name##_nsec) & NSEC_MASK;       \
    }                                                                         \
    return time.tv_sec * NSEC_PER_SEC + time.tv_nsec;                         \
  }

DEFINE_EXTRACT_TIME(ctime)
DEFINE_EXTRACT_TIME(mtime)

#endif /* INODE_H */
