#ifndef REGION_H
#define REGION_H

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <maps/maps.h>

/*
 * region.h -- find out what the current task has in memory at an address.
 *
 * The outcome is in arena->region. The verifier allows 512 bytes of stack for
 * all nested calls together, which is not enough for it. The functions aren't
 * inlined, so the verifier forgets how it got through them when they return.
 */

#define ENOENT 2

#define region__describe UNIQUE(region__describe)
#define region__read_vma UNIQUE(region__read_vma)
#define region__descend UNIQUE(region__descend)
#define region__find_unlocked UNIQUE(region__find_unlocked)
#define region__lookup UNIQUE(region__lookup)

/* What the callbacks get. */
struct region_ctx
{
  u32 slot;
};

/* Notes down what kind of memory it is. */
static __noinline int region__describe(struct mapped_region *r,
                                       struct vm_area_struct *vma)
{
  struct file *file     = BPF_CORE_READ(vma, vm_file);
  u32 flags             = BPF_CORE_READ(vma, vm_flags) & VM_ACCESS_FLAGS;
  struct dentry *dentry = NULL;
  struct inode *inode   = NULL;
  const struct path *path;

  __builtin_memset(&r->desc, 0, sizeof(r->desc));
  r->desc.start  = BPF_CORE_READ(vma, vm_start);
  r->desc.end    = BPF_CORE_READ(vma, vm_end);
  r->desc.offset = BPF_CORE_READ(vma, vm_pgoff) << 12;
  if (!BPF_CORE_READ(vma, vm_ops))
    flags |= REGION_ANON;
  else if (!file)
    flags |= REGION_SPECIAL;
  if (file)
  {
    path        = mapped_file__path(file);
    dentry      = BPF_CORE_READ(path, dentry);
    inode       = BPF_CORE_READ(file, f_inode);
    r->mnt      = BPF_CORE_READ(path, mnt);
    r->desc.ino = BPF_CORE_READ(inode, i_ino);
    r->desc.dev = BPF_CORE_READ(inode, i_sb, s_dev);
    /* shared memory hangs off no directory. Only a memfd has a name */
    if (dentry == BPF_CORE_READ(dentry, d_parent))
      flags |= memfd__name(file) ? 0 : REGION_ANON;
    else if (!BPF_CORE_READ(dentry, d_hash.pprev))
      flags |= REGION_DELETED;
  }
  r->desc.flags = flags;
  r->dentry     = dentry;
  r->inode      = inode;
  return 0;
}

/*
 * Runs while the memory map is locked. It only takes notes, because verifiers
 * before 6.6 can take the code of a callback for dead.
 */
static long region__read_vma(struct task_struct *task,
                             struct vm_area_struct *vma, struct region_ctx *c)
{
  struct arena *arena = maps__get_arena(c->slot);

  if (arena)
    region__describe(&arena->region, vma);
  return 0;
}

/* Goes one level down in the maple tree. Returns 1 to end the walk. */
static long region__descend(u32 i, struct region_ctx *c)
{
  struct arena *arena = maps__get_arena(c->slot);
  struct mapped_region *r;
  const void *slots;
  u64 node;
  u32 type;
  u32 n;

  if (!arena)
    return 1;
  r    = &arena->region;
  node = r->entry & ~0xffULL;
  type = (r->entry >> 3) & 0xf;
  __builtin_memset(r->pivots, 0, sizeof(r->pivots));
  if (type == bpf_core_enum_value(enum maple_type, maple_arange_64))
  {
    struct maple_arange_64 *a = (void *)node;

    slots = __builtin_preserve_access_index(&a->slot);
    bpf_probe_read_kernel(r->pivots,
                          9 * sizeof(u64),
                          __builtin_preserve_access_index(&a->pivot));
    r->pivots[9] = -1;
  }
  else if (type == bpf_core_enum_value(enum maple_type, maple_range_64)
           || type == bpf_core_enum_value(enum maple_type, maple_leaf_64))
  {
    struct maple_range_64 *m = (void *)node;

    slots = __builtin_preserve_access_index(&m->slot);
    bpf_probe_read_kernel(r->pivots,
                          15 * sizeof(u64),
                          __builtin_preserve_access_index(&m->pivot));
    r->pivots[15] = -1;
  }
  else
    return 1;
  /* a pivot is the last address of its slot, and zero ends the node */
  for (n = 0; n < 15; n++)
    if (r->pivots[n] >= r->address || (n && !r->pivots[n]))
      break;
  /* the verifier would examine the rest once per slot if it knew the number */
  n += zero;
  if (bpf_probe_read_kernel(&r->entry, sizeof(u64), slots + n * sizeof(u64)))
    return 1;
  if (type != bpf_core_enum_value(enum maple_type, maple_leaf_64))
    return 0;
  r->found = 1;
  return 1;
}

/*
 * Finds the region without the lock of the memory map. The kernel frees
 * neither the nodes of the tree nor the regions while a program runs, but it
 * can reuse them, so the outcome is checked. There is no tree before 6.1.
 */
static __noinline long region__find_unlocked(struct arena *arena, u64 address)
{
  struct region_ctx c     = { .slot = arena->slot };
  struct mm_struct *mm    = bpf_get_current_task_btf()->mm;
  struct mapped_region *r = &arena->region;
  struct vm_area_struct *vma;

  if (!mm || !bpf_core_field_exists(mm->mm_mt))
    return -1;
  r->address = address;
  r->found   = 0;
  r->entry   = (u64)BPF_CORE_READ(mm, mm_mt.ma_root);
  if ((r->entry & 3) != 2)
    return -1;
  bpf_loop(8, region__descend, &c, 0);
  vma = (void *)r->entry;
  if (!r->found || !vma || BPF_CORE_READ(vma, vm_mm) != mm)
    return -1;
  region__describe(r, vma);
  return address - r->desc.start < r->desc.end - r->desc.start ? 0 : -1;
}

/*
 * Describes the memory at the address in arena->region. If there is none, that
 * is a single byte nobody has access to. Returns an error if the kernel can't
 * tell. It only tries to lock the memory map, so threads that keep changing it
 * can provoke that.
 */
static __noinline long region__lookup(struct arena *arena, u64 address)
{
  struct region_ctx c     = { .slot = arena->slot };
  struct mapped_region *r = &arena->region;
  long err                = bpf_find_vma(bpf_get_current_task_btf(),
                                         address,
                                         region__read_vma,
                                         &c,
                                         0);

  if (!err)
    return 0;
  if (err != -ENOENT)
    return region__find_unlocked(arena, address);
  __builtin_memset(&r->desc, 0, sizeof(r->desc));
  r->desc.start = address;
  r->desc.end   = address + 1;
  r->desc.flags = REGION_ANON;
  r->inode      = NULL;
  r->dentry     = NULL;
  return 0;
}

#endif /* REGION_H */
