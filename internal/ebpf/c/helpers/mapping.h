#ifndef MAPPING_H
#define MAPPING_H

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <maps/maps.h>

/*
 * mapping.h -- the executable files in the memory of a process.
 *
 * The process state keeps track of them as long as somebody asks for it. The
 * records tell what a region holds from now on. The programs take a look at
 * the memory itself, since the arguments of the syscalls are not to be
 * trusted. A descriptor may refer to another file by the time the syscall
 * returns, and a region may span several files.
 */

struct mapping
{
  u64 start;
  u64 end;
  u64 flags; /* VM_* */
  struct file *file;
};

static __always_inline bool
is_executable_file(const struct vm_area_struct *vma)
{
  return vma->vm_file && vma->vm_flags & VM_EXEC;
}

static __always_inline void mapping__read(struct mapping *mapping,
                                          const struct vm_area_struct *vma)
{
  mapping->start = vma->vm_start;
  mapping->end   = vma->vm_end;
  mapping->flags = vma->vm_flags;
  mapping->file  = vma->vm_file;
}

/*
 * Appends the parameters that the events share with the records of the mapping
 * iterator. A region that doesn't hold an executable file has no protection.
 */
static __always_inline void
arena__store_mapping_params(struct arena *arena, const struct mapping *mapping)
{
  /* === Parameter 1: file_path ============================================ */
  arena__store_mapped_file_param(arena, mapping->file);

  /* === Parameter 2: base_address ========================================= */
  arena__store_u64_param(arena, mapping->start);

  /* === Parameter 3: region_size ========================================== */
  arena__store_u64_param(arena, mapping->end - mapping->start);

  /* === Parameter 4: protect ============================================== */
  arena__store_u32_param(arena, mapping->flags & VM_ACCESS_FLAGS);

  /* === Parameter 5: mmap_flags =========================================== */
  arena__store_u32_param(arena,
                         mapping->flags & VM_MAYSHARE ? MAP_SHARED
                                                      : MAP_PRIVATE);
}

static __always_inline void mapping__submit(struct task_struct *task,
                                            const struct mapping *mapping)
{
  struct arena *arena = arena__get(EVT_MAPPING);

  if (!arena)
    return;
  arena__store_mapping_params(arena, mapping);
  arena__submit_event(arena, task, EVT_MAPPING, 0, 0);
}

/* Reports that the region doesn't hold an executable file anymore. */
static __always_inline void mapping__submit_removal(struct task_struct *task,
                                                    u64 start, u64 end)
{
  const struct mapping mapping = { .start = start, .end = end };

  mapping__submit(task, &mapping);
}

#define mapping__copy UNIQUE(mapping__copy)

static long mapping__copy(struct task_struct *task, struct vm_area_struct *vma,
                          struct mapping *mapping)
{
  if (is_executable_file(vma))
    mapping__read(mapping, vma);
  return 0;
}

/*
 * Reports the executable file at the address, if there is one. Returns the
 * address behind it.
 */
static __always_inline u64 mapping__submit_at(struct task_struct *task,
                                              u64 addr)
{
  struct mapping mapping = {};
  long err;

  if (maps__get_policy(EVT_MAPPING) == POLICY_DROP)
    return 0;
  err = bpf_find_vma(task, addr, mapping__copy, &mapping, 0);
  if (err == -EBUSY)
    stats__arena_busy(EVT_MAPPING); /* another thread changes the memory */
  if (!err && mapping.file)
    mapping__submit(task, &mapping);
  return mapping.end;
}

#endif /* MAPPING_H */
