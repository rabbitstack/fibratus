/*
 * mapping.bpf.c -- executable files that processes map into their memory
 *
 * See helpers/mapping.h for what the records are about. The mappings that the
 * kernel makes for a new program are left to sched_process_exec, because the
 * process still runs the former one at that time.
 */

#include <helpers/common.h>
#include <helpers/mapping.h>
#include <helpers/mmap.h>
#include <helpers/preempt.h>
#include <helpers/syscall.h>
#include <helpers/task.h>
#include <maps/maps.h>

/*
 * Runs when a file has been mapped. It also reports the parts that a mapping
 * was split into, and the result of a merger with its neighbors.
 */
SEC("fentry/uprobe_mmap")
int BPF_PROG(uprobe_mmap, struct vm_area_struct *vma)
{
  preempt__guard();
  struct task_struct *task = bpf_get_current_task_btf();
  struct mapping mapping;

  if (!is_executable_file(vma) || vma->vm_mm != task->mm
      || BPF_CORE_READ_BITFIELD(task, in_execve))
    return 0;
  mapping__read(&mapping, vma);
  mapping__submit(task, &mapping);
  return 0;
}

/*
 * Whether the syscall removes the mapping that starts at the address. Others
 * only drop the content, which is read again on demand. Some file systems do
 * that to all mappings of a file as soon as it is mapped once more.
 */
static __always_inline bool removes_mapping(struct task_struct *task,
                                            u64 start)
{
  struct pt_regs *regs    = (struct pt_regs *)bpf_task_pt_regs(task);
  const struct syscall sc = { .regs = regs, .ia32 = in_ia32_syscall(task) };
  struct mmap_args args;

  switch (syscall__native_nr(task, regs))
  {
  case NR_MUNMAP:
  case NR_MREMAP:
  case NR_SHMAT:
  case NR_SHMDT:
    return true;
  case NR_MMAP:
    mmap__read_args(&sc, &args);
    return args.flags & MAP_FIXED && start - args.addr < args.len;
  }
  return false;
}

/*
 * Runs for every part of a file that is about to vanish from the memory. That
 * isn't necessarily the end of it. The kernel also unmaps a file before it
 * splits the mapping, in which case it maps the parts afterwards.
 */
SEC("fentry/uprobe_munmap")
int BPF_PROG(uprobe_munmap, struct vm_area_struct *vma, unsigned long start,
             unsigned long end)
{
  preempt__guard();
  struct task_struct *task = bpf_get_current_task_btf();

  /* processes that exit or execute a program let go of their memory first */
  if (!is_executable_file(vma) || vma->vm_mm != task->mm
      || is_kernel_task(task))
    return 0;
  if (removes_mapping(task, start))
    mapping__submit_removal(task, start, end);
  return 0;
}

/*
 * Runs when the protection of a mapping has changed. It does so for the new
 * ones too, but only mprotect leaves the former protection behind.
 */
SEC("fentry/perf_event_mmap")
int BPF_PROG(perf_event_mmap, struct vm_area_struct *vma)
{
  preempt__guard();
  struct task_struct *task = bpf_get_current_task_btf();
  u32 key                  = bpf_get_current_pid_tgid();
  const struct pending_region *region;
  struct mapping mapping;

  region = bpf_map_lookup_elem(&pending_regions, &key);
  if (!region || !vma->vm_file)
    return 0;
  if (is_executable_file(vma))
  {
    mapping__read(&mapping, vma);
    mapping__submit(task, &mapping);
  }
  else if (region->protect & VM_EXEC)
    mapping__submit_removal(task, vma->vm_start, vma->vm_end);
  return 0;
}
