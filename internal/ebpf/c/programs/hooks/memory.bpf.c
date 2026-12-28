/*
 * memory.bpf.c -- the memory whose protection is changed
 *
 * See helpers/pending.h for the purpose of the hook.
 */

#include <helpers/common.h>
#include <helpers/pending.h>
#include <helpers/preempt.h>

/*
 * Runs for every mapping that is affected, before anything is changed. All of
 * them count, or else a harmless page in front could hide the others.
 */
SEC("fentry/security_file_mprotect")
int BPF_PROG(security_file_mprotect, struct vm_area_struct *vma)
{
  preempt__guard();
  struct pending_region region = {
    .file    = (u64)vma->vm_file,
    .protect = vma->vm_flags & VM_ACCESS_FLAGS,
  };
  u32 key = bpf_get_current_pid_tgid();
  u32 nr  = pending__syscall();
  struct pending_region *kept;

  if (nr != NR_MPROTECT && nr != NR_PKEY_MPROTECT)
    return 0;

  kept = bpf_map_lookup_elem(&pending_regions, &key);
  if (!kept)
  {
    bpf_map_update_elem(&pending_regions, &key, &region, BPF_ANY);
    return 0;
  }
  kept->protect |= region.protect;
  if (!kept->file)
    kept->file = region.file;
  return 0;
}
