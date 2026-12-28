/*
 * mmap.bpf.c -- dump of the executable files in the memory of the processes
 *
 * The records have the same layout as the live events about the mappings. The
 * kernel keeps the memory of the process locked in the meantime, so the
 * program must not sleep.
 *
 * Usually, only the main thread of a process is visited. If it has exited,
 * every other one is, so the same mappings are reported repeatedly.
 */

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/mapping.h>
#include <helpers/preempt.h>
#include <maps/maps.h>

SEC("iter/task_vma")
int iter_task_vma(struct bpf_iter__task_vma *ctx)
{
  preempt__guard();
  struct task_struct *task   = ctx->task;
  struct vm_area_struct *vma = ctx->vma;
  struct mapping mapping;
  struct arena *arena;
  u32 len;

  if (!task || !vma || !is_executable_file(vma))
    return 0;
  arena = arena__acquire();
  if (!arena)
  {
    stats__arena_busy(EVT_MAPPING);
    return 0;
  }

  mapping__read(&mapping, vma);
  arena__store_mapping_params(arena, &mapping);
  len = arena__finalize(arena, task, EVT_MAPPING, 0, 0);
  barrier_var(len);
  if (len <= ARENA_SIZE)
    bpf_seq_write(ctx->meta->seq, arena->data, len);
  arena__put(arena);
  return 0;
}
