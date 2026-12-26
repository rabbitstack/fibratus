#ifndef IMAGE_H
#define IMAGE_H

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/task.h>

/*
 * Appends the image of a process, which tells what it is running. Fork, exec
 * and the task iterator share the layout, which pkg/ps/mapper_linux.go
 * mirrors. Exec events use its first two fields as their parameters.
 *
 * The address space is read from `owner`. It differs from the task on fork,
 * where the memory of the parent is still the current one. Set `remote` if the
 * owner is not the current task.
 */
static __always_inline void arena__store_image(struct arena *arena,
                                               struct task_struct *task,
                                               struct task_struct *owner,
                                               const bool with_envs,
                                               const bool remote)
{
  struct mm_struct *mm = owner->mm;
  u64 args[2]          = {};
  u64 envs[2]          = {};

  if (mm)
  {
    args[0] = mm->arg_start;
    args[1] = mm->arg_end;
    if (with_envs)
    {
      envs[0] = mm->env_start;
      envs[1] = mm->env_end;
    }
  }

  arena->image = arena->pos;

  /* === Image 1: exe ====================================================== */
  arena__store_file_param(arena, extract__exe_file(owner));

  /* === Image 2: args ===================================================== */
  arena__store_user_range_param(arena,
                                owner,
                                args[0],
                                args[1],
                                ARGS_LEN,
                                remote);

  /* === Image 3: cwd ====================================================== */
  arena__store_cwd_param(arena, task);

  /* === Image 4: cap_effective ============================================ */
  arena__store_u64_param(arena, extract__cap_effective(task));

  /* === Image 5: exec_id ================================================== */
  arena__store_u64_param(arena, extract__exec_id(task));

  /* === Image 6: sensor_pid =============================================== */
  arena__store_u32_param(arena, extract__sensor_pid(task));

  /* === Image 7: envs ===================================================== */
  arena__store_user_range_param(arena,
                                owner,
                                envs[0],
                                envs[1],
                                ENVS_LEN,
                                remote);
}

#endif /* IMAGE_H */
