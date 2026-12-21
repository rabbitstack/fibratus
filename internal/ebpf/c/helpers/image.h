#ifndef IMAGE_H
#define IMAGE_H

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>
#include <helpers/task.h>

/**
 * @brief Append the description of a process image: the effective
 * capabilities, the executable, the working directory, the arguments and the
 * environment. Fork, exec and the task iterator share this layout.
 *
 * @param task process being described
 * @param owner task whose address space is read. It differs from task on fork,
 * where the memory of the parent is still the current one.
 * @param remote whether owner is not the current task
 */
static __always_inline void arena__store_image_param(struct arena *arena,
                                                     struct task_struct *task,
                                                     struct task_struct *owner,
                                                     const bool with_env,
                                                     const bool remote)
{
  struct mm_struct *mm = owner->mm;
  u64 args[2]          = {};
  u64 envs[2]          = {};

  if (mm)
  {
    args[0] = mm->arg_start;
    args[1] = mm->arg_end;
    if (with_env)
    {
      envs[0] = mm->env_start;
      envs[1] = mm->env_end;
    }
  }

  arena__store_u64_param(arena, extract__cap_effective(task));
  arena__store_file_param(arena, extract__exe_file(owner));
  arena__store_cwd_param(arena, task);
  arena__store_user_range_param(arena,
                                owner,
                                args[0],
                                args[1],
                                ARGS_LEN,
                                remote);
  arena__store_user_range_param(arena,
                                owner,
                                envs[0],
                                envs[1],
                                ENVS_LEN,
                                remote);
}

#endif /* IMAGE_H */
