/*
 * execve.bpf.c -- execve / execveat syscall tracepoint
 *
 * By the time sys_exit fires for a *successful* execve, the calling
 * process's address space has already been replaced -- the original
 * syscall's filename/argv pointer arguments no longer point at anything
 * meaningful, so reading them via `regs` the way every other handler in
 * this probe does would mean reading garbage (or faulting on nothing
 * mapped there at all).
 *
 * Instead we read argv straight out of the current task's initial user
 * stack: `task->mm->arg_start .. arg_end` is exactly the byte range the
 * CRT's own argv[] points into on process startup -- NUL-separated
 * strings, in argv order, argv[0] first. This works identically for the
 * failure case too (ret != 0): there the address space was never
 * replaced, so arg_start/arg_end still describe the *caller's* original
 * argv, which is the closest thing to "the filename/args that failed to
 * exec" we can report without keeping any enter-side state around.
 *
 * Variable-size event: the number and length of argv strings isn't
 * known until they're read, so this goes through
 * helpers/interfaces/variable_size_event.h rather than reserving a
 * fixed body up front. argc is written *before* the argv strings
 * (a first, non-storing pass over arg_start..arg_end counts them) so
 * the whole body -- and, appended after it, the optional call stack --
 * can be parsed forward on the decode side, rather than needing argc
 * read from the tail the way a single pass would have produced it.
 *
 * First call site for call-stack enrichment -- see
 * helpers/store/callstack.h for the general mechanism any future event
 * type can opt into the same way.
 */

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/syscall.h>
#include <helpers/task.h>

BTF_TRACEPOINT_SYS_EXIT(sys_execve, struct pt_regs *regs, long ret)
{
  struct task_struct *task = (struct task_struct *)bpf_get_current_task();
  struct arena *arena;

  arena = arena__get_and_store(SYSCALL_ID, ret);
  if (!arena)
    return 0;

  const struct cred *cred = BPF_CORE_READ(task, cred);

  uint64_t cap_effective = extract__cap(&cred->cap_effective);
  arena__store_u64_param(arena, cap_effective);

  unsigned long arg_start = extract__mm_arg_start(task);
  unsigned long arg_end   = extract__mm_arg_end(task);
  arena__store_vec_param(arena, arg_start, arg_end, ARG_LEN, MAX_ARGS, false);

  unsigned long env_start = extract__mm_env_start(task);
  unsigned long env_end   = extract__mm_env_end(task);
  arena__store_vec_param(arena, env_start, env_end, ENV_LEN, MAX_ENVS, true);

  /*================= Submit event  =============================*/

  arena__submit_event(arena);

  return 0;
}
