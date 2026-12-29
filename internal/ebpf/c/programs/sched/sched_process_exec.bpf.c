/*
 * sched_process_exec.bpf.c -- successful execution of a program
 *
 * The syscall exit is of little use here. The kernel resets the registers for
 * the new program, and even rewrites the number of the syscall if a 64-bit
 * process runs a 32-bit program. The tracepoint fires before the new program
 * gets to run, so there was no chance to alter the arguments. It also covers
 * the programs started by the kernel itself.
 */

#include <helpers/arena.h>
#include <helpers/callstack.h>
#include <helpers/common.h>
#include <helpers/preempt.h>
#include <helpers/syscall.h>
#include <helpers/task.h>
#include <maps/maps.h>

SEC("tp_btf/sched_process_exec")
int BPF_PROG(sched_process_exec, struct task_struct *p, pid_t old_pid,
             struct linux_binprm *bprm)
{
  preempt__guard();
  struct task_struct *task = bpf_get_current_task_btf();
  struct pt_regs *regs     = (struct pt_regs *)bpf_task_pt_regs(task);
  struct arena *arena;
  u32 nr;

  maps__unfilter(task->tgid);

  arena = arena__get(EVT_EXECVE);
  if (!arena)
    goto out;

  /* === Parameter 1: exe, parameter 2: cmdline ============================ */
  arena__store_task_info(arena, task, task, task->real_parent, true, false);

  arena__store_pending_callstack(arena);

  /* read last, or the verifier examines all of the above once per number */
  nr = syscall__native_nr(task, regs);
  if (nr != NR_EXECVEAT)
    nr = NR_EXECVE;
  arena__submit_event(arena, task, EVT_EXECVE, nr, 0);
out:
  callstack__clear_pending();
  return 0;
}
