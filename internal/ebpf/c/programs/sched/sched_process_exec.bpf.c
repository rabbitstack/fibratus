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
#include <helpers/common.h>
#include <helpers/mapping.h>
#include <helpers/preempt.h>
#include <helpers/syscall.h>
#include <helpers/task.h>
#include <maps/maps.h>

/*
 * Reports the program, and possibly the loader it starts with. The function
 * has a stack of its own that way. If it shared the slots of the caller, older
 * verifiers would examine that one several times over.
 */
static __noinline void submit_program_files(struct task_struct *task)
{
  struct pt_regs *regs = (struct pt_regs *)bpf_task_pt_regs(task);
  struct mm_struct *mm = task->mm;
  u64 end;

  if (!mm)
    return;
  end = mapping__submit_at(task, mm->start_code);
  if (end && end < mm->end_code) /* there is another segment with code */
    mapping__submit_at(task, mm->end_code - 1);
  if (regs->ip < mm->start_code || regs->ip >= mm->end_code)
    mapping__submit_at(task, regs->ip);
}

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
    return 0;

  /* === Parameter 1: exe, parameter 2: cmdline ============================ */
  arena__store_task_info(arena, task, task, task->real_parent, true, false);

  /* read last, or the verifier examines all of the above once per number */
  nr = syscall__native_nr(task, regs);
  if (nr != NR_EXECVEAT)
    nr = NR_EXECVE;
  arena__submit_event(arena, task, EVT_EXECVE, nr, 0);

  submit_program_files(task);
  return 0;
}
