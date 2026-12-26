/*
 * syscall_exit.bpf.c -- dispatcher of the syscall exits
 *
 * It runs on the exit of every syscall of the system, which makes it the most
 * expensive program by far. Any work belongs in the programs it jumps to.
 */

#include <helpers/common.h>
#include <helpers/syscall.h>
#include <maps/maps.h>

SEC("tp_btf/sys_exit")
int BPF_PROG(sys_exit_dispatch, struct pt_regs *regs, long ret)
{
  struct task_struct *task = bpf_get_current_task_btf();

  if (is_sensor(task))
    return 0;

  /* falls through if nobody is interested in the syscall */
  bpf_tail_call(ctx, &syscall_exit_table, syscall__native_nr(task, regs));
  return 0;
}
