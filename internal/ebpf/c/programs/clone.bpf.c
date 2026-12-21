/*
 * clone.bpf.c -- creation of processes and threads
 *
 * New tasks are captured from the scheduler tracepoint. It fires exactly once,
 * in the parent and before the child is able to run. The syscall exits of
 * parent and child would arrive in arbitrary order, and in the case of vfork
 * the parent only returns once the child is gone. The tracepoint also sees the
 * children of 32-bit processes.
 *
 * Parameters: u64 clone flags, u32 syscall number, followed by the image of
 * the process. Threads and failures carry no image.
 */

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/image.h>
#include <helpers/ringbuf.h>
#include <helpers/syscall.h>

struct clone_params
{
  u64 flags;
  u32 syscall_id;
} __attribute__((packed));

static __always_inline u64 read_clone3_flags(unsigned long uargs)
{
  struct clone_args args = {};

  /* the first version of the structure is 64 bytes long */
  bpf_probe_read_user(&args, 64, (const void *)uargs);
  /* clone(2) passes the signal in the lowest byte */
  return args.flags | (args.exit_signal & 0xff);
}

/* Recovers the flags from the registers saved on syscall entry. */
static __always_inline void read_clone_params(struct clone_params *p,
                                              struct task_struct *task,
                                              struct pt_regs *regs)
{
  bool compat = in_compat_syscall(task);
  u32 nr      = extract__syscall_id(regs) & ~X32_SYSCALL_BIT;
  u64 arg0    = extract__syscall_argument(regs, 0);

  if (compat)
  {
    arg0 = (u32)BPF_CORE_READ(regs, bx);
    if (nr == NR_IA32_CLONE)
      nr = NR_CLONE;
    else if (nr == NR_IA32_FORK)
      nr = NR_FORK;
    else if (nr == NR_IA32_VFORK)
      nr = NR_VFORK;
    else if (nr != NR_CLONE3)
      nr = 0;
  }

  p->flags      = 0;
  p->syscall_id = nr;
  switch (nr)
  {
  case NR_CLONE:
    p->flags = arg0;
    break;
  case NR_CLONE3:
    p->flags = read_clone3_flags(arg0);
    break;
  case NR_VFORK:
    p->flags = CLONE_VFORK | CLONE_VM;
    break;
  case NR_FORK:
    break;
  default:
    /* created by the kernel, not by a syscall */
    p->syscall_id = 0;
  }
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(sched_process_fork, struct task_struct *parent,
             struct task_struct *child)
{
  struct task_struct *task = bpf_get_current_task_btf();
  struct clone_params p;
  struct arena *arena;

  if (is_kernel_task(child))
    return 0;

  arena = arena__get_and_store(child, EVT_FORK, child->tgid);
  if (!arena)
    return 0;

  read_clone_params(&p, task, (struct pt_regs *)bpf_task_pt_regs(task));
  arena__store_u64_param(arena, p.flags);
  arena__store_u32_param(arena, p.syscall_id);
  if (child->pid == child->tgid)
    arena__store_image_param(arena, child, task, false, false);

  arena__submit_event(arena);
  return 0;
}

BTF_TRACEPOINT_SYS_EXIT(sys_clone, struct pt_regs *regs, long ret)
{
  struct task_struct *task = bpf_get_current_task_btf();
  struct clone_params *evt, p;

  if (ret >= 0)
    return 0;

  read_clone_params(&p, task, regs);
  evt = ringbuf__reserve_and_store(task, SYSCALL_ID, ret, sizeof(*evt));
  if (!evt)
    return 0;

  __builtin_memcpy(evt, &p, sizeof(p));

  ringbuf__submit_event(evt);
  return 0;
}
