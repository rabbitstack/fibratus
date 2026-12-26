#ifndef PREEMPT_H
#define PREEMPT_H

#include <helpers/common.h>

/*
 * preempt.h -- keep a program from being preempted.
 *
 * The kernel skips a program if the CPU is already in the middle of it. That
 * is meant to prevent recursion, but it also hits the tasks that run while
 * another one is preempted inside of the program. Whatever they do goes
 * unnoticed, which an attacker can provoke with a thread of the lowest
 * priority.
 *
 * Tracepoints disabled preemption around the programs until 7.0. The hooks on
 * functions never did. Kernels since 6.15 let the programs do it on their own.
 * Userspace removes the calls on older ones, see ExcludedKfuncs in manager.go.
 */

static __always_inline bool preempt__disable(void)
{
  bpf_preempt_disable();
  return true;
}

/*
 * Enabling preemption switches to a waiting task on the spot, while the
 * program still counts as active. That doesn't happen as long as interrupts
 * are disabled, so the switch is put off until the program is over.
 */
static __always_inline void preempt__enable(const bool *disabled)
{
  unsigned long flags;

  bpf_local_irq_save(&flags);
  bpf_preempt_enable();
  bpf_local_irq_restore(&flags);
}

/*
 * Disables preemption until the program returns. This is the first statement
 * of every program attached to a hook, unless it sleeps or jumps to another
 * one. Programs of control groups are never skipped. They only need it while
 * they hold an arena, so that a waiting task doesn't keep it from others.
 */
#define preempt__guard()                                                      \
  const bool __guard __attribute__((cleanup(preempt__enable), unused))        \
  = preempt__disable()

#endif /* PREEMPT_H */
