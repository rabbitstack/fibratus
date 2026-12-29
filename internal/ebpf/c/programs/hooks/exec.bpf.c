/*
 * exec.bpf.c -- the callstack of the program that executes another one
 *
 * See helpers/pending.h for the purpose of the hooks.
 */

#include <helpers/callstack.h>
#include <helpers/common.h>
#include <helpers/pending.h>
#include <helpers/preempt.h>

/* Runs once per execution, while the memory of the caller is still there. */
SEC("fentry/security_bprm_creds_for_exec")
int BPF_PROG(security_bprm_creds_for_exec, struct linux_binprm *bprm)
{
  preempt__guard();
  u64 key = bpf_get_current_task();
  struct pending_callstack *p;
  struct arena *arena;

  if (!maps__wants_callstack(EVT_EXECVE) || !pending__syscall())
    return 0;
  arena = arena__acquire();
  if (!arena)
  {
    stats__callstack_failed();
    return 0;
  }
  arena->pos = offsetof(struct pending_callstack, data);
  callstack__walk(arena);
  callstack__store(arena);
  p        = (struct pending_callstack *)arena->data;
  p->len   = arena->pos - offsetof(struct pending_callstack, data);
  p->flags = arena->flags;
  if (bpf_map_update_elem(&pending_callstacks, &key, p, BPF_ANY))
    stats__callstack_failed();
  arena__put(arena);
  return 0;
}
