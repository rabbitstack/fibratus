#ifndef TASK_H
#define TASK_H

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/path.h>

/*
 * task.h -- extract kernel process descriptor information, and append it to a
 * record.
 *
 * The task must be a BTF pointer, which programs get from the tracepoint or
 * iterator context, or from bpf_get_current_task_btf(). Fields are then read
 * directly, without paying for a helper call.
 */

/*
 * Kernel threads and io_uring workers never run user code. They are left out
 * of the process state and none of their lifecycle events are reported.
 */
static __always_inline bool is_kernel_task(struct task_struct *task)
{
  return task->flags & (PF_KTHREAD | PF_IO_WORKER);
}

/*
 * A pid in a nested namespace has a number for every level, down to the
 * initial namespace at level zero. The pid must not be a BTF pointer, because
 * the verifier would refuse to add the offset to it.
 */
static __always_inline const struct upid *extract__upid(const struct pid *pid,
                                                        u32 level)
{
  return (const void *)pid + bpf_core_field_offset(struct pid, numbers)
         + (u64)level * bpf_core_type_size(struct upid);
}

/*
 * The pid by which the current task knows the other one, which has to be
 * visible in the namespace of the current task.
 */
static __always_inline u32 extract__local_pid(struct task_struct *task)
{
  struct task_struct *current = bpf_get_current_task_btf();
  const struct pid *pid       = BPF_CORE_READ(task, thread_pid);
  const struct upid *upid     = extract__upid(pid, current->thread_pid->level);

  return BPF_CORE_READ(upid, nr);
}

/*
 * The pids of a namespace are the leaves of a tree of xarray nodes, each of
 * which covers six bits of the number. The address of a node is tagged, the
 * one of a pid is not. Numbers have 22 bits at most.
 */
#define XA_TAG_MASK 3
#define XA_NODE_TAG 2
#define PID_TREE_HEIGHT 4

/* Finds the pid by the number it has in the namespace of the task. */
static __always_inline const struct pid *find_pid(struct task_struct *task,
                                                  u32 nr)
{
  const struct pid *pid   = BPF_CORE_READ(task, thread_pid);
  const struct upid *upid = extract__upid(pid, task->thread_pid->level);
  u64 entry               = (u64)BPF_CORE_READ(upid, ns, idr.idr_rt.xa_head);
  int i;

  for (i = 0; i < PID_TREE_HEIGHT && (entry & XA_TAG_MASK) == XA_NODE_TAG; i++)
  {
    const struct xa_node *node = (const void *)(entry - XA_NODE_TAG);
    const void *slots          = &node->slots;
    const u32 shift            = BPF_CORE_READ(node, shift) & 31;
    const u64 offset           = (u64)(nr >> shift) * sizeof(entry);

    if (offset >= bpf_core_field_size(node->slots))
      return NULL; /* the number is larger than all in the tree */
    bpf_probe_read_kernel(&entry, sizeof(entry), slots + offset);
    nr &= (1U << shift) - 1;
  }
  return entry & XA_TAG_MASK ? NULL : (const void *)entry;
}

/*
 * The process that the argument of a syscall refers to, by its pid in the
 * initial namespace. The task may have passed the number of any thread. A
 * negative number stands for a process group, zero for the group of the task,
 * and -1 for all processes. The number is returned as it is if nobody has it.
 */
static __always_inline s32 extract__target_pid(struct task_struct *task,
                                               s32 nr)
{
  const struct hlist_node *link;
  const struct task_struct *target;
  const struct upid *upid;
  const struct pid *pid;

  if (!nr || nr == -1)
    return nr;
  pid = find_pid(task, nr < 0 ? -(u32)nr : nr);
  if (!pid)
    return nr;

  if (nr < 0)
  {
    upid = extract__upid(pid, 0);
    return -BPF_CORE_READ(upid, nr);
  }
  link = BPF_CORE_READ(pid, tasks[PIDTYPE_PID].first);
  if (!link)
    return nr; /* only its process group is left */
  target = container_of(link, struct task_struct, pid_links[PIDTYPE_PID]);
  return BPF_CORE_READ(target, tgid);
}

/*
 * Turns a set of capabilities into a bitmask. Kernel 6.3 replaced the two
 * integers it was made of by a single one, but the bytes are still the same.
 */
static __always_inline u64 extract__caps(const void *set)
{
  u64 caps = 0;

  bpf_probe_read_kernel(&caps, sizeof(caps), set);
  return caps;
}

/* The executable the kernel mapped, regardless of what argv[0] says. */
static __always_inline struct file *extract__exe_file(struct task_struct *task)
{
  struct mm_struct *mm = task->mm;

  return mm ? BPF_CORE_READ(mm, exe_file) : NULL;
}

/*
 * The user who has logged in, no matter who the task has become since. The
 * kernel only keeps track if it supports auditing.
 */
static __always_inline u32 extract__loginuid(struct task_struct *task)
{
  if (!bpf_core_field_exists(task->loginuid))
    return INVALID_UID;
  return task->loginuid.val;
}

/* == parameters ========================================================= */

/*
 * Appends the name of the terminal that controls the session. The kernel takes
 * it away from the process when somebody hangs up.
 */
static __always_inline void arena__store_tty_param(struct arena *arena,
                                                   struct task_struct *task)
{
  struct tty_struct *tty = BPF_CORE_READ(task, signal, tty);

  if (tty)
    arena__store_kernel_strn_param(arena, tty->name, sizeof(tty->name));
  else
    arena__store_empty_param(arena);
}

/*
 * Appends the task info, which tells what the process is running. Fork, exec
 * and the task iterator share the layout, which pkg/ps/mapper_linux.go
 * mirrors. Exec events use its first two fields as their parameters.
 *
 * The address space is read from `owner`. It differs from the task on fork,
 * where the memory of the parent is still the current one. Set `remote` if the
 * owner is not the current task. `parent` is the process that the ppid in the
 * header refers to.
 */
static __always_inline void
arena__store_task_info(struct arena *arena, struct task_struct *task,
                       struct task_struct *owner, struct task_struct *parent,
                       const bool with_envs, const bool remote)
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

  arena->task_info = arena->pos;

  /* === Info 1: exe ====================================================== */
  arena__store_file_param(arena, extract__exe_file(owner));

  /* === Info 2: args ===================================================== */
  arena__store_user_range_param(arena,
                                owner,
                                args[0],
                                args[1],
                                ARGS_LEN,
                                remote);

  /* === Info 3: cwd ====================================================== */
  arena__store_cwd_param(arena, task);

  /* === Info 4: cap_effective ============================================ */
  arena__store_u64_param(arena, extract__caps(&task->cred->cap_effective));

  /* === Info 5: parent_start_boottime ==================================== */
  arena__store_u64_param(arena, extract__start_boottime(parent));

  /* === Info 6: tty ====================================================== */
  arena__store_tty_param(arena, task);

  /* === Info 7: loginuid ================================================= */
  arena__store_u32_param(arena, extract__loginuid(task));

  /* === Info 8: envs ===================================================== */
  arena__store_user_range_param(arena,
                                owner,
                                envs[0],
                                envs[1],
                                ENVS_LEN,
                                remote);
}

#endif /* TASK_H */
