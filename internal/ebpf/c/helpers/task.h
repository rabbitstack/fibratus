#ifndef TASK_H
#define TASK_H

#include <helpers/common.h>
#include <maps/maps.h>

/*
 * task.h -- extract kernel process descriptor information.
 *
 * Nothing in this file knows about records. The task must be a BTF pointer,
 * which programs get from the tracepoint or iterator context, or from
 * bpf_get_current_task_btf(). Fields are then read directly, without paying
 * for a helper call.
 */

/* Kernel 6.3 turned kernel_cap_struct from u32[2] into u64. */
struct kernel_cap_struct___old
{
  __u32 cap[2];
};

/*
 * Kernel threads and io_uring workers never run user code. They are left out
 * of the process state and none of their lifecycle events are reported.
 */
static __always_inline bool is_kernel_task(struct task_struct *task)
{
  return task->flags & (PF_KTHREAD | PF_IO_WORKER);
}

/*
 * The start time of the leader, not of the thread. It identifies the process
 * instance.
 */
static __always_inline u64 extract__start_boottime(struct task_struct *task)
{
  return task->group_leader->start_boottime;
}

static __always_inline u32 extract__ppid(struct task_struct *task)
{
  return task->real_parent->tgid;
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

static __always_inline u64 extract__cap_effective(struct task_struct *task)
{
  const struct cred *cred = task->cred;
  const struct kernel_cap_struct___old *old
      = (const void *)&cred->cap_effective;
  u64 v = 0;

  if (bpf_core_field_exists(old->cap))
  {
    /* cap[0] holds the lower 32 bits */
    u32 cap[2] = {};
    bpf_core_read(&cap, sizeof(cap), &old->cap);
    return ((u64)cap[1] << 32) | cap[0];
  }

  bpf_probe_read_kernel(&v, sizeof(v), old);
  return v;
}

/* The executable the kernel mapped, regardless of what argv[0] says. */
static __always_inline struct file *extract__exe_file(struct task_struct *task)
{
  struct mm_struct *mm = task->mm;

  return mm ? BPF_CORE_READ(mm, exe_file) : NULL;
}

/* The open file behind the descriptor, or NULL. */
static __always_inline struct file *extract__file(struct task_struct *task,
                                                  s32 fd)
{
  struct fdtable *fdt = BPF_CORE_READ(task, files, fdt);
  struct file **fds;
  struct file *file = NULL;

  if (fd < 0 || !fdt || (u32)fd >= BPF_CORE_READ(fdt, max_fds))
    return NULL;
  fds = BPF_CORE_READ(fdt, fd);
  bpf_probe_read_kernel(&file, sizeof(file), &fds[(u32)fd]);
  return file;
}

/* The socket behind the file, or NULL if it isn't one. */
static __always_inline struct sock *extract__sock(struct file *file)
{
  struct socket *sock;

  if (!file || (BPF_CORE_READ(file, f_inode, i_mode) & S_IFMT) != S_IFSOCK)
    return NULL;
  sock = (struct socket *)BPF_CORE_READ(file, private_data);
  /* guards against files that are not backed by a socket structure */
  if (!sock || BPF_CORE_READ(sock, file) != file)
    return NULL;
  return BPF_CORE_READ(sock, sk);
}

#endif /* TASK_H */
