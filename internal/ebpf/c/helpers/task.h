#ifndef TASK_H
#define TASK_H

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/cred.h>
#include <helpers/inode.h>
#include <helpers/path.h>
#include <helpers/stream.h>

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

/* The file system that the root directory of the task is on. */
static __always_inline const struct dentry *
extract__root(const struct task_struct *task)
{
  return BPF_CORE_READ(task, fs, root.mnt, mnt_root);
}

/*
 * The number of the PID namespace if the task runs in a container, or zero.
 * The users of a container are not the ones of the host, although they share
 * the identifiers. A service that merely can't see the other processes doesn't
 * count, because it runs on the file system of the host. Neither does a task
 * in a user namespace, whose users the kernel knows by who they are outside.
 */
static __always_inline u32 extract__container(struct task_struct *task)
{
  const struct pid *pid          = BPF_CORE_READ(task, thread_pid);
  const u32 level                = task->thread_pid->level;
  const struct upid *outside     = extract__upid(pid, 0);
  const struct upid *inside      = extract__upid(pid, level);
  const struct task_struct *init = BPF_CORE_READ(outside, ns, child_reaper);

  if (!level || task->cred->user_ns->level
      || extract__root(task) == extract__root(init))
    return 0;
  return BPF_CORE_READ(inside, ns, ns.inum);
}

/* What the task info tells about the executable apart from its path. */
struct exe
{
  u64 ino;
  s64 ctime;
  s64 mtime;
  u32 dev;
  u32 flags; /* enum exe_flags */
  /* the file system, such as fuse with the subtype sshfs, and what has been
   * mounted, such as /dev/sda1 */
  const char *fstype;
  const char *subtype;
  const char *device;
};

static __always_inline void exe__read(struct exe *exe, struct file *file,
                                      const struct cred *cred)
{
  struct inode *inode    = BPF_CORE_READ(file, f_inode);
  struct super_block *sb = BPF_CORE_READ(inode, i_sb);
  struct mount *mount    = mount__of(BPF_CORE_READ(file, f_path.mnt));

  exe->ino     = BPF_CORE_READ(inode, i_ino);
  exe->dev     = BPF_CORE_READ(sb, s_dev);
  exe->ctime   = extract__ctime(inode);
  exe->mtime   = extract__mtime(inode);
  exe->fstype  = BPF_CORE_READ(sb, s_type, name);
  exe->subtype = BPF_CORE_READ(sb, s_subtype);
  exe->device  = BPF_CORE_READ(mount, mnt_devname);
  if (cred__can_write(cred, file))
    exe->flags |= EXE_FLAG_WRITABLE;
  if (memfd__name(file))
    exe->flags |= EXE_FLAG_MEMFD;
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
 * header refers to. The fields that a child takes over from its parent are
 * empty unless `with_inherited` is set.
 */
static __always_inline void
arena__store_task_info(struct arena *arena, struct task_struct *task,
                       struct task_struct *owner, struct task_struct *parent,
                       const bool with_inherited, const bool remote)
{
  struct mm_struct *mm  = owner->mm;
  struct file *exe_file = extract__exe_file(owner);
  struct exe exe        = {};
  u64 args[2]           = {};
  u64 envs[2]           = {};
  s32 fd;

  if (mm)
  {
    args[0] = mm->arg_start;
    args[1] = mm->arg_end;
    if (with_inherited)
    {
      envs[0] = mm->env_start;
      envs[1] = mm->env_end;
    }
  }
  if (with_inherited && exe_file)
    exe__read(&exe, exe_file, task->cred);

  arena->task_info = arena->pos;

  /* === Info 1: exe ====================================================== */
  arena__store_file_param(arena, exe_file);

  /* === Info 2: args ===================================================== */
  arena__store_user_range_param(arena,
                                owner,
                                args[0],
                                args[1],
                                ARGS_LEN,
                                remote);

  /* === Info 3: cwd ====================================================== */
  arena__store_cwd_param(arena, task);

  /* === Info 4: parent_start_boottime ==================================== */
  arena__store_u64_param(arena, extract__start_boottime(parent));

  /* === Info 5: tty ====================================================== */
  arena__store_tty_param(arena, task);

  /* === Info 6: loginuid ================================================= */
  arena__store_u32_param(arena, extract__loginuid(task));

  /* === Info 7: envs ===================================================== */
  arena__store_user_range_param(arena,
                                owner,
                                envs[0],
                                envs[1],
                                ENVS_LEN,
                                remote);

  /* === Info 8: exe_ino ================================================== */
  arena__store_u64_param(arena, exe.ino);

  /* === Info 9: exe_dev ================================================== */
  arena__store_u32_param(arena, exe.dev);

  /* === Info 10: exe_ctime =============================================== */
  arena__store_u64_param(arena, exe.ctime);

  /* === Info 11: exe_mtime =============================================== */
  arena__store_u64_param(arena, exe.mtime);

  /* === Info 12: exe_fstype ============================================== */
  arena__store_kernel_strn_param(arena, exe.fstype, FSTYPE_LEN);

  /* === Info 13: exe_subtype ============================================= */
  arena__store_kernel_strn_param(arena, exe.subtype, FSTYPE_LEN);

  /* === Info 14: exe_device ============================================== */
  arena__store_kernel_strn_param(arena, exe.device, DEVICE_LEN);

  /* === Info 15: exe_flags =============================================== */
  arena__store_u32_param(arena, exe.flags);

  /* === Info 16: container =============================================== */
  arena__store_u32_param(arena, extract__container(task));

  /* === Infos 17 to 19: stdin, stdout, stderr ============================ */
  for (fd = 0; fd < 3; fd++)
  {
    struct file *file = with_inherited ? extract__file(task, fd) : NULL;

    arena__store_stream_params(arena, file);
  }
}

#endif /* TASK_H */
