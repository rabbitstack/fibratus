#ifndef SYSCALL_H
#define SYSCALL_H

#include <definitions/syscalls.h>
#include <helpers/common.h>
#include <helpers/preempt.h>

/*
 * syscall.h -- the syscall that the current task is executing.
 */

/* == numbers ============================================================ */

/* Numbers in the i386 table that the programs have to tell apart. */
#define NR_IA32_MMAP 90
#define NR_IA32_SOCKETCALL 102
#define NR_IA32_MMAP2 192

/* What the first argument of socketcall stands for. */
#define SOCKETCALL_BIND 2
#define SOCKETCALL_CONNECT 3
#define SOCKETCALL_ACCEPT 5
#define SOCKETCALL_ACCEPT4 18

/*
 * The x86-64 counterparts of the instrumented 32-bit syscalls, indexed by the
 * number in the i386 table.
 */
static const u16 ia32_syscalls[] = {
  [1]             = NR_EXIT,
  [2]             = NR_FORK,
  [5]             = NR_OPEN,
  [8]             = NR_CREAT,
  [10]            = NR_UNLINK,
  [11]            = NR_EXECVE,
  [12]            = NR_CHDIR,
  [15]            = NR_CHMOD,
  [16]            = NR_LCHOWN,
  [21]            = NR_MOUNT,
  [23]            = NR_SETUID,
  [26]            = NR_PTRACE,
  [37]            = NR_KILL,
  [38]            = NR_RENAME,
  [39]            = NR_MKDIR,
  [40]            = NR_RMDIR,
  [41]            = NR_DUP,
  [42]            = NR_PIPE,
  [46]            = NR_SETGID,
  [55]            = NR_FCNTL,
  [61]            = NR_CHROOT,
  [63]            = NR_DUP2,
  [66]            = NR_SETSID,
  [70]            = NR_SETREUID,
  [71]            = NR_SETREGID,
  [83]            = NR_SYMLINK,
  [NR_IA32_MMAP]  = NR_MMAP,
  [91]            = NR_MUNMAP,
  [94]            = NR_FCHMOD,
  [95]            = NR_FCHOWN,
  [120]           = NR_CLONE,
  [125]           = NR_MPROTECT,
  [128]           = NR_INIT_MODULE,
  [129]           = NR_DELETE_MODULE,
  [133]           = NR_FCHDIR,
  [163]           = NR_MREMAP,
  [164]           = NR_SETRESUID,
  [170]           = NR_SETRESGID,
  [172]           = NR_PRCTL,
  [182]           = NR_CHOWN,
  [185]           = NR_CAPSET,
  [190]           = NR_VFORK,
  [NR_IA32_MMAP2] = NR_MMAP,
  [198]           = NR_LCHOWN,    /* lchown32 */
  [203]           = NR_SETREUID,  /* setreuid32 */
  [204]           = NR_SETREGID,  /* setregid32 */
  [207]           = NR_FCHOWN,    /* fchown32 */
  [208]           = NR_SETRESUID, /* setresuid32 */
  [210]           = NR_SETRESGID, /* setresgid32 */
  [212]           = NR_CHOWN,     /* chown32 */
  [213]           = NR_SETUID,    /* setuid32 */
  [214]           = NR_SETGID,    /* setgid32 */
  [217]           = NR_PIVOT_ROOT,
  [221]           = NR_FCNTL, /* fcntl64 */
  [238]           = NR_TKILL,
  [252]           = NR_EXIT_GROUP,
  [270]           = NR_TGKILL,
  [288]           = NR_KEYCTL,
  [295]           = NR_OPENAT,
  [296]           = NR_MKDIRAT,
  [298]           = NR_FCHOWNAT,
  [301]           = NR_UNLINKAT,
  [302]           = NR_RENAMEAT,
  [304]           = NR_SYMLINKAT,
  [306]           = NR_FCHMODAT,
  [330]           = NR_DUP3,
  [331]           = NR_PIPE2,
  [346]           = NR_SETNS,
  [347]           = NR_PROCESS_VM_READV,
  [348]           = NR_PROCESS_VM_WRITEV,
  [350]           = NR_FINIT_MODULE,
  [353]           = NR_RENAMEAT2,
  [354]           = NR_SECCOMP,
  [356]           = NR_MEMFD_CREATE,
  [357]           = NR_BPF,
  [358]           = NR_EXECVEAT,
  [361]           = NR_BIND,
  [362]           = NR_CONNECT,
  [364]           = NR_ACCEPT4,
  [380]           = NR_PKEY_MPROTECT,
  [429]           = NR_MOVE_MOUNT,
  [435]           = NR_CLONE3,
  [437]           = NR_OPENAT2,
  [452]           = NR_FCHMODAT2,
};

/*
 * Whether the task made the syscall through the 32-bit entry points. Programs
 * of any kind can do so, and get to use other numbers and registers.
 */
static __always_inline bool in_ia32_syscall(struct task_struct *task)
{
  return task->thread_info.status & TS_COMPAT;
}

/*
 * The number of the syscall in the x86-64 table. It is zero, which stands for
 * read, for the 32-bit syscalls that are not instrumented.
 */
static __always_inline u32 syscall__native_nr(struct task_struct *task,
                                              const struct pt_regs *regs)
{
  u32 nr = regs->orig_ax;

  if (in_ia32_syscall(task))
  {
    if (nr == NR_IA32_SOCKETCALL)
      switch ((u32)regs->bx)
      {
      case SOCKETCALL_BIND:
        return NR_BIND;
      case SOCKETCALL_CONNECT:
        return NR_CONNECT;
      case SOCKETCALL_ACCEPT:
        return NR_ACCEPT;
      case SOCKETCALL_ACCEPT4:
        return NR_ACCEPT4;
      default:
        return 0;
      }
    return nr < ARRAY_SIZE(ia32_syscalls) ? ia32_syscalls[nr] : 0;
  }

  if (nr & X32_SYSCALL_BIT)
  {
    /*
     * The x32 ABI shares the numbers and the registers with x86-64, except for
     * the syscalls that deal with structures full of pointers.
     */
    nr &= ~X32_SYSCALL_BIT;
    switch (nr)
    {
    case 520:
      return NR_EXECVE;
    case 521:
      return NR_PTRACE;
    case 539:
      return NR_PROCESS_VM_READV;
    case 540:
      return NR_PROCESS_VM_WRITEV;
    case 545:
      return NR_EXECVEAT;
    }
  }
  return nr;
}

/* == arguments ========================================================== */

struct syscall
{
  struct task_struct *task;
  struct pt_regs *regs;
  s64 ret;
  u16 nr;     /* in the x86-64 table */
  bool ia32;  /* entered through the 32-bit entry points */
  bool ptr32; /* the pointers inside of structures are 32 bits wide */
};

/*
 * Defines the program that the dispatcher runs when the syscall returns. The
 * body gets the syscall in `sc`. The section only determines the type of the
 * program, as it is never attached.
 */
#define SYSCALL_EXIT(name, number)                                            \
  static __always_inline int __exit_##name(const struct syscall *sc);         \
  SEC("tp_btf/sys_exit")                                                      \
  int BPF_PROG(sys_##name, struct pt_regs *regs, long ret)                    \
  {                                                                           \
    preempt__guard();                                                         \
    struct task_struct *task = bpf_get_current_task_btf();                    \
    const bool ia32          = in_ia32_syscall(task);                         \
    const struct syscall sc  = {                                              \
      .task  = task,                                                          \
      .regs  = regs,                                                          \
      .ret   = ret,                                                           \
      .nr    = number,                                                        \
      .ia32  = ia32,                                                          \
      .ptr32 = ia32 || regs->orig_ax & X32_SYSCALL_BIT,                       \
    };                                                                        \
    return __exit_##name(&sc);                                                \
  }                                                                           \
  static __always_inline int __exit_##name(const struct syscall *sc)

/* The argument with the given index, counted from zero. */
static __always_inline u64 syscall__arg(const struct syscall *sc, int index)
{
  const struct pt_regs *regs = sc->regs;

  if (sc->ia32)
    switch (index)
    {
    case 0:
      return (u32)regs->bx;
    case 1:
      return (u32)regs->cx;
    case 2:
      return (u32)regs->dx;
    case 3:
      return (u32)regs->si;
    case 4:
      return (u32)regs->di;
    default:
      return (u32)regs->bp;
    }

  switch (index)
  {
  case 0:
    return regs->di;
  case 1:
    return regs->si;
  case 2:
    return regs->dx;
  case 3:
    /* not rcx as in the function call ABI, because syscall clobbers it */
    return regs->r10;
  case 4:
    return regs->r8;
  default:
    return regs->r9;
  }
}

/* The element of a vector of pointers in user memory, or zero. */
static __always_inline u64 read_user_ptr(u64 vector, u32 index,
                                         const bool ptr32)
{
  u64 ptr = 0;

  if (ptr32)
    bpf_probe_read_user(&ptr,
                        sizeof(u32),
                        (const void *)(vector + (u64)index * sizeof(u32)));
  else
    bpf_probe_read_user(&ptr,
                        sizeof(u64),
                        (const void *)(vector + (u64)index * sizeof(u64)));
  return ptr;
}

#endif /* SYSCALL_H */
