#ifndef EVENT_DEFINITIONS
#define EVENT_DEFINITIONS

/*
 * events.h -- the binary contract with userspace.
 *
 * A record consists of the header, the task context and the parameters. The
 * bytes are decoded straight off the wire, so the order, size and padding of
 * the fields are load-bearing. Mirror every change of the header and the task
 * context in internal/ebpf/event.go. The parameters are described by the
 * schemas in pkg/event/params/metainfo_linux.go, which list them in the order
 * the programs store them.
 *
 * Integers are stored in their natural width, without any padding. The other
 * parameters come in two forms:
 *   string: bytes terminated by NUL. An absent string is a lone NUL.
 *   blob:   u16 length followed by that many bytes.
 */

#include <definitions/syscalls.h>
#include <definitions/vmlinux.h>

#define PATH_BUF_LEN 4096 /* longest path, including NUL. Power of two */
#define ARGS_LEN 8192     /* bytes captured from the argument area */
#define ENVS_LEN 8192     /* bytes captured from the environment area */
#define FSTYPE_LEN 128    /* longest type of a file system, including NUL */
#define DEVICE_LEN 256    /* longest name of a mounted device, including NUL */
#define COMM_LEN 16

/*
 * An event is named after a syscall and takes its number. Syscalls that serve
 * the same purpose share the event. For example, creat and openat2 end up as
 * openat, and the header tells which of them it was. The numbers of records
 * that don't stand for a syscall are far above the ones of all ABIs.
 */
enum event_type
{
  EVT_MMAP             = NR_MMAP,
  EVT_MPROTECT         = NR_MPROTECT,
  EVT_MUNMAP           = NR_MUNMAP,
  EVT_PIPE             = NR_PIPE,
  EVT_DUP              = NR_DUP,
  EVT_CONNECT          = NR_CONNECT,
  EVT_ACCEPT           = NR_ACCEPT,
  EVT_BIND             = NR_BIND,
  EVT_CLONE            = NR_CLONE,
  EVT_EXECVE           = NR_EXECVE,
  EVT_EXIT_THREAD      = NR_EXIT, /* its process lives on */
  EVT_KILL             = NR_KILL,
  EVT_CHDIR            = NR_CHDIR,
  EVT_RENAME           = NR_RENAME,
  EVT_MKDIR            = NR_MKDIR,
  EVT_RMDIR            = NR_RMDIR,
  EVT_UNLINK           = NR_UNLINK,
  EVT_SYMLINK          = NR_SYMLINK,
  EVT_CHMOD            = NR_CHMOD,
  EVT_CHOWN            = NR_CHOWN,
  EVT_PTRACE           = NR_PTRACE,
  EVT_SETUID           = NR_SETUID,
  EVT_SETGID           = NR_SETGID,
  EVT_SETSID           = NR_SETSID,
  EVT_CAPSET           = NR_CAPSET,
  EVT_PRCTL            = NR_PRCTL,
  EVT_CHROOT           = NR_CHROOT,
  EVT_MOUNT            = NR_MOUNT,
  EVT_INIT_MODULE      = NR_INIT_MODULE,
  EVT_DELETE_MODULE    = NR_DELETE_MODULE,
  EVT_EXIT             = NR_EXIT_GROUP,
  EVT_KEYCTL           = NR_KEYCTL,
  EVT_OPENAT           = NR_OPENAT,
  EVT_PROCESS_VM_READ  = NR_PROCESS_VM_READV,
  EVT_PROCESS_VM_WRITE = NR_PROCESS_VM_WRITEV,
  EVT_SECCOMP          = NR_SECCOMP,
  EVT_MEMFD_CREATE     = NR_MEMFD_CREATE,
  EVT_BPF              = NR_BPF,

  EVT_DNS = 1024, /* DNS lookup, no matter which syscalls it takes */

  EVT_TASK_PROCESS = 2048, /* task iterator: running process */
  EVT_TASK_THREAD  = 2049, /* task iterator: thread of a process */
} __attribute__((packed));

_Static_assert(sizeof(enum event_type) == sizeof(u16), "event_type size");

/* Exceeds the numbers of all events, apart from the ones of the iterator. */
#define MAX_EVENT_TYPE 1025

enum event_flags
{
  /* a parameter hit its size limit */
  EVT_FLAG_TRUNCATED = 1 << 0,
  /* the memory of a parameter wasn't readable */
  EVT_FLAG_UNREADABLE = 1 << 1,
  /* the caller spelled a path, so it may contain dots or symbolic links */
  EVT_FLAG_USER_PATH = 1 << 2,
  /* the record ends with the callstack */
  EVT_FLAG_CALLSTACK = 1 << 3,
  /* the second frame was found by searching the stack, so it may be wrong */
  EVT_FLAG_CALLER_GUESSED = 1 << 4,
};

/* First bytes of every record. */
struct event_hdr
{
  u64 ts;   /* bpf_ktime_get_boot_ns(), same clock as start_boottime */
  s64 ret;  /* return value of the syscall, or the wait status for exits */
  u32 pid;  /* thread group id, what userspace calls the pid */
  u32 tid;  /* thread id */
  u32 ppid; /* thread group id of the parent, or of the creator on fork */
  u16 len;  /* total size: header, task context and parameters */
  u16 task_info; /* offset of the task info, or zero if there is none */
  enum event_type type;
  u16 syscall; /* the syscall that was made, or zero if there was none */
  u16 cpu;     /* the CPU that produced the record */
  u16 flags;   /* enum event_flags */
};

_Static_assert(sizeof(struct event_hdr) == 40, "event_hdr size");

/* The task the event is about. */
struct task_ctx
{
  /*
   * Start time of the group leader. Together with the pid, it identifies the
   * process even if the pid gets reused.
   */
  u64 start_boottime;
  /*
   * How many programs the process has executed, counting the ones its
   * ancestors executed before they forked. It only ever grows within a
   * process, so it tells which program the event belongs to.
   */
  u64 exec_id;
  u64 cap_effective;
  u32 uid;
  u32 gid;
  u32 euid;
  u32 egid;
  u32 suid;
  u32 sgid;
  u32 pgid; /* process group */
  u32 sid;  /* session */
  char comm[COMM_LEN];
};

_Static_assert(sizeof(struct task_ctx) == 72, "task_ctx size");

/* What the task info tells about the executable. */
enum exe_flags
{
  /* the user who runs the program is able to alter the file */
  EXE_FLAG_WRITABLE = 1 << 0,
  /* the file was created by memfd_create, so it only exists in memory */
  EXE_FLAG_MEMFD = 1 << 1,
};

/*
 * The callstack is read from the end of the record:
 *   { struct stack_region, string path }...  the memory the frames are in
 *   u64 addresses[frames]                    the innermost first, zero is none
 *   u16 frames
 *   u16 offset of the first region in the record
 */
#define CALLSTACK_FRAMES 64 /* power of two */
#define CALLSTACK_REGIONS 12
/* Including NUL. Longer ones lose the front and begin with dots. */
#define CALLSTACK_PATH_LEN 192

/* The lowest three bits are the access rights, see VM_ACCESS_FLAGS. */
enum region_flags
{
  REGION_EXEC = 1 << 2,
  /* there is no file, or one that nobody can open. Or no memory at all */
  REGION_ANON    = 1 << 3,
  REGION_DELETED = 1 << 4,
  /* set up by the kernel, such as the vDSO */
  REGION_SPECIAL = 1 << 5,
};

/* Mirror every change in internal/ebpf/event.go. */
struct stack_region
{
  u64 start;
  u64 end;
  u64 offset; /* of the start in the file */
  u64 ino;
  u64 ctime; /* tells apart the files that had the same inode in turn */
  u32 dev;
  u32 flags; /* enum region_flags */
};

_Static_assert(sizeof(struct stack_region) == 48, "stack_region size");

#endif /* EVENT_DEFINITIONS */
