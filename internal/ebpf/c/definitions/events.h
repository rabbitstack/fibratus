#ifndef EVENT_DEFINITIONS
#define EVENT_DEFINITIONS

/*
 * Shared event layout. Userspace decodes the bytes straight off the wire, so
 * field order, size and padding are load-bearing. Mirror every change in
 * internal/ebpf/event.go and pkg/event/param_decoder_linux.go.
 *
 * Every event consists of the header, the task context and the parameters.
 * Events with a size known at compile time are written directly into the ring
 * buffer reservation. Events that carry strings are staged in the arena.
 *
 * Variable-size parameters come in two forms:
 *   string: bytes terminated by NUL. An absent string is a lone NUL.
 *   blob:   u32 length followed by that many bytes.
 */

#include <definitions/vmlinux.h>

#define PATH_BUF_LEN 4096 /* longest path, including NUL. Power of two */
#define ARGS_LEN 8192     /* bytes captured from the argument area */
#define ENVS_LEN 8192     /* bytes captured from the environment area */
#define COMM_LEN 16

/*
 * Event type identifier. It indexes the tail call table and tells userspace
 * how to decode the parameters. For syscalls it is the native x86-64 syscall
 * number. The remaining types start above the range of syscall numbers.
 */
typedef u32 event_type;

#define MAX_SYSCALL 512

enum custom_event_type
{
  EVT_PROC_EXIT = MAX_SYSCALL, /* the last thread of a process exited */
  EVT_THREAD_EXIT,             /* a thread exited, its process lives on */
  EVT_FORK,                    /* a process or a thread was created */
  EVT_EXEC,                    /* a process runs a new image */
  EVT_TASK_PROC,               /* task iterator: running process */
  EVT_TASK_THREAD,             /* task iterator: thread of a process */
  EVT_MAX
};

enum event_flags
{
  EVT_FLAG_NONE      = 0,
  EVT_FLAG_TRUNCATED = 1 << 0, /* a parameter hit its size limit */
  EVT_FLAG_UNREADABLE
  = 1 << 1 /* memory holding a parameter was not readable */
};

/* First bytes of every event, regardless of its type. */
struct event_hdr
{
  u64 ts;    /* bpf_ktime_get_boot_ns(), same clock as start_boottime */
  s64 ret;   /* syscall return value, or the wait status for exits */
  u32 pid;   /* thread group id, what userspace calls the pid */
  u32 tid;   /* thread id */
  u32 type;  /* event_type */
  u32 cpu;   /* the CPU that produced the event */
  u32 flags; /* enum event_flags */
  u32 len;   /* total size: header, task context and parameters */
};

_Static_assert(sizeof(struct event_hdr) == 40, "event_hdr size");

/* Identity and lineage of the task the event is about. */
struct task_ctx
{
  u64 cgroup_id;
  u64 start_boottime; /* of the group leader. With the pid it identifies the
                       * process across pid reuse */
  u32 ppid;           /* tgid of the current parent */
  u32 uid;
  u32 gid;
  u32 euid;
  u32 egid;
  char comm[COMM_LEN];
  u32 loginuid; /* audit login uid, (u32)-1 if unset */
};

_Static_assert(sizeof(struct task_ctx) == 56, "task_ctx size");
_Static_assert(__builtin_offsetof(struct task_ctx, comm) == 36,
               "task_ctx.comm offset");

/* == parameters of the fixed-size events =============================== */

struct kill_event
{
  s32 pid; /* pid_t. The sign selects the scope of the signal */
  s32 sig;
};

struct ptrace_event
{
  s64 request;
  s32 target_pid;
  u32 _pad;
  u64 addr;
  u64 data;
};

struct prctl_event
{
  s32 option;
  u32 _pad;
  u64 arg2;
  u64 arg3;
  u64 arg4;
  u64 arg5;
};

struct process_vm_event
{
  s32 pid;
  u32 _pad;
  u64 addr; /* first remote iovec */
  u64 length;
  u64 flags;
};

#endif /* EVENT_DEFINITIONS */
