#ifndef EVENT_DEFINITIONS
#define EVENT_DEFINITIONS

/*
 * Shared event layout read by the BPF programs. Userspace reads the
 * ring buffer bytes straight off the wire and casts, so field order,
 * size, and padding here is load-bearing. Every struct is manually
 * padded to an 8-byte boundary for that reason.
 *
 * Event shape is a fixed three-part layout formed of event header,
 * task context followed by a per-type payload concatenated into a
 * single ring buffer reservation. How that reservation gets built
 * differs by event.
 * We distinguish between fixed-size and variable-size events. `open`
 * and `execve` contain runtime-length user strings and they classify
 * as variable-size events. They go through the arena-staged path backed
 * by eBPF map. Other events, such as `ptrace` or `mmap` are entirely
 * fixed-width and reserve their exact compile-time-known size directly
 * and thus can be submitted to the ring buffer.
 */

#include <definitions/vmlinux.h>

/* Bump whenever the layout below changes incompatibly. The Go loader
 * checks this against its own compiled-in constant and refuses to
 * attach on mismatch instead of silently misparsing the ring buffer. */
#define EVENT_ABI_VERSION 1

#define MAX_PATH 256 /* comfortably fits ext4/most fs path limits */
#define COMM_LEN 16

/*
 * Event type identifier. Serves as:
 *   1. the index into the `syscall_exit_tail_table` PROG_ARRAY used to
 * dispatch out of the generic sys_exit trampoline
 *   2. the tag written into event_hdr.type so userspace knows how to
 *      cast the payload that follows. For syscall events, the type is
 *      the native syscall number. Custom event types define its own
 *      taxonomy and can't collide with existing syscall numbers.
 */
typedef u32 event_type;

enum event_flags
{
  EVT_FLAG_NONE          = 0,
  EVT_FLAG_TRUNCATED     = 1 << 0, /* a var-len field hit its cap */
  EVT_FLAG_PARAM_DROPPED = 1 << 1  /* at least one element of a variable-size
                                    parameter was removed whole, and the rest
                                    were still collected */
};

/* First bytes of every ring buffer reservation, regardless of event type.*/
struct event_hdr
{
  u64 ts;    /* bpf_ktime_get_boot_ns(): monotonic + boot offset,
              * directly comparable against userspace CLOCK_BOOTTIME */
  s64 ret;   /* syscall return value */
  u32 pid;   /* thread-group id (tgid) (what userspace calls "pid") */
  u32 tid;   /* the kernel task's own id (thread id) */
  u32 type;  /* event type */
  u32 cpu;   /* bpf_get_smp_processor_id(), useful for debugging
              * out-of-order delivery across per-CPU submission */
  u32 flags; /* enum event_flags, OR'd together */
  u32 len;   /* total bytes of hdr+task_ctx+payload. Allows the userspace
              * reader to advance without re-deriving the size from type */
};

_Static_assert(sizeof(struct event_hdr) == 40, "event_hdr size");

/* Task identity + lineage, snapshotted at event time. Split from the
 * header because not every consumer needs it, and because it's the
 * part most likely to grow (namespaces, cgroup path, ...) without
 * touching the hot header layout every handler depends on. */
struct task_ctx
{
  u64 cgroup_id; /* bpf_get_current_cgroup_id() */
  u64 start_boottime;
  u32 ppid; /* parent's tgid */
  u32 uid;
  u32 gid;
  u32 euid;
  u32 egid;
  char comm[COMM_LEN]; /* bpf_get_current_comm() */
  u32 loginuid;        /* audit login uid, (u32)-1 if unset */
};

_Static_assert(sizeof(struct task_ctx) == 56, "task_ctx size");
_Static_assert(offsetof(struct task_ctx, comm) == 36, "task_ctx.comm offset");

/* === per-syscall event structs for fixed-sizec events =================== */

/*
 * ptrace(2). request/addr/data mirror the raw syscall args verbatim --
 * this is a security-sensitive syscall, so we deliberately don't try to
 * interpret PTRACE_* semantics in-kernel; that belongs in the userspace
 * detection engine. Fixed-size event: every field is a plain integer.
 */
struct ptrace_event
{
  s64 request;
  s32 target_pid;
  u32 _pad;
  u64 addr;
  u64 data;
};

/* mmap(2). Fixed-size event: every field is a plain integer. */
struct mmap_event
{
  u64 addr; /* kernel-resolved mapping address on success */
  u64 length;
  s32 prot;
  s32 flags;
  s32 fd;
  u32 _pad;
  u64 offset;
};

/*
 * prctl(2). option/arg2..arg5 mirror the raw syscall args verbatim --
 * same rationale as struct ptrace_evt: this is a security-relevant
 * syscall (PR_SET_PTRACER, PR_SET_DUMPABLE, PR_SET_NAME, PR_SET_SECCOMP
 * and friends all pass through here), so this driver doesn't try to
 * interpret PR_* semantics in-kernel; that belongs in the userspace
 * detection engine.
 */
struct prctl_event
{
  s32 option;
  u32 _pad;
  u64 arg2;
  u64 arg3;
  u64 arg4;
  u64 arg5;
};

#endif /* EVENT_DEFINITIONS */
