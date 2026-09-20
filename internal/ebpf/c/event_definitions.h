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

#ifdef __KERNEL_BPF__
#include "vmlinux.h"
typedef __u64 u64;
typedef __u32 u32;
typedef __u16 u16;
typedef __u8  u8;
typedef __s64 s64;
typedef __s32 s32;
#else
#include <stdint.h>
typedef uint64_t u64;
typedef uint32_t u32;
typedef uint16_t u16;
typedef uint8_t  u8;
typedef int64_t  s64;
typedef int32_t  s32;
#endif

/* Bump whenever the layout below changes incompatibly. The Go loader
 * checks this against its own compiled-in constant and refuses to
 * attach on mismatch instead of silently misparsing the ring buffer. */
#define EVENT_ABI_VERSION 1

#define MAX_PATH   256  /* comfortably fits ext4/most fs path limits */
#define COMM_LEN    16
#define MAX_ARGS     6  /* execve argv[] slots we bother capturing */
#define ARG_LEN     64  /* per-argv truncation length */

/*
 * Event type identifier. Serves as:
 *   1. the index into the `exit_tail_table` PROG_ARRAY used to dispatch
 *      out of the generic sys_exit trampoline
 *   2. the tag written into event_hdr.type so userspace knows how to
 *      cast the body that follows
 */
typedef u32 event_type;

enum event_flags {
	EVT_FLAG_NONE          = 0,
	EVT_FLAG_TRUNCATED     = 1 << 0, /* a var-len field hit its cap */
};

/* First bytes of every ring buffer reservation, regardless of event type.*/
struct event_hdr {
	u64 ts;         /* bpf_ktime_get_boot_ns(): monotonic + boot offset,
	                 * directly comparable against userspace CLOCK_BOOTTIME */
	u32 pid;        /* thread-group id (tgid) (what userspace calls "pid") */
	u32 tid;        /* the kernel task's own id (thread id) */
	u32 type;       /* event type */
	u32 cpu;        /* bpf_get_smp_processor_id(), useful for debugging
	                 * out-of-order delivery across per-CPU submission */
	u32 flags;      /* enum event_flags, OR'd together */
	s64 ret;        /* syscall return value */
	u32 len;        /* total bytes of hdr+task_ctx+payload. Allows the userspace
	                 * reader to advance without re-deriving the size from type */
};

/* Task identity + lineage, snapshotted at event time. Split from the
 * header because not every consumer needs it, and because it's the
 * part most likely to grow (namespaces, cgroup path, ...) without
 * touching the hot header layout every handler depends on. */
struct task_ctx {
	u32 ppid;                /* parent's tgid */
	u32 uid;
	u32 gid;
	u32 euid;
	u32 egid;
	u64 cgroup_id;            /* bpf_get_current_cgroup_id() */
	u64 mnt_ns_id;
	u64 pid_ns_id;
	char comm[COMM_LEN];      /* bpf_get_current_comm() */
};

/* === per-syscall event bodies ======================================= */

/*
 * execve(2) / execveat(2).
 *
 * Captured entirely on the exit side (see bpf/programs/execve.bpf.c for
 * why), which means argv can't be read via the syscall's original
 * pointer arguments -- on a successful exec the address space has
 * already been replaced by the time sys_exit fires. Instead this reads
 * the *new* process's initial stack layout (task->mm->arg_start ..
 * arg_end), exactly the bytes the CRT's argv[] would point into on
 * process startup. argv[0] doubles as `filename` -- there's no separate
 * resolved-path field in v1. Variable-size event: argc/argv length
 * isn't known until read, so this goes through the arena-staged path.
 */
struct execve_event {
	char argv[MAX_ARGS][ARG_LEN];
	u8   argc;      /* number of argv[] slots actually filled */
};

/* open(2) / openat(2). Variable-size event: filename length isn't known
 * until read, so this goes through the arena-staged path too. */
struct open_event {
	s32  fd;        /* resolved fd, -1 on failure */
	s32  flags;     /* O_* flags as passed by the caller */
	u32  mode;      /* mode_t, meaningful only with O_CREAT */
	char path[MAX_PATH];
};

/*
 * ptrace(2). request/addr/data mirror the raw syscall args verbatim --
 * this is a security-sensitive syscall, so we deliberately don't try to
 * interpret PTRACE_* semantics in-kernel; that belongs in the userspace
 * detection engine. Fixed-size event: every field is a plain integer.
 */
struct ptrace_event {
	s64 request;
	s32 target_pid;
	u32 _pad;
	u64 addr;
	u64 data;
};

/* mmap(2). Fixed-size event: every field is a plain integer. */
struct mmap_event {
	u64 addr;     /* kernel-resolved mapping address on success */
	u64 length;
	s32 prot;
	s32 flags;
	s32 fd;
	u32 _pad;
	u64 pgoff;
};

#endif /* EVENT_DEFINITIONS */
