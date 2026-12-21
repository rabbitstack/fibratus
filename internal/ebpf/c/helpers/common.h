#ifndef COMMON_H
#define COMMON_H

// clang-format off
#include <definitions/vmlinux.h>
// clang-format on
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

/* =============================== BPF MACROS =========================== */

#define BTF_TRACEPOINT_SYS_EXIT SEC("tp_btf/sys_exit") int BPF_PROG

/* Keeps the compiler from dropping or reordering bound checks it considers
 * redundant, but which the verifier needs to see. */
#ifndef barrier_var
#define barrier_var(var) asm volatile("" : "+r"(var))
#endif

/* Callbacks must be static, thus every source that includes one ends up with a
 * copy. The Go loader rejects duplicate names in the linked object, so the
 * name of the source, set by the Makefile, is appended to them. */
#ifndef BPF_UNIT
#define BPF_UNIT unit
#endif
#define UNIQUE___(name, unit) name##__##unit
#define UNIQUE__(name, unit) UNIQUE___(name, unit)
#define UNIQUE(name) UNIQUE__(name, BPF_UNIT)

/* == UAPI constants missing from the kernel BTF ========================= */

#define AT_FDCWD -100
#define AT_EMPTY_PATH 0x1000

#define O_WRONLY 01
#define O_CREAT 0100
#define O_TRUNC 01000

#define MAP_ANONYMOUS 0x20

#define S_IFMT 0170000
#define S_IFSOCK 0140000

#define AF_UNIX 1
#define AF_INET 2
#define AF_INET6 10

#define CLONE_VM 0x00000100
#define CLONE_VFORK 0x00004000

#define PF_EXITING 0x00000004
#define PF_IO_WORKER 0x00000010
#define PF_KTHREAD 0x00200000

/* x86-64 syscall numbers */
#define NR_CLONE 56
#define NR_FORK 57
#define NR_VFORK 58
#define NR_CLONE3 435

/* i386 syscall numbers */
#define NR_IA32_FORK 2
#define NR_IA32_CLONE 120
#define NR_IA32_VFORK 190

/* thread_info.status flag of a task inside a 32-bit syscall */
#define TS_COMPAT 0x0002
/* set in the number of the syscalls made through the x32 ABI */
#define X32_SYSCALL_BIT 0x40000000

#endif /* COMMON_H */
