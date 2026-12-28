#ifndef COMMON_H
#define COMMON_H

// clang-format off
#include <definitions/vmlinux.h>
// clang-format on
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

/* == compiler helpers =================================================== */

/*
 * Keeps the compiler from dropping or reordering bound checks it considers
 * redundant, but which the verifier needs to see.
 */
#ifndef barrier_var
#define barrier_var(var) asm volatile("" : "+r"(var))
#endif

#define ARRAY_SIZE(array) (sizeof(array) / sizeof((array)[0]))

/* Whether the kernel stores an error in place of the pointer. */
#define IS_ERR(ptr) ((u64)(ptr) >= -4095ULL)

/*
 * Every source ends up with a copy of the static functions it includes, unless
 * they are inlined. Callbacks never are. The Go loader rejects duplicate names
 * in the linked object, so the directory and the name of the source, set by
 * the Makefile, are appended.
 */
#ifndef BPF_UNIT
#define BPF_UNIT unit
#endif
#define UNIQUE___(name, unit) name##__##unit
#define UNIQUE__(name, unit) UNIQUE___(name, unit)
#define UNIQUE(name) UNIQUE__(name, BPF_UNIT)

/* == UAPI constants missing from the kernel BTF ========================= */

#define AT_FDCWD -100
#define AT_REMOVEDIR 0x200
#define AT_EMPTY_PATH 0x1000

#define O_WRONLY 01
#define O_CREAT 0100
#define O_TRUNC 01000
#define O_CLOEXEC 02000000
#define __O_TMPFILE 020000000

/* VM_READ, VM_WRITE and VM_EXEC, which have the same values as PROT_* */
#define VM_ACCESS_FLAGS 0x7
#define VM_EXEC 0x4
/* set for every shared mapping, even if it can't be written to */
#define VM_MAYSHARE 0x80

#define F_DUPFD 0
#define F_DUPFD_CLOEXEC 1030

#define MAP_SHARED 0x01
#define MAP_PRIVATE 0x02
#define MAP_FIXED 0x10
#define MAP_ANONYMOUS 0x20

#define EBUSY 16

#define S_IFMT 0170000
#define S_IFSOCK 0140000
#define S_IALLUGO 07777
#define S_IWGRP 00020
#define S_IWOTH 00002

/* flags of a superblock and of an inode */
#define SB_RDONLY (1 << 0)
#define S_IMMUTABLE (1 << 3)

#define PIPEFS_MAGIC 0x50495045
#define SOCKFS_MAGIC 0x534f434b
#define NSFS_MAGIC 0x6e736673
#define ANON_INODE_FS_MAGIC 0x09041934

#define AF_UNIX 1
#define AF_INET 2
#define AF_INET6 10
#define AF_NETLINK 16

#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86dd

/* IPv6 extension headers */
#define NEXTHDR_HOP 0
#define NEXTHDR_ROUTING 43
#define NEXTHDR_DEST 60

#define CLONE_VM 0x00000100
#define CLONE_VFORK 0x00004000
#define CLONE_THREAD 0x00010000

/* stands for no user at all */
#define INVALID_UID 0xffffffff

#define CAP_DAC_OVERRIDE 1
#define CAP_FOWNER 3

#define PF_EXITING 0x00000004
#define PF_IO_WORKER 0x00000010
#define PF_KTHREAD 0x00200000

/* thread_info.status flag of a task inside a 32-bit syscall */
#define TS_COMPAT 0x0002
/* set in the number of the syscalls made through the x32 ABI */
#define X32_SYSCALL_BIT 0x40000000

#endif /* COMMON_H */
