#ifndef SYSCALL_DEFINITIONS
#define SYSCALL_DEFINITIONS

/*
 * syscalls.h -- numbers of the instrumented syscalls.
 *
 * vmlinux.h only describes types. These are the numbers in the x86-64 table,
 * which is what the events refer to. The other ABIs have numbers of their own,
 * and the dispatcher translates them.
 */

#define NR_OPEN 2
#define NR_MMAP 9
#define NR_DUP 32
#define NR_DUP2 33
#define NR_CONNECT 42
#define NR_ACCEPT 43
#define NR_CLONE 56
#define NR_FORK 57
#define NR_VFORK 58
#define NR_EXECVE 59
#define NR_EXIT 60
#define NR_KILL 62
#define NR_FCNTL 72
#define NR_CHDIR 80
#define NR_FCHDIR 81
#define NR_RENAME 82
#define NR_MKDIR 83
#define NR_RMDIR 84
#define NR_CREAT 85
#define NR_UNLINK 87
#define NR_SYMLINK 88
#define NR_PTRACE 101
#define NR_PRCTL 157
#define NR_MOUNT 165
#define NR_INIT_MODULE 175
#define NR_TKILL 200
#define NR_EXIT_GROUP 231
#define NR_TGKILL 234
#define NR_OPENAT 257
#define NR_MKDIRAT 258
#define NR_UNLINKAT 263
#define NR_RENAMEAT 264
#define NR_SYMLINKAT 266
#define NR_ACCEPT4 288
#define NR_DUP3 292
#define NR_PROCESS_VM_READV 310
#define NR_PROCESS_VM_WRITEV 311
#define NR_FINIT_MODULE 313
#define NR_RENAMEAT2 316
#define NR_MEMFD_CREATE 319
#define NR_EXECVEAT 322
#define NR_MOVE_MOUNT 429
#define NR_CLONE3 435
#define NR_OPENAT2 437

/* exceeds all numbers of the x86-64 table */
#define MAX_SYSCALL 512

#endif /* SYSCALL_DEFINITIONS */
