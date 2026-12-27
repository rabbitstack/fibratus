/*
 * dup.bpf.c -- dup, dup2 and dup3 syscalls
 */

#include <helpers/common.h>
#include <helpers/dup.h>
#include <helpers/syscall.h>

/* int dup(int oldfd) */
SYSCALL_EXIT(dup, NR_DUP) { return dup__submit(sc, 0); }

/* int dup2(int oldfd, int newfd) */
SYSCALL_EXIT(dup2, NR_DUP2) { return dup__submit(sc, 0); }

/* int dup3(int oldfd, int newfd, int flags) */
SYSCALL_EXIT(dup3, NR_DUP3) { return dup__submit(sc, syscall__arg(sc, 2)); }
