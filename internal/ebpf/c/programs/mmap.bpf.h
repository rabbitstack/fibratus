/*
 * mmap.bpf.h -- mmap(2) exit handler.
 *
 * addr/length/prot/flags/fd read straight off `regs` -- see the note at
 * the top of bpf/programs/dispatcher.bpf.c. We're exit-only anyway
 * (need the kernel-resolved address, not the caller's hint), so no
 * design change comes from the driver having no sys_enter probe.
 * Fixed-size event: every field is a plain integer, so this goes
 * through helpers/interfaces/fixed_size_event.h rather than the arena.
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "events.h"
#include "helpers/extract/extract_from_kernel.h"
#include "helpers/interfaces/fixed_size_event.h"

SEC("tp_btf/sys_exit")
int BPF_PROG(sys_mmap, struct pt_regs *regs, long ret)
{
	struct mmap_evt *body;

	body = fixed_size_event__push(EVT_MMAP, ret, sizeof(*body));
	if (!body)
		return 0;

	/* void *mmap(void *addr, size_t length, int prot, int flags, int fd, off_t offset) */
	body->addr   = extract__syscall_argument(regs, 0);
	body->length = extract__syscall_argument(regs, 1);
	body->prot   = (s32)extract__syscall_argument(regs, 2);
	body->flags  = (s32)extract__syscall_argument(regs, 3);
	body->fd     = (s32)extract__syscall_argument(regs, 4);
	body->pgoff  = 0; /* the offset arg lives in the 6th argument register,
	                   * which extract__syscall_argument() doesn't serve --
	                   * see its comment for why -- add it there if
	                   * page-offset tracking becomes a real requirement. */

	/* A successful mmap() returns the mapped address, not 0/errno; the
	 * caller's `addr` was only ever a hint (MAP_FIXED aside) -- prefer
	 * the kernel-resolved one when we have it. */
	if (ret > 0)
		body->addr = (u64)ret;

	fixed_size_event__submit(body);
	return 0;
}
