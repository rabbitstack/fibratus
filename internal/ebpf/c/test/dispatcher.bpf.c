#include "vmlinux.h"
#include "bpf_helpers.h"
#include "bpf_core_read.h"
#include "common/events.h"
#include "bpf_tracing.h"

#define MAX_SYSCALL_NR 460

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, MAX_SYSCALL_NR);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32));
} exit_tail_table SEC(".maps");

char LICENSE[] SEC("license") = "Dual MIT/GPL";


SEC("tp_btf/sys_exit")
int BPF_PROG(sys_exit_dispatch, struct pt_regs *regs, long ret)
{
	__u32 syscall_id = (__u32)syscall_nr(regs);

	//bpf_printk("dispatch: nr=%d ret=%ld\n", syscall_id, ret);

	if (syscall_id >= MAX_SYSCALL_NR)
		return 0;

	/* Falls through silently if no slot is populated for this syscall —
	 * that's the expected case for every syscall you don't instrument. */
	bpf_tail_call(ctx, &exit_tail_table, syscall_id);

	/* only reached if bpf_tail_call failed to find/jump to a slot */
	//bpf_printk("dispatch: tail_call MISS for nr=%d\n", syscall_id);

	return 0;
}
