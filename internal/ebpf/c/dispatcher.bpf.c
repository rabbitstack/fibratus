SEC("tp_btf/sys_exit")
int BPF_PROG(sys_exit_dispatch, struct pt_regs *regs, long ret)
{
	__u32 sid = (__u32)extract__syscall_id(regs);

	if (sid >= MAX_SYSCALL_NR)
		return 0;

	/* Falls through silently if no slot is populated for this syscall —
	 * that's the expected case for every syscall you don't instrument. */
	bpf_tail_call(ctx, &exit_tail_table, sid);
	return 0;
}
