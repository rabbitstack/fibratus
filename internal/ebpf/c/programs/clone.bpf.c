SEC("tp/syscalls/sys_enter_clone")
int enter_clone(struct trace_event_raw_sys_enter *ctx)
{
	struct sc_args a = { .type = EVT_CLONE, .syscall_id = (__u32)ctx->id };
	a.clone.flags = (__u64)ctx->args[0];
	return sc_args_store(&a);
}

SEC("tp/syscalls/sys_exit_clone")
int exit_clone(struct trace_event_raw_sys_exit *ctx)
{
	struct sc_args *a;
	__u64 flags = 0;
	__u32 sid = (__u32)ctx->id;
	bool lost;

	/* Successful clones are emitted from sched_process_fork with child
	 * identity — leave the args in place for that handler. */
	if (ctx->ret >= 0)
		return 0;

	a = sc_args_peek(EVT_CLONE);
	lost = (a == NULL);
	if (a) {
		flags = a->clone.flags;
		if (a->syscall_id)
			sid = a->syscall_id;
	}
	sc_args_drop();

	if (!type_enabled(EVT_CLONE))
		return 0;

	EVT_NEW(e, struct clone_event, EVT_CLONE);
	fill_task_ctx(&e->task);
	e->clone_flags = flags;
	e->retval = ctx->ret;
	e->child_pid = 0;
	e->child_tid = 0;
	e->syscall_id = sid;
	e->exit_signal = (__u32)(flags & 0xff);
	if (lost)
		e->hdr.flags |= EVT_F_ENTER_LOST;
	EVT_SUBMIT(e);
	return 0;
}
