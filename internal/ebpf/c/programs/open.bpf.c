SEC("tp_btf/sys_exit")
int BPF_PROG(sys_open, struct pt_regs *regs, long ret)
{
	if (!type_enabled(EVT_OPENAT))
		return 0;

	struct builder b;
	if (!builder_init(&b, sizeof(struct open_event), EVT_OPENAT, EVT_OPENAT_VERSION))
		return 0;

	struct open_event *e = (struct open_event *)b.s->buf;
	fill_task_ctx(&e->task);
	e->retval = ret;
	e->syscall_id = __NR_openat; /* known at this point — dispatcher already matched it */

	/* openat(int dfd, const char *path, int flags, mode_t mode) */
	__u32 raw_flags = (__u32)extract__syscall_argument(regs, 2);
	e->flags = open_flags_to_scap(raw_flags);
	e->mode  = open_modes_to_scap(raw_flags, (__u32)extract__syscall_argument(regs, 3));

	e->dev = 0;
	e->ino = 0;
	if (ret > 0)
		resolve_dev_ino(ret, &e->dev, &e->ino);

	unsigned long path_ptr = extract__syscall_argument(regs, 1);
	e->path = builder_str(&b, (const void *)path_ptr, /*user=*/true);

	long n = builder_submit(&b);
	if (n < 0)
		stats_inc(STAT_DROP_RINGBUF);
	return 0;
}
