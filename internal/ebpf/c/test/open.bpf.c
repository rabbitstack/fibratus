#include "vmlinux.h"
#include "bpf_helpers.h"
#include "bpf_core_read.h"
#include "common/events.h"
#include "bpf_tracing.h"

char LICENSE[] SEC("license") = "Dual MIT/GPL";

SEC("tp_btf/sys_exit")
int BPF_PROG(sys_open, struct pt_regs *regs, long ret)
{
  bpf_printk("OK %d", 1);
	return 0;
}
