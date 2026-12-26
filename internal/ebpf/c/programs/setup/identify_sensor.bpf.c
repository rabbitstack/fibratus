/*
 * identify_sensor.bpf.c -- find out who loaded the programs
 *
 * The sensor can't tell which pid it has outside of its own pid namespace, but
 * the kernel can. Userspace runs this program once, before any other one is
 * attached, so the current task belongs to the sensor.
 */

#include <helpers/common.h>
#include <helpers/task.h>
#include <maps/maps.h>

SEC("syscall")
int identify_sensor(void *ctx)
{
  struct task_struct *task = bpf_get_current_task_btf();
  u32 level                = BPF_CORE_READ(task, thread_pid, level);
  struct upid upid         = extract__upid(task, level);

  sensor.pid_ns       = (u64)upid.ns;
  sensor.pid_ns_level = level;
  sensor.tgid         = task->tgid;
  return 0;
}
