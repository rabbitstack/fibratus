/*
 * selftest.bpf.c -- tells whether the kernel runs the hooks
 *
 * A program can be attached to a function although the kernel never runs it,
 * for example because somebody has turned the function tracer off. The one in
 * here is attached to a function that the kernel only calls for tests.
 * Userspace asks for a call every now and then and expects the counter to
 * grow.
 */

#include <helpers/common.h>
#include <helpers/preempt.h>
#include <maps/maps.h>

SEC("fentry/bpf_fentry_test1")
int BPF_PROG(selftest)
{
  preempt__guard();
  stats__selftest();
  return 0;
}
