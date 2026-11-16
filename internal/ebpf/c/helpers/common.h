#ifndef COMMON_H
#define COMMON_H

// clang-format off
#include <definitions/vmlinux.h>
// clang-format on
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

/* Up until Linux 5.9, bpf_trace_printk() would take format string and use it
 * as is. Starting from 5.9 bpf_trace_printk() always appends newline at the
 * end.
 */
#undef bpf_printk
#ifdef __MODERN_BPF_DEBUG__
#define bpf_printk(fmt, ...)                                                  \
  ({                                                                          \
    static char ____fmt[] = fmt "\0";                                         \
    if (bpf_core_type_exists(struct trace_event_raw_bpf_trace_printk))        \
    {                                                                         \
      bpf_trace_printk(____fmt, sizeof(____fmt) - 1, ##__VA_ARGS__);          \
    }                                                                         \
    else                                                                      \
    {                                                                         \
      ____fmt[sizeof(____fmt) - 2] = '\n';                                    \
      bpf_trace_printk(____fmt, sizeof(____fmt), ##__VA_ARGS__);              \
    }                                                                         \
  })
#else
#define bpf_printk(fmt, ...)
#endif

/* =============================== BPF MACROS =========================== */

#define BTF_TRACEPOINT_SYS_ENTER SEC("tp_btf/sys_enter") int BPF_PROG
#define BTF_TRACEPOINT_SYS_EXIT SEC("tp_btf/sys_exit") int BPF_PROG

#endif /* COMMON_H */
