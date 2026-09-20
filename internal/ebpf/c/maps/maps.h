#ifndef MAPS_H
#define MAPS_H

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "events.h"

/*
 * maps.h -- eBPF map interfaces.
 *
 * Every map the driver uses, plus a `maps__get_*()` accessor for each.
 * Nothing outside this file calls `bpf_map_lookup_elem()` directly --
 * going through an accessor here is what lets every other helper layer
 * (base/push_data.h, store/arena.h, the interfaces/ files) stay
 * agnostic of how a given map is keyed.
 */

/* -- output ring buffer ------------------------------------------------ */

#ifndef RINGBUF_SIZE
#define RINGBUF_SIZE (8 * 1024 * 1024) /* 8 MiB, must be a power of 2 */
#endif

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, RINGBUF_SIZE);
} ringbuf SEC(".maps");

static __always_inline void *maps__get_ringbuf_map(void)
{
	return &ringbuf;
}

/* == per-CPU arena scratch map =======================================
 *
 * A variable-size event is assembled here before it's known how big it
 * ultimately is -- see helpers/store/arena.h and
 * helpers/interfaces/variable_size_event.h. Sized well over our largest
 * event (execve: hdr 32B + task_ctx 48B + 1B argc + up to 6 * 64B argv
 * strings + a call stack of up to MAX_CALLSTACK_DEPTH frames, 2B length
 * prefix + 20 * 32B struct stack_build_id_entry entries -- the
 * BPF_F_USER_BUILD_ID shape, see helpers/base/push_data.h, which is
 * 4x the size of the raw-address fallback it may fall back to -- for
 * ~1080B total) to leave headroom for future syscalls and deeper
 * stacks without revisiting this constant.
 *
 * BPF_MAP_TYPE_PERCPU_ARRAY, not an on-stack struct: state living in
 * the map (not the BPF stack) is what would let a future event span
 * more than one tail-called program, the same reason Falco's real
 * `arena` lives in a map rather than being passed by value.
 * Nothing in v1 needs that yet -- every `*_x` program below gets and
 * puts its arena within a single invocation -- but the accessor
 * pattern costs nothing to keep.
 */
#define ARENA_SIZE 1536

struct arena {
	u8  data[ARENA_SIZE];
	u16 payload_pos;       /* offset of the first empty byte in `data` */
	u8  in_use;            /* reentrancy guard between arena__get()/put() */
	u8  _pad;
	u32 type;             /* stashed here (not just inside `data`) so
	                        * variable_size_event__submit() can account
	                        * stats without re-parsing the header it
	                        * already wrote into `data` */
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct arena);
} arenas SEC(".maps");

static __always_inline struct arena *maps__get_arena(void)
{
	u32 key = 0;
	return bpf_map_lookup_elem(&arenas, &key);
}

/* -- per-type attempted/dropped stats --------------------------------
 *
 * Lockless: BPF_MAP_TYPE_PERCPU_ARRAY gives every CPU its own copy of
 * the single element at key 0, so incrementing a counter here from a
 * handler running concurrently on another core never contends with
 * this one -- userspace sums across CPUs when reading the map back out.
 */
struct stats_map {
	u64 n_evts[EVT_MAX];         /* attempted, whether or not reserve succeeded */
	u64 n_drops_buffer[EVT_MAX]; /* ring buffer was full at reserve time */
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct counter_map);
} stats SEC(".maps");

static __always_inline struct counter_map *maps__get_stats_map(void)
{
	u32 key = 0;
	return bpf_map_lookup_elem(&stats, &key);
}

/* -- tail-call dispatch table --------------------------------------------
 *
 * Index == enum event_type. See helpers/interfaces/syscall_dispatcher.h.
 */
struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, EVT_MAX);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(u32));
} syscall_tail_table SEC(".maps");

static __always_inline void *maps__get_syscall_tail_table(void)
{
	return &syscall_tail_table;
}

/* -- runtime event-type enable/disable mask -----------------------------
 *
 * A single u64 the loader can update at any time, no reload or
 * reattach required, to turn syscall types on or off -- see
 * helpers/base/filter.h for how the dispatcher consults it, and
 * pkg/ebpfprobe/probe_linux.go's SetEnabledEvents() for the userspace
 * side. BPF_MAP_TYPE_ARRAY rather than PERCPU: every CPU's dispatcher
 * needs to see the *same* mask, not its own private copy.
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, u64);
} enabled_events_mask SEC(".maps");

static __always_inline u64 *maps__get_enabled_events_mask(void)
{
	u32 key = 0;
	return bpf_map_lookup_elem(&enabled_events_mask, &key);
}

#endif /* MAPS_H */
