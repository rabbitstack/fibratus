#ifndef MAPS_H
#define MAPS_H

// clang-format off
#include <definitions/vmlinux.h>
// clang-format on
#include <bpf/bpf_helpers.h>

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

#ifndef ARENA_SIZE
#define ARENA_SIZE (16 * 1024) /* 16 KB, power of two */
#endif

#define MAX_EVT 460

/* Big enough to hold (and thus measure) the longest element read off of the
 * task_struct and stored into the arena as vector parameter. */
#ifndef VEC_BUF_LEN
#define VEC_BUF_LEN 8192
#endif

struct
{
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, RINGBUF_SIZE);
} ringbuf __weak SEC(".maps");

static __always_inline void *maps__get_ringbuf_map(void) { return &ringbuf; }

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

struct arena
{
  u8 data[ARENA_SIZE];
  u32 payload_pos; /* offset of the first empty byte in `data` */
  u8 in_use;       /* reentrancy guard between arena__get()/put() */
  u8 _pad;
  u32 type; /* stashed here (not just inside `data`) so
             * variable_size_event__submit() can account
             * stats without re-parsing the header it
             * already wrote into `data` */
};

struct
{
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, u32);
  __type(value, struct arena);
} arenas __weak SEC(".maps");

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
struct stats_t
{
  u64 n_evts[MAX_EVT]; /* attempted, whether or not reserve succeeded */
  u64 n_drops_buffer[MAX_EVT]; /* ring buffer was full at reserve time */
};

struct
{
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, u32);
  __type(value, struct stats_t);
} stats_map __weak SEC(".maps");

static __always_inline struct counter_map *maps__get_stats_map(void)
{
  u32 key = 0;
  return bpf_map_lookup_elem(&stats_map, &key);
}

/* -- tail-call dispatch table --------------------------------------------
 *
 * Index == event_type.
 */
struct
{
  __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
  __uint(max_entries, MAX_EVT);
  __uint(key_size, sizeof(u32));
  __uint(value_size, sizeof(u32));
} syscall_exit_tail_table __weak SEC(".maps");

static __always_inline void *maps__get_syscall_exit_tail_table(void)
{
  return &syscall_exit_tail_table;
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
struct
{
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, u32);
  __type(value, u64);
} enabled_events_mask_map __weak SEC(".maps");

static __always_inline u64 *maps__get_enabled_events_mask(void)
{
  u32 key = 0;
  return bpf_map_lookup_elem(&enabled_events_mask_map, &key);
}

struct vec
{
  char buf[VEC_BUF_LEN];
};

struct
{
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, u32);
  __type(value, struct vec);
} vec_scratch __weak SEC(".maps");

static __always_inline void *maps__get_vec_scratch_map(void)
{
  return &vec_scratch;
}

#endif /* MAPS_H */
