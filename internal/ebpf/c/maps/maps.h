#ifndef MAPS_H
#define MAPS_H

// clang-format off
#include <definitions/vmlinux.h>
// clang-format on
#include <bpf/bpf_helpers.h>
#include <definitions/events.h>
#include <helpers/common.h>

/*
 * maps.h -- eBPF map interfaces.
 *
 * Every map the programs use, plus the accessors. Nothing outside of this
 * file should depend on how a map is keyed.
 */

/* == output ring buffer ================================================= */

#ifndef RINGBUF_SIZE
#define RINGBUF_SIZE (8 * 1024 * 1024) /* 8 MiB, must be a power of 2 */
#endif

struct
{
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, RINGBUF_SIZE);
} ringbuf __weak SEC(".maps");

static __always_inline void *maps__get_ringbuf_map(void) { return &ringbuf; }

/* == arenas ==============================================================
 *
 * A variable-size event is assembled in the arena before its size is known.
 * The largest events, exec and rename, fit with room to spare.
 *
 * Tracepoint programs can be preempted on recent kernels, so another task may
 * need an arena while the one of this CPU is taken. Each CPU owns
 * ARENAS_PER_CPU of them. Slot 0 belongs to the task iterator, which sleeps
 * and never runs concurrently with itself.
 *
 * This is a regular array, because a per-CPU map limits values to 32 KiB. The
 * loader sizes it according to the number of possible CPUs.
 */

#define ARENA_SIZE (32 * 1024) /* power of two */
#define ARENAS_PER_CPU 2
#define ARENA_ITER_SLOT 0

struct arena
{
  u32 in_use;
  u32 slot; /* own index, lets the bpf_loop callbacks find the arena */
  u32 pos;  /* offset of the first free byte in data */
  /* Unused. It exposes the enumeration in the type information, which a test
   * compares with the constants in userspace. */
  enum custom_event_type _types;
  union
  {
    struct
    {
      struct event_hdr hdr;
      struct task_ctx task;
    };
    /* The slack allows the verifier to prove that a write starting anywhere
     * below ARENA_SIZE is in bounds. */
    u8 data[ARENA_SIZE + PATH_BUF_LEN];
  };
  /* Paths are resolved from the last component to the first, so they are
   * built backwards in here. */
  u8 path[PATH_BUF_LEN + 256];
};

struct
{
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1 + ARENAS_PER_CPU); /* overridden by the loader */
  __type(key, u32);
  __type(value, struct arena);
} arenas __weak SEC(".maps");

static __always_inline struct arena *maps__get_arena(u32 slot)
{
  return bpf_map_lookup_elem(&arenas, &slot);
}

/* == statistics ==========================================================
 *
 * Every CPU has its own counters, which userspace adds up.
 */
struct stats
{
  u64 n_evts[EVT_MAX];  /* attempted, whether or not they were delivered */
  u64 n_drops[EVT_MAX]; /* the ring buffer was full */
  u64 n_arena_busy;     /* events lost because no arena was available */
  u64 n_compat;         /* 32-bit and x32 syscalls, which are not decoded */
};

struct
{
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, u32);
  __type(value, struct stats);
} stats_map __weak SEC(".maps");

static __always_inline struct stats *maps__get_stats(void)
{
  u32 key = 0;
  return bpf_map_lookup_elem(&stats_map, &key);
}

/* The index is compared as a 64-bit value, because older verifiers forget the
 * bounds of 32-bit comparisons. */
#define STATS_INC_TYPE(counter, type)                                         \
  do                                                                          \
  {                                                                           \
    struct stats *__stats = maps__get_stats();                                \
    u64 __idx             = (type);                                           \
    barrier_var(__idx);                                                       \
    if (__stats && __idx < EVT_MAX)                                           \
      __stats->counter[__idx]++;                                              \
  }                                                                           \
  while (0)

static __always_inline void stats__account_attempt(event_type type)
{
  STATS_INC_TYPE(n_evts, type);
}

static __always_inline void stats__account_drop(event_type type)
{
  STATS_INC_TYPE(n_drops, type);
}

static __always_inline void stats__account_arena_busy(void)
{
  struct stats *stats = maps__get_stats();
  if (stats)
    stats->n_arena_busy++;
}

static __always_inline void stats__account_compat(void)
{
  struct stats *stats = maps__get_stats();
  if (stats)
    stats->n_compat++;
}

/* == tail call table =====================================================
 *
 * Indexed by the syscall number. An empty slot means the syscall is not
 * instrumented or that nobody is interested in its events.
 */
struct
{
  __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
  __uint(max_entries, MAX_SYSCALL);
  __uint(key_size, sizeof(u32));
  __uint(value_size, sizeof(u32));
} syscall_exit_tail_table __weak SEC(".maps");

static __always_inline void *maps__get_syscall_exit_tail_table(void)
{
  return &syscall_exit_tail_table;
}

#endif /* MAPS_H */
