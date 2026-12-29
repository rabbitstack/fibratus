#ifndef MAPS_H
#define MAPS_H

// clang-format off
#include <definitions/vmlinux.h>
// clang-format on
#include <bpf/bpf_helpers.h>
#include <definitions/approvers.h>
#include <definitions/events.h>
#include <helpers/common.h>

/*
 * maps.h -- the maps and the variables the programs share.
 *
 * Every source includes them, so they are declared weak and merged when the
 * sources are linked. Nothing outside of this file should depend on how a map
 * is keyed.
 */

/* == events ============================================================= */

#define RINGBUF_SIZE (8 * 1024 * 1024) /* power of two */

struct
{
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, RINGBUF_SIZE);
} events __weak SEC(".maps");

/*
 * Waking the reader up is by far the most expensive part of an event. The
 * reader keeps polling as long as there are events, so it is only woken if
 * nobody has done so for a while.
 */
#define RINGBUF_WAKEUP_INTERVAL (5 * 1000 * 1000) /* ns */

u64 last_wakeup __weak;

/* Whether the process state depends on the events of the type. */
static __always_inline bool is_state_event(enum event_type type)
{
  return type == EVT_CLONE || type == EVT_EXECVE || type == EVT_EXIT
         || type == EVT_EXIT_THREAD || type == EVT_CHDIR;
}

/*
 * The last quarter of the ring buffer is reserved for the events the process
 * state depends on. They are few, but every one counts, and a flood of other
 * events must not crowd them out.
 */
#define RINGBUF_RESERVE (RINGBUF_SIZE / 4)

static __always_inline bool maps__has_room(enum event_type type)
{
  return is_state_event(type)
         || bpf_ringbuf_query(&events, BPF_RB_AVAIL_DATA)
                < RINGBUF_SIZE - RINGBUF_RESERVE;
}

/* The flags to commit a record with, given its timestamp. */
static __always_inline u64 maps__wakeup_flags(u64 ts)
{
  /* races are harmless, they cause a superfluous wake-up at worst */
  if (ts - last_wakeup < RINGBUF_WAKEUP_INTERVAL)
    return BPF_RB_NO_WAKEUP;
  last_wakeup = ts;
  return BPF_RB_FORCE_WAKEUP;
}

/* == event policies ===================================================== */

/*
 * What to do with the events of a type. Userspace sets the policies according
 * to the rules and the configuration. The types it doesn't know are dropped.
 */
enum event_policy
{
  POLICY_DROP = 0, /* discard them before anything is collected */
  POLICY_STATE,    /* only report what the process state depends on */
  POLICY_PASS,     /* report them */
  POLICY_FILTER,   /* report the ones that are approved */
};

/* Set on top of the policy if the events come with a callstack. */
#define POLICY_CALLSTACK 0x80

struct
{
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, MAX_EVENT_TYPE);
  __type(key, u32);
  __type(value, u8);
} policies __weak SEC(".maps");

static __always_inline enum event_policy maps__get_policy(enum event_type type)
{
  u32 key          = type;
  const u8 *policy = bpf_map_lookup_elem(&policies, &key);

  return policy ? *policy & ~POLICY_CALLSTACK : POLICY_DROP;
}

static __always_inline bool maps__wants_callstack(enum event_type type)
{
  u32 key          = type;
  const u8 *policy = bpf_map_lookup_elem(&policies, &key);

  return policy && *policy & POLICY_CALLSTACK;
}

/* == pid filter ========================================================= */

/*
 * The processes whose activity is not reported, by the pid they have in the
 * initial pid namespace. The sensor is always one of them. Shipping an event
 * to an output involves syscalls, which would cause further events.
 *
 * The events that the process state depends on are reported nevertheless.
 */
#define MAX_FILTERED_PIDS 1024

struct
{
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_FILTERED_PIDS);
  __type(key, u32);
  __type(value, u8);
} pid_filter __weak SEC(".maps");

static __always_inline bool maps__is_filtered(u32 pid)
{
  return bpf_map_lookup_elem(&pid_filter, &pid);
}

/*
 * Has to be called when the process exits or executes another program, so that
 * nobody can hide behind the pid afterwards.
 */
static __always_inline void maps__unfilter(u32 pid)
{
  bpf_map_delete_elem(&pid_filter, &pid);
}

/*
 * Tells whether anything but the process state is interested in the events of
 * the process.
 */
static __always_inline bool maps__is_wanted(enum event_type type, u32 pid)
{
  return maps__get_policy(type) >= POLICY_PASS && !maps__is_filtered(pid);
}

/* == approvers ========================================================== */

/*
 * The only slot holds the map with the current table. Userspace puts another
 * map into it when the rules change, so the programs never see a mix of both.
 * It is empty until userspace enables the first event types.
 */
struct approver_table_map
{
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, u32);
  __type(value, struct approver_table);
};

struct
{
  __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
  __uint(max_entries, 1);
  __type(key, u32);
  __array(values, struct approver_table_map);
} approvers __weak SEC(".maps");

static __always_inline const struct approver_table *maps__get_approvers(void)
{
  u32 key     = 0;
  void *table = bpf_map_lookup_elem(&approvers, &key);

  return table ? bpf_map_lookup_elem(table, &key) : NULL;
}

/* Counters by event type. Mirror every change in internal/ebpf/stats.go. */
struct approver_stats
{
  u64 checked;
  u64 rejected; /* how many of the checked events were dropped */
};

struct
{
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, APPROVER_FILTERS);
  __type(key, u32);
  __type(value, struct approver_stats);
} approver_stats __weak SEC(".maps");

static __always_inline struct approver_stats *
maps__get_approver_stats(enum event_type type)
{
  u32 key = type;

  return bpf_map_lookup_elem(&approver_stats, &key);
}

/* == arenas ============================================================= */

/*
 * A record of variable size is assembled in an arena before its size is known.
 * The largest ones, exec and rename, fit with room to spare.
 *
 * Programs can be preempted, so another task may need an arena while the one
 * of this CPU is taken. Each CPU owns ARENAS_PER_CPU of them. Slot 0 belongs
 * to the task iterator, which sleeps and never runs concurrently with itself.
 *
 * This is a regular array, because a per-CPU map limits values to 32 KiB. The
 * loader sizes it according to the number of possible CPUs.
 */
#define ARENA_SIZE (32 * 1024) /* power of two */
#define ARENAS_PER_CPU 2
#define ARENA_ITER_SLOT 0

/* The memory that helpers/region.h has found last. */
struct mapped_region
{
  struct stack_region desc;
  struct inode *inode; /* NULL if there is no file */
  struct dentry *dentry;
  struct vfsmount *mnt;

  /* the walk through the tree of the regions */
  u64 address;
  u64 entry;
  u64 pivots[16];
  u32 found;
};

struct address_range
{
  u64 start;
  u64 size;
};

/* What helpers/callstack.h finds out on the way to the callstack. */
struct callstack
{
  u64 ips[CALLSTACK_FRAMES];
  u32 frames;
  u32 regions;
  /* the regions that are in the record already. The size is a power of two */
  struct address_range seen[16];

  /* where the syscall was made, and the first address outside of it */
  struct address_range module;
  u64 fp;
  u64 frame[2];
  u64 outside;
  u32 outside_at;

  /* the search for the caller */
  u32 tried;
  u64 word;
  u64 spare;
  struct address_range skip[2];
  u64 target;
  u32 prefix;
  s32 disp;
  u8 code[8];
};

struct arena
{
  u32 in_use;
  u32 slot;      /* own index, lets the bpf_loop callbacks find the arena */
  u32 pos;       /* offset of the first free byte in data */
  u16 task_info; /* offset of the task info in data, or zero */
  u16 flags;     /* enum event_flags */
  union
  {
    struct
    {
      struct event_hdr hdr;
      struct task_ctx task;
    };
    /*
     * The slack allows the verifier to prove that a write starting anywhere
     * below ARENA_SIZE is in bounds.
     */
    u8 data[ARENA_SIZE + PATH_BUF_LEN];
  };
  /*
   * Paths are resolved from the last component to the first, so they are built
   * backwards in the first quarter. The second one is slack, which lets a
   * string that starts anywhere in the first one be read in full size. The
   * search for the caller has a copy of the stack in here, and needs the rest
   * as slack.
   */
  u8 path[4 * PATH_BUF_LEN];
  struct mapped_region region;
  struct callstack callstack;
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

/* == statistics ========================================================= */

/*
 * Counters of the records that didn't make it. Every CPU has its own, and
 * userspace adds them up. Mirror every change in internal/ebpf/stats.go.
 */
struct stats
{
  u64 ringbuf_full;     /* the ring buffer was full */
  u64 arena_busy;       /* no arena was available */
  u64 state_lost;       /* how many of these the process state depends on */
  u64 callstack_failed; /* callstacks that are missing or have gaps */
};

struct
{
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, u32);
  __type(value, struct stats);
} stats __weak SEC(".maps");

static __always_inline void stats__ringbuf_full(enum event_type type)
{
  u32 key         = 0;
  struct stats *s = bpf_map_lookup_elem(&stats, &key);

  if (!s)
    return;
  s->ringbuf_full++;
  if (is_state_event(type))
    s->state_lost++;
}

static __always_inline void stats__arena_busy(enum event_type type)
{
  u32 key         = 0;
  struct stats *s = bpf_map_lookup_elem(&stats, &key);

  if (!s)
    return;
  s->arena_busy++;
  if (is_state_event(type))
    s->state_lost++;
}

static __always_inline void stats__callstack_failed(void)
{
  u32 key         = 0;
  struct stats *s = bpf_map_lookup_elem(&stats, &key);

  if (s)
    s->callstack_failed++;
}

/* == syscall table ====================================================== */

/*
 * The programs that run on the exit of a syscall, indexed by its number. An
 * empty slot means that nobody is interested in the syscall.
 */
struct
{
  __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
  __uint(max_entries, MAX_SYSCALL);
  __uint(key_size, sizeof(u32));
  __uint(value_size, sizeof(u32));
} syscall_exit_table __weak SEC(".maps");

/* == pending syscalls =================================================== */

/*
 * What the kernel acted on during a syscall, kept by the hooks until it
 * returns. The key is the thread id, combined with the kind in the case of the
 * strings. If the maps are full, the programs make do with the arguments of
 * the syscall.
 */
#define MAX_PENDING_STRS 256
#define MAX_PENDING_ADDRS 1024

struct pending_str
{
  u8 str[PATH_BUF_LEN];
};

struct
{
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_PENDING_STRS);
  __type(key, u64);
  __type(value, struct pending_str);
} pending_strs __weak SEC(".maps");

union sockaddr_any
{
  u16 family;
  struct sockaddr_in in;
  struct sockaddr_in6 in6;
  struct sockaddr_un un;
};

struct
{
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_PENDING_ADDRS);
  __type(key, u32);
  __type(value, union sockaddr_any);
} pending_addrs __weak SEC(".maps");

#define MAX_PENDING_MOUNTS 256

struct pending_mount
{
  u64 flags;  /* MS_* */
  u64 source; /* where the kernel keeps the name of the source, or zero */
};

struct
{
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_PENDING_MOUNTS);
  __type(key, u32);
  __type(value, struct pending_mount);
} pending_mounts __weak SEC(".maps");

#define MAX_PENDING_OWNERS 256

/* The identifiers are the ones of the host. */
struct pending_owner
{
  u32 uid;
  u32 gid;
};

struct
{
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_PENDING_OWNERS);
  __type(key, u32);
  __type(value, struct pending_owner);
} pending_owners __weak SEC(".maps");

#define MAX_PENDING_REGIONS 1024

struct pending_region
{
  u64 file;    /* where the kernel keeps the mapped file, or zero */
  u32 protect; /* PROT_* */
  u32 pad;
};

struct
{
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_PENDING_REGIONS);
  __type(key, u32);
  __type(value, struct pending_region);
} pending_regions __weak SEC(".maps");

#define MAX_PENDING_CALLSTACKS 256
#define PENDING_CALLSTACK_LEN 4096 /* power of two */

/*
 * The callstack of a task that is about to execute a program. The key is its
 * address in the kernel, because a thread that isn't the main one gets another
 * pid on the way.
 */
struct pending_callstack
{
  u16 len;
  u16 flags; /* enum event_flags */
  u8 data[PENDING_CALLSTACK_LEN - 2 * sizeof(u16)];
};

struct
{
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_PENDING_CALLSTACKS);
  __type(key, u64);
  __type(value, struct pending_callstack);
} pending_callstacks __weak SEC(".maps");

/* == DNS lookups ======================================================== */

/*
 * The lookups that wait for a reply. The records are complete, except that
 * they claim there has been none. A lookup that finds no room is reported at
 * once, so nobody can hide one behind many others.
 */
#define MAX_DNS_LOOKUPS 2048
/* Exceeds the size of all records without answers. */
#define DNS_LOOKUP_LEN 416

struct dns_lookup_key
{
  u64 socket;             /* cookie of the socket */
  struct in6_addr server; /* zero unless the socket may talk to several */
  u64 id;                 /* of the message */
};

struct dns_lookup
{
  union
  {
    struct event_hdr hdr;
    u8 record[DNS_LOOKUP_LEN];
  };
};

struct
{
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_DNS_LOOKUPS);
  __type(key, struct dns_lookup_key);
  __type(value, struct dns_lookup);
} dns_lookups __weak SEC(".maps");

/*
 * The task that last pointed a socket at the port of a DNS server, and where
 * to. By the time a packet leaves, it may be on its way to another address or
 * port, and another task may be the current one.
 */
struct dns_client
{
  struct event_hdr hdr;
  struct task_ctx task;
  struct in6_addr server;
};

struct
{
  __uint(type, BPF_MAP_TYPE_SK_STORAGE);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __type(key, int);
  __type(value, struct dns_client);
} dns_clients __weak SEC(".maps");

/* == verifier =========================================================== */

/*
 * Always zero, but the verifier doesn't know that. A value it is added to is
 * unknown to the verifier as well, which keeps it from following paths that
 * differ in nothing but the value.
 *
 * The context of a bpf_loop callback must not start with known values either,
 * unless they stay the same. Kernels before 6.6 examine the callback only
 * once, and remove the code that these values never reach.
 */
u32 zero __weak;

#endif /* MAPS_H */
