#ifndef ARENA_H
#define ARENA_H

#include <definitions/events.h>
#include <helpers/common.h>
#include <helpers/record.h>
#include <maps/maps.h>

/*
 * arena.h -- assemble and emit records of a variable size.
 *
 * The parameters come first. The header and the task context are only filled
 * in when the record is submitted, so a record that turns out to be unwanted
 * costs little.
 *
 * Every arena__store_* function appends exactly one parameter, even if its
 * value can't be read. Skipping a parameter would shift everything behind it
 * and corrupt the record on the decoding side.
 */

#define USER_PAGE_SIZE 4096

/* == acquisition ======================================================== */

static __always_inline struct arena *arena__try_get(u32 slot)
{
  struct arena *arena = maps__get_arena(slot);

  if (!arena || __sync_val_compare_and_swap(&arena->in_use, 0, 1))
    return NULL;
  arena->slot      = slot;
  arena->pos       = RECORD_PREFIX_LEN;
  arena->task_info = 0;
  arena->flags     = 0;
  return arena;
}

/* Returns an arena, or NULL if all of this CPU are taken. */
static __always_inline struct arena *arena__acquire(void)
{
  u32 slot            = 1 + bpf_get_smp_processor_id() * ARENAS_PER_CPU;
  struct arena *arena = arena__try_get(slot);

  return arena ? arena : arena__try_get(slot + 1);
}

/*
 * Returns an arena that is ready to accept the parameters of the event. It
 * must be handed to arena__submit_event() or arena__put(). There is none if
 * the event is unwanted, or if it is lost for the lack of room.
 */
static __always_inline struct arena *arena__get(enum event_type type)
{
  const enum event_policy policy = maps__get_policy(type);
  struct arena *arena;

  if (policy == POLICY_DROP)
    return NULL;
  /* an event that can still be rejected isn't lost yet */
  if (policy != POLICY_FILTER && !maps__has_room(type))
  {
    stats__ringbuf_full(type);
    return NULL;
  }
  arena = arena__acquire();
  if (!arena)
    stats__arena_busy(type);
  return arena;
}

static __always_inline void arena__put(struct arena *arena)
{
  __sync_lock_test_and_set(&arena->in_use, 0);
}

/* == submission ========================================================= */

/* Fills in everything that precedes the parameters. Returns the total size. */
static __always_inline u32 arena__finalize(struct arena *arena,
                                           struct task_struct *task,
                                           enum event_type type, u16 nr,
                                           s64 ret)
{
  u32 len = arena->pos;

  record__init_header(&arena->hdr, task, type, nr, ret, len);
  record__init_task(&arena->task, task);
  arena->hdr.task_info = arena->task_info;
  arena->hdr.flags     = arena->flags;
  return len;
}

/*
 * Copies the record into the ring buffer and releases the arena. The header
 * may be altered between arena__finalize() and this call.
 */
static __always_inline void arena__output(struct arena *arena,
                                          enum event_type type, u32 len)
{
  barrier_var(len);
  if (len > ARENA_SIZE || !maps__has_room(type)
      || bpf_ringbuf_output(&events,
                            arena->data,
                            len,
                            maps__wakeup_flags(arena->hdr.ts)))
    stats__ringbuf_full(type);

  arena__put(arena);
}

/* Completes the record of the event and submits it. */
static __always_inline void arena__submit_event(struct arena *arena,
                                                struct task_struct *task,
                                                enum event_type type, u16 nr,
                                                s64 ret)
{
  arena__output(arena, type, arena__finalize(arena, task, type, nr, ret));
}

/* == scalars ============================================================ */

/*
 * Offset of the next write. The parameters of any record add up to less than
 * ARENA_SIZE, so the mask never alters the value. It only makes the bound
 * visible to the verifier.
 */
static __always_inline u32 arena__pos(struct arena *arena)
{
  u32 pos = arena->pos;

  barrier_var(pos);
  return pos & (ARENA_SIZE - 1);
}

/*
 * The parameters are not aligned, which is fine on x86-64. The compiler would
 * store them byte by byte if it knew, hence the detour through a void pointer.
 */
#define DEFINE_ARENA_STORE(type)                                              \
  static __always_inline void                                                 \
  arena__store_##type##_param(struct arena *arena, type param)                \
  {                                                                           \
    u32 pos   = arena__pos(arena);                                            \
    void *dst = &arena->data[pos];                                            \
                                                                              \
    *(type *)dst = param;                                                     \
    arena->pos   = pos + sizeof(param);                                       \
  }

DEFINE_ARENA_STORE(u16)
DEFINE_ARENA_STORE(u32)
DEFINE_ARENA_STORE(s32)
DEFINE_ARENA_STORE(u64)

/* == strings ============================================================ */

static __always_inline void arena__store_empty_param(struct arena *arena)
{
  u32 pos = arena__pos(arena);

  arena->data[pos] = '\0';
  arena->pos       = pos + 1;
}

/*
 * Accounts for a string that a helper has written at `pos`, given the return
 * value of the helper. An empty string takes the place of an unreadable one.
 */
static __always_inline void arena__commit_str(struct arena *arena, u32 pos,
                                              long n, const u32 cap)
{
  if (n <= 0)
  {
    arena->flags |= EVT_FLAG_UNREADABLE;
    arena__store_empty_param(arena);
    return;
  }
  if (n == cap)
    arena->flags |= EVT_FLAG_TRUNCATED;
  arena->pos = pos + (u32)n;
}

/* Appends the NUL-terminated string found at the user address. */
static __always_inline void arena__store_user_str_param(struct arena *arena,
                                                        u64 ptr)
{
  u32 pos = arena__pos(arena);

  if (!ptr)
  {
    arena__store_empty_param(arena);
    return;
  }
  arena__commit_str(arena,
                    pos,
                    bpf_probe_read_user_str(&arena->data[pos],
                                            PATH_BUF_LEN,
                                            (const void *)ptr),
                    PATH_BUF_LEN);
}

/*
 * Appends the NUL-terminated string found at the kernel address. The kernel
 * never deals with longer ones than PATH_BUF_LEN, so they are not truncated.
 */
static __always_inline void arena__store_kernel_str_param(struct arena *arena,
                                                          const void *str)
{
  u32 pos = arena__pos(arena);

  arena__commit_str(arena,
                    pos,
                    bpf_probe_read_kernel_str(&arena->data[pos],
                                              PATH_BUF_LEN,
                                              str),
                    PATH_BUF_LEN + 1);
}

/*
 * Same as above, but cuts the string if it exceeds the size, including NUL.
 * The string may be absent.
 */
static __always_inline void arena__store_kernel_strn_param(struct arena *arena,
                                                           const void *str,
                                                           const u32 cap)
{
  u32 pos = arena__pos(arena);

  if (!str)
  {
    arena__store_empty_param(arena);
    return;
  }
  arena__commit_str(arena,
                    pos,
                    bpf_probe_read_kernel_str(&arena->data[pos], cap, str),
                    cap);
}

/* == blobs ============================================================== */

/* Reserves room for the length and returns the position of the content. */
static __always_inline u32 arena__begin_blob(struct arena *arena)
{
  arena__store_u16_param(arena, 0);
  return arena->pos;
}

/* Fills in the length of the blob whose content starts at `pos`. */
static __always_inline void arena__end_blob(struct arena *arena, u32 pos)
{
  u16 len = arena->pos - pos;
  void *dst;

  pos -= sizeof(len);
  barrier_var(pos);
  dst         = &arena->data[pos & (ARENA_SIZE - 1)];
  *(u16 *)dst = len;
}

/*
 * Appends the user memory between start and end, such as the argument and
 * environment areas of a process. It is read page by page, so a page that
 * can't be read doesn't cost the ones in front of it.
 *
 * If `remote` is set, the memory belongs to the given task instead of the
 * current one. Only sleepable programs may ask for that.
 */
static __always_inline void
arena__store_user_range_param(struct arena *arena, struct task_struct *task,
                              u64 start, u64 end, const u32 cap,
                              const bool remote)
{
  u32 blob  = arena__begin_blob(arena);
  u32 total = 0;
  u32 done  = 0;
  int i;

  if (start && end > start)
  {
    if (end - start > cap)
    {
      arena->flags |= EVT_FLAG_TRUNCATED;
      total = cap;
    }
    else
      total = end - start;
  }

  /* an unaligned area spans one page more than its size suggests */
  for (i = 0; i < cap / USER_PAGE_SIZE + 1; i++)
  {
    u64 addr  = start + done;
    u32 chunk = USER_PAGE_SIZE - (addr & (USER_PAGE_SIZE - 1));
    u32 pos;
    long err;

    if (done >= total)
      break;
    if (chunk > total - done)
      chunk = total - done;
    pos = arena__pos(arena);
    /*
     * Never alters the value, which is between one and the size of a page. A
     * comparison wouldn't do, since kernels before 6.6 forget its outcome if
     * the compiler moves the value to the stack.
     */
    barrier_var(chunk);
    chunk = ((chunk - 1) & (USER_PAGE_SIZE - 1)) + 1;

    if (remote)
      err = bpf_copy_from_user_task(&arena->data[pos],
                                    chunk,
                                    (const void *)addr,
                                    task,
                                    0);
    else
      err = bpf_probe_read_user(&arena->data[pos], chunk, (const void *)addr);
    if (err)
    {
      arena->flags |= EVT_FLAG_UNREADABLE;
      break;
    }
    arena->pos = pos + chunk;
    done += chunk;
  }

  arena__end_blob(arena, blob);
}

#endif /* ARENA_H */
