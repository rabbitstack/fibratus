#ifndef ARENA_H
#define ARENA_H

#include <definitions/events.h>
#include <helpers/common.h>
#include <helpers/context.h>
#include <maps/maps.h>

/*
 * arena.h -- assemble and emit variable-size events.
 *
 * Every arena__store_* function appends exactly one parameter, even if its
 * value can't be read. Skipping a parameter would shift everything behind it
 * and corrupt the event on the decoding side.
 */

#define USER_PAGE_SIZE 4096

/* Offset of the next write. The parameters of any event add up to less than
 * ARENA_SIZE, so the mask never alters the value. It only makes the bound
 * visible to the verifier. */
static __always_inline u32 arena__pos(struct arena *arena)
{
  u32 pos = arena->pos;

  barrier_var(pos);
  return pos & (ARENA_SIZE - 1);
}

static __always_inline void arena__set_flag(struct arena *arena, u32 flag)
{
  arena->hdr.flags |= flag;
}

/* == acquisition ======================================================== */

static __always_inline struct arena *arena__try_get(u32 slot)
{
  struct arena *arena = maps__get_arena(slot);

  if (!arena || __sync_val_compare_and_swap(&arena->in_use, 0, 1))
    return NULL;
  arena->slot = slot;
  arena->pos  = 0;
  return arena;
}

static __always_inline void arena__put(struct arena *arena)
{
  __sync_lock_test_and_set(&arena->in_use, 0);
}

static __always_inline void arena__init(struct arena *arena,
                                        struct task_struct *task,
                                        event_type type, s64 ret)
{
  init__event_header(&arena->hdr, task, type, ret, 0);
  init__task_ctx(&arena->task, task);
  arena->pos = shared_size__prefix();
}

/**
 * @brief Start a variable-size event about the given task.
 *
 * @return the arena ready to accept parameters, or NULL if none is available.
 * It must be handed to arena__submit_event().
 */
static __always_inline struct arena *
arena__get_and_store(struct task_struct *task, event_type type, s64 ret)
{
  u32 slot = 1 + bpf_get_smp_processor_id() * ARENAS_PER_CPU;
  struct arena *arena;

  stats__account_attempt(type);

  arena = arena__try_get(slot);
  if (!arena)
    arena = arena__try_get(slot + 1);
  if (!arena)
  {
    stats__account_arena_busy();
    return NULL;
  }

  arena__init(arena, task, type, ret);
  return arena;
}

/* Patch the final length into the header and return it. */
static __always_inline u32 arena__finalize(struct arena *arena)
{
  u32 len = arena->pos;

  arena->hdr.len = len;
  return len;
}

/**
 * @brief Copy the event into the ring buffer and release the arena.
 */
static __always_inline void arena__submit_event(struct arena *arena)
{
  u32 type = arena->hdr.type;
  u32 len  = arena__finalize(arena);

  barrier_var(len);
  if (len > ARENA_SIZE
      || bpf_ringbuf_output(maps__get_ringbuf_map(), arena->data, len, 0))
    stats__account_drop(type);

  arena__put(arena);
}

/* == scalars ============================================================ */

#define DEFINE_ARENA_STORE(name, type)                                        \
  static __always_inline void                                                 \
  arena__store_##name##_param(struct arena *arena, type param)                \
  {                                                                           \
    u32 pos = arena__pos(arena);                                              \
    __builtin_memcpy(&arena->data[pos], &param, sizeof(param));               \
    arena->pos = pos + sizeof(param);                                         \
  }

DEFINE_ARENA_STORE(u16, u16)
DEFINE_ARENA_STORE(u32, u32)
DEFINE_ARENA_STORE(s32, s32)
DEFINE_ARENA_STORE(u64, u64)

/* == strings ============================================================ */

static __always_inline void arena__store_empty_param(struct arena *arena)
{
  u32 pos = arena__pos(arena);

  arena->data[pos] = '\0';
  arena->pos       = pos + 1;
}

/**
 * @brief Append the NUL-terminated string at a user address.
 */
static __always_inline void arena__store_user_str_param(struct arena *arena,
                                                        unsigned long ptr)
{
  u32 pos = arena__pos(arena);
  long n  = 0;

  if (ptr)
    n = bpf_probe_read_user_str(&arena->data[pos],
                                PATH_BUF_LEN,
                                (const void *)ptr);

  if (n <= 0)
  {
    if (n < 0)
      arena__set_flag(arena, EVT_FLAG_UNREADABLE);
    arena__store_empty_param(arena);
    return;
  }
  if (n == PATH_BUF_LEN)
    arena__set_flag(arena, EVT_FLAG_TRUNCATED);
  arena->pos = pos + (u32)n;
}

/* == blobs ============================================================== */

/**
 * @brief Append the user memory between start and end, such as the argument
 * and environment areas of a process. It is read page by page, so a page that
 * can't be read doesn't cost the ones in front of it.
 *
 * @param remote if set, the memory belongs to the given task instead of the
 * current one. Only sleepable programs may ask for that.
 */
static __always_inline void
arena__store_user_range_param(struct arena *arena, struct task_struct *task,
                              u64 start, u64 end, const u32 cap,
                              const bool remote)
{
  u32 len_pos = arena__pos(arena);
  u32 total   = 0;
  u32 done    = 0;
  int i;

  arena__store_u32_param(arena, 0); /* patched below */

  if (start && end > start)
  {
    if (end - start > cap)
    {
      arena__set_flag(arena, EVT_FLAG_TRUNCATED);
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
    barrier_var(chunk);
    if (chunk == 0 || chunk > USER_PAGE_SIZE)
      break;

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
      arena__set_flag(arena, EVT_FLAG_UNREADABLE);
      break;
    }
    arena->pos = pos + chunk;
    done += chunk;
  }

  __builtin_memcpy(&arena->data[len_pos], &done, sizeof(done));
}

#endif /* ARENA_H */
