#ifndef ARENA_H
#define ARENA_H

// clang-format off
#include <definitions/vmlinux.h>
// clang-format on
#include <bpf/bpf_helpers.h>
#include <definitions/events.h>
#include <helpers/context.h>
#include <maps/maps.h>

/*
 * arena.h -- push raw data into map buffers.
 *
 * `arena->data` is a fixed-size array, and the BPF verifier needs a
 * statically provable bound on every offset we write into it -- plain
 * `arena->payload_pos` isn't enough on its own, because the verifier
 * has no way to see that we never let it grow past ARENA_SIZE just by
 * looking at how it's incremented in a dozen different call sites.
 * CHECK_ARENA_SPACE clamps the offset so every write is provably
 * in-bounds; if `payload_pos` ever legitimately ran past the end
 * (shouldn't happen -- v1's largest event, execve, tops out well under
 * ARENA_SIZE) the clamp makes us silently overwrite the last
 * `write_size` bytes rather than fault. Same trade-off as Falco's own
 * `CHECK_RINGBUF_SPACE` macro, just against the arena instead of a
 * direct ring buffer reservation.
 */
#define CHECK_ARENA_SPACE(pos, write_size)                                    \
  ((pos) > (u16)(ARENA_SIZE - (write_size))                                   \
       ? (u16)(ARENA_SIZE - (write_size))                                     \
       : (pos))

/**
 * @brief Copy a fixed-size value into the arena at the current
 * payload_pos, advancing it by `sizeof(param)`.
 */
#define PUSH_FIXED_SIZE_PARAM(arena, param)                                   \
  do                                                                          \
  {                                                                           \
    u16 __pos = CHECK_ARENA_SPACE((arena)->payload_pos, sizeof(param));       \
    __builtin_memcpy(&(arena)->data[__pos], &(param), sizeof(param));         \
    (arena)->payload_pos = __pos + sizeof(param);                             \
  }                                                                           \
  while (0)

/*
 * arena.h -- copy data into the arena.
 *
 * One `arena__store_*` function per field type an event body can
 * contain. Each wraps a helpers/base/push_data.h primitive; the split
 * exists so push_data.h stays a dumb byte-mover with no idea what a
 * "u32 param" or a "charbuf param" means, while this file is where that
 * vocabulary -- and the arena's get/put lifecycle -- lives.
 */

/**
 * @brief Acquire the per-CPU arena for building a new event, resetting
 * its write cursor to the start.
 *
 * @return the arena, or NULL if it's already in use (see the
 *         reentrancy note on `struct arena` in helpers/base/maps.h)
 */
static __always_inline struct arena *arena__get(void)
{
  struct arena *arena = maps__get_arena();

  if (!arena)
    return NULL;
  if (arena->in_use)
    return NULL;

  arena->in_use      = 1;
  arena->payload_pos = 0;
  return arena;
}

/**
 * @brief Release the arena acquired via arena__get(), whether or not
 * the event it was building actually got submitted.
 */
static __always_inline void arena__put(struct arena *arena)
{
  arena->in_use = 0;
}

static __always_inline void arena__store_u8_param(struct arena *arena,
                                                  u8 param)
{
  PUSH_FIXED_SIZE_PARAM(arena, param);
}

static __always_inline void arena__store_u32_param(struct arena *arena,
                                                   u32 param)
{
  PUSH_FIXED_SIZE_PARAM(arena, param);
}

static __always_inline void arena__store_s32_param(struct arena *arena,
                                                   s32 param)
{
  PUSH_FIXED_SIZE_PARAM(arena, param);
}

static __always_inline void arena__store_u64_param(struct arena *arena,
                                                   u64 param)
{
  PUSH_FIXED_SIZE_PARAM(arena, param);
}

static __always_inline void arena__store_s64_param(struct arena *arena,
                                                   s64 param)
{
  PUSH_FIXED_SIZE_PARAM(arena, param);
}

/**
 * @brief Copy a NUL-terminated userspace string into the arena,
 * truncated to `max_len`. Unlike PUSH_FIXED_SIZE_PARAM this doesn't pad
 * to `max_len` -- only the bytes `bpf_probe_read_user_str()` actually
 * copied (string contents + NUL) are written, which is what lets
 * multiple variable-length strings (execve's argv) be told apart on the
 * decode side purely by scanning for NUL bytes, no separate length
 * table required.
 *
 * @return bytes copied including the NUL terminator (>0), or 0 if the
 *         read failed or the string was empty
 */
static __always_inline u16 push__user_charbuf(struct arena *arena,
                                              unsigned long ptr, u16 max_len)
{
  u16 pos = CHECK_ARENA_SPACE(arena->payload_pos, max_len);
  long n  = bpf_probe_read_user_str(&arena->data[pos & (ARENA_SIZE - 1)],
                                    max_len,
                                    (void *)ptr);

  if (n < 0)
    return 0;

  /* Zero means we read an empty string so we push a `\0` and return 1 */
  if (n == 0)
  {
    *((char *)&arena->data[pos & (ARENA_SIZE - 1)]) = '\0';
    n                                               = 1;
  }

  arena->payload_pos = pos + n;
  return (u16)n;
}

/**
 * @brief Copy a NUL-terminated userspace string into the arena,
 * truncated to `max_len`.
 *
 * @return bytes copied including the NUL terminator, or 0 on failure/empty
 */
static __always_inline u16 arena__store_charbuf_param(struct arena *arena,
                                                      unsigned long ptr,
                                                      u16 max_len)
{
  return push__user_charbuf(arena, ptr, max_len);
}

/*
 * Real length (incl. NUL) of the string at `off`, measured with ONE
 * helper call into a large per-CPU buffer (no loop, so it is cheap for
 * the verifier). Returns 0 if unreadable or >= VEC_BUF_LEN.
 */
static __always_inline u64 vec__real_len(u64 off)
{
  struct vec *b;
  u32 zero = 0;
  long n;

  b = bpf_map_lookup_elem(maps__get_vec_scratch_map(), &zero);
  if (!b)
    return 0;

  n = bpf_probe_read_user_str(b->buf, VEC_BUF_LEN, (void *)off);
  if (n <= 0 || n >= VEC_BUF_LEN)
    return 0;
  return n;
}

/*
 * Writes: u8 count, then count NUL-terminated strings.
 *
 * Elements that fit in elem_len are stored as-is. For an over-long
 * element:
 *   drop_long == true : it is removed from the event and skipped, so the
 *                       remaining elements are still collected
 *   drop_long == false: it is kept cut to elem_len-1 chars
 * Either way the real length is used to resync `off`.
 */
static __always_inline void arena__store_vec_param(struct arena *arena,
                                                   u64 start, u64 end,
                                                   u16 elem_len, int max_count,
                                                   bool drop_long)
{
  bool truncated = false;
  bool dropped   = false;
  u64 off        = start;
  u16 count_pos;
  u8 count = 0;
  int i;

  count_pos = arena->payload_pos;
  arena__store_u8_param(arena, 0); /* placeholder, patched below */

  for (i = 0; i < max_count; i++)
  {
    u16 prev_pos, n;
    u64 real_len;

    if (off >= end)
      break;

    prev_pos = arena->payload_pos;
    n        = arena__store_charbuf_param(arena, off, elem_len);
    if (n == 0 || arena->payload_pos != (u16)(prev_pos + n))
    {
      truncated = true; /* read failed or arena clamp overwrote data */
      break;
    }

    if (n < elem_len) /* fits entirely */
    {
      count++;
      off += n;
      continue;
    }

    /* saturated: exact fit, or cut. One call tells us which. */
    real_len = vec__real_len(off);
    if (real_len == 0)
    {
      /* unmeasurable (>= VEC_BUF_LEN): cannot resync, stop here. */
      if (drop_long)
      {
        arena->payload_pos = prev_pos;
        dropped            = true;
      }
      else
        count++;
      truncated = true;
      break;
    }

    if (real_len > n) /* genuinely longer than elem_len */
    {
      if (drop_long)
      {
        arena->payload_pos = prev_pos; /* roll the cut copy back */
        dropped            = true;
      }
      else
      {
        count++;
        truncated = true;
      }
    }
    else
    {
      count++; /* exact fit */
    }
    off += real_len;
  }

  if (off < end)
    truncated = true; /* more left than we captured */

  if (count_pos < ARENA_SIZE)
    arena->data[count_pos] = count;

  if (truncated || dropped)
  {
    struct event_hdr *hdr = (struct event_hdr *)arena->data;

    if (truncated)
      hdr->flags |= EVT_FLAG_TRUNCATED;
    if (dropped)
      hdr->flags |= EVT_FLAG_PARAM_DROPPED;
  }
}

/**
 * @brief Start a variable-size event: acquire the per-CPU arena and
 * write the header + task_ctx at its front. task_ctx doesn't depend on
 * the body, so it's filled in immediately; the header's `len` is a
 * placeholder here, patched in by variable_size_event__submit() once
 * the body's final size is known.
 *
 * @return the arena, positioned right after task_ctx and ready for
 *         the caller's `arena__store_*` calls, or NULL if the arena
 *         is already in use
 */
static __always_inline struct arena *arena__get_and_store(event_type type,
                                                          s64 ret)
{
  struct arena *arena = arena__get();

  if (!arena)
    return NULL;

  arena->type = type;

  init__event_header((struct event_hdr *)arena->data,
                     type,
                     ret,
                     0 /* patched in on submit */);
  init__task_ctx((struct task_ctx *)(arena->data + sizeof(struct event_hdr)));
  arena->payload_pos = shared_size__prefix();

  return arena;
}

/**
 * @brief Finalize and submit an event started with
 * variable_size_event__start(): patches the real length into the
 * already-written header, reserves exactly that many bytes in the ring
 * buffer, copies the arena's contents across, and releases the arena
 * for reuse.
 */
static __always_inline void arena__submit_event(struct arena *arena)
{
  struct event_hdr *hdr = (struct event_hdr *)arena->data;
  void *reserved;
  u32 len = arena->payload_pos;

  hdr->len = len;

  // stats__account_attempt(arena->type);

  /* Every helpers/base/push_data.h write already clamps its own
   * offset via CHECK_ARENA_SPACE, so `len` can never actually
   * exceed ARENA_SIZE -- but bpf_ringbuf_reserve()'s size argument
   * has to be provably bounded to the verifier's own satisfaction,
   * not just ours, hence the explicit check here immediately before
   * the call. */
  if (len > ARENA_SIZE)
  {
    arena__put(arena);
    return;
  }

  if (bpf_ringbuf_output(maps__get_ringbuf_map(), arena->data, len, 0))
  {
    // stats__account_drop(arena->type);
  }

  arena__put(arena);
}

#endif /* ARENA_H */
