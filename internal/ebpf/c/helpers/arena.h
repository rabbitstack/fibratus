#ifndef PUSH_DATA_H
#define PUSH_DATA_H

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "events.h"
#include "helpers/base/maps.h"

/*
 * push_data.h -- push raw data into buffers.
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
#define CHECK_ARENA_SPACE(pos, write_size) \
	((pos) > (u16)(ARENA_SIZE - (write_size)) ? (u16)(ARENA_SIZE - (write_size)) : (pos))

/**
 * @brief Copy a fixed-size value into the arena at the current
 * payload_pos, advancing it by `sizeof(param)`.
 */
#define PUSH_FIXED_SIZE_PARAM(arena, param)                                         \
	do {                                                                          \
		u16 __pos = CHECK_ARENA_SPACE((arena)->payload_pos, sizeof(param)); \
		__builtin_memcpy(&(arena)->data[__pos], &(param), sizeof(param));    \
		(arena)->payload_pos = __pos + sizeof(param);                       \
	} while (0)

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
static __always_inline u16 push__user_charbuf(struct arena *arena, unsigned long ptr, u16 max_len)
{
	u16 pos = CHECK_ARENA_SPACE(arena->payload_pos, max_len);
	long n = bpf_probe_read_user_str(&arena->data[pos], max_len, (void *)ptr);

	if (n <= 0)
		return 0;

	arena->payload_pos = pos + n;
	return (u16)n;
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
static __always_inline struct arena *variable_size_event__start(enum event_type type, s64 ret)
{
	struct arena *arena = arena__get();

	if (!arena)
		return NULL;

	arena->type = type;

	event_header__fill((struct event_hdr *)arena->data, type, ret, 0 /* patched in on submit */);
	task_ctx__fill((struct task_ctx *)(arena->data + sizeof(struct event_hdr)));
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
static __always_inline void variable_size_event__submit(struct arena *arena)
{
	struct event_hdr *hdr = (struct event_hdr *)arena->data;
	void *reserved;
	u16 len = arena->payload_pos;

	hdr->len = len;

	stats__account_attempt(arena->type);

	/* Every helpers/base/push_data.h write already clamps its own
	 * offset via CHECK_ARENA_SPACE, so `len` can never actually
	 * exceed ARENA_SIZE -- but bpf_ringbuf_reserve()'s size argument
	 * has to be provably bounded to the verifier's own satisfaction,
	 * not just ours, hence the explicit check here immediately before
	 * the call. */
	if (len > ARENA_SIZE) {
		arena__put(arena);
		return;
	}

	reserved = bpf_ringbuf_reserve(maps__get_ringbuf_map(), len, 0);
	if (!reserved) {
		stats__account_drop(arena->type);
		arena__put(arena);
		return;
	}

	__builtin_memcpy(reserved, arena->data, len);

	bpf_ringbuf_submit(reserved, 0);
	arena__put(arena);
}

#ifndef ARENA_H
#define ARENA_H

#include "vmlinux.h"
#include "events.h"
#include "helpers/base/maps.h"
#include "helpers/base/push_data.h"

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

	arena->in_use = 1;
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

static __always_inline void arena__store_u8_param(struct arena *arena, u8 param)
{
	PUSH_FIXED_SIZE_PARAM(arena, param);
}

static __always_inline void arena__store_u32_param(struct arena *arena, u32 param)
{
	PUSH_FIXED_SIZE_PARAM(arena, param);
}

static __always_inline void arena__store_s32_param(struct arena *arena, s32 param)
{
	PUSH_FIXED_SIZE_PARAM(arena, param);
}

static __always_inline void arena__store_u64_param(struct arena *arena, u64 param)
{
	PUSH_FIXED_SIZE_PARAM(arena, param);
}

static __always_inline void arena__store_s64_param(struct arena *arena, s64 param)
{
	PUSH_FIXED_SIZE_PARAM(arena, param);
}

/**
 * @brief Copy a NUL-terminated userspace string into the arena,
 * truncated to `max_len`.
 *
 * @return bytes copied including the NUL terminator, or 0 on failure/empty
 */
static __always_inline u16 arena__store_charbuf_param(struct arena *arena, unsigned long ptr, u16 max_len)
{
	return push__user_charbuf(arena, ptr, max_len);
}

#endif /* ARENA_H */


/*
 * BPF_F_USER_STACK / BPF_F_USER_BUILD_ID ought to come from vmlinux.h's
 * BTF-derived dump of the kernel's own `enum` for these flags (the
 * same way every other kernel constant in this driver arrives -- no
 * raw uapi headers), but fall back to the known values if a given
 * kernel's BTF happens not to surface them, rather than fail the build.
 */
#ifndef BPF_F_USER_STACK
#define BPF_F_USER_STACK (1ULL << 8)
#endif
#ifndef BPF_F_USER_BUILD_ID
#define BPF_F_USER_BUILD_ID (1ULL << 11)
#endif

/*
 * The kernel's own `struct bpf_stack_build_id` (see the
 * BPF_F_USER_BUILD_ID case of bpf_get_stack() in the kernel source) --
 * redeclared here under our own name rather than relying on it coming
 * through vmlinux.h, since unlike the flag constants above there's no
 * cheap `#ifndef` fallback for a whole struct. bpf_get_stack() only
 * cares about the byte layout it writes, not what we call the type, so
 * this works regardless of whether vmlinux.h happens to expose the
 * kernel's own name for it. Fixed at 32 bytes by the kernel's uapi
 * (`status` doesn't need explicit padding before the union -- 4 + 20
 * lands on an 8-byte boundary already).
 */
#define BUILD_ID_SIZE 20

struct stack_build_id_entry {
	s32 status;               /* BPF_STACK_BUILD_ID_{EMPTY,VALID,IP}, kernel-defined */
	u8  build_id[BUILD_ID_SIZE];
	u64 value;                 /* file-relative offset if status == VALID,
	                             * raw virtual address if status == IP */
};

/**
 * @brief Capture the current user-space call stack into the arena, as
 * a self-describing [u16 byte_len][byte_len bytes] block, advancing
 * payload_pos past the whole thing -- see the wire-format comment next
 * to EVT_FLAG_STACK_BUILD_ID in include/events.h for the two possible
 * entry shapes this can produce.
 *
 * Tries the build-ID variant (BPF_F_USER_BUILD_ID) first: entries come
 * back as `struct stack_build_id_entry`, resolved by the kernel while
 * the mapping is still guaranteed live, immune to both ASLR and the
 * process having already exited by the time userspace symbolizes it.
 * Falls back to plain virtual addresses only if that call itself fails
 * outright (a negative return -- typically an older kernel that
 * doesn't recognize the flag), not per-frame: a per-frame build-ID
 * miss is already handled *inside* the kernel helper by writing that
 * one frame's raw IP with status BPF_STACK_BUILD_ID_IP instead, which
 * is why there's no per-frame fallback logic here.
 *
 * @param ctx the calling program's own raw_tracepoint context --
 *            bpf_get_stack() derives the unwind starting point from it
 * @param max_frames cap on frames captured
 * @param used_build_id set to 1 if the entries are struct
 *                       stack_build_id_entry, 0 if they're raw u64s
 * @return bytes of stack data written (excluding the length prefix
 *         itself), 0 on failure or an empty stack
 */
static __always_inline u16 push__user_stack(struct arena *arena, void *ctx, u16 max_frames, u8 *used_build_id)
{
	u16 max_bytes = max_frames * sizeof(struct stack_build_id_entry);
	u16 pos = CHECK_ARENA_SPACE(arena->payload_pos, sizeof(u16) + max_bytes);
	u16 data_pos = pos + sizeof(u16);
	long n = bpf_get_stack(ctx, &arena->data[data_pos], max_bytes, BPF_F_USER_STACK | BPF_F_USER_BUILD_ID);
	u16 nbytes;

	if (n > 0) {
		nbytes = (u16)n;
		*used_build_id = 1;
	} else {
		/* Kernel rejected the build-ID variant outright -- recompute
		 * the clamp for the much smaller raw-address record size
		 * rather than reusing pos/data_pos above, which were sized
		 * for stack_build_id_entry entries. */
		max_bytes = max_frames * sizeof(u64);
		pos = CHECK_ARENA_SPACE(arena->payload_pos, sizeof(u16) + max_bytes);
		data_pos = pos + sizeof(u16);
		n = bpf_get_stack(ctx, &arena->data[data_pos], max_bytes, BPF_F_USER_STACK);
		nbytes = (n > 0) ? (u16)n : 0;
		*used_build_id = 0;
	}

	__builtin_memcpy(&arena->data[pos], &nbytes, sizeof(nbytes));
	arena->payload_pos = data_pos + nbytes;

	return nbytes;
}

#endif /* PUSH_DATA_H */
