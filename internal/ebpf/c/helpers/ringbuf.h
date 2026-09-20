#ifndef FIXED_SIZE_EVENT_H
#define FIXED_SIZE_EVENT_H

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "events.h"
#include "helpers/base/maps.h"
#include "helpers/base/shared_size.h"
#include "helpers/base/stats.h"
#include "helpers/store/context.h"

/*
 * fixed_size_event.h -- programs that send a fixed-size event.
 *
 * For an event whose total size is known at compile time (no
 * runtime-length fields), there's no reason to stage it through the
 * arena first: reserve the final size directly, write into the
 * reservation in place, submit. `ptrace_x` and `mmap_x` both use this;
 * `open_x` and `execve_x` contain user strings and go through
 * helpers/interfaces/variable_size_event.h instead.
 *
 * Call-stack enrichment (helpers/store/callstack.h) isn't available
 * here, and can't be added later without changing which interface a
 * handler uses: stack depth is never known until it's captured, so it
 * can't be folded into a size that has to be known before the
 * reservation is made. A `ptrace_x`/`mmap_x`-shaped event that wants a
 * call stack has to be rebuilt on variable_size_event.h instead, the
 * same way execve_x is -- even though its own fields would otherwise
 * be perfectly fixed-size.
 */

/**
 * @brief Reserve room for a fixed-size event, fill in the header and
 * task_ctx, and hand back a pointer to where the caller should write
 * the body.
 *
 * @param type enum event_type being emitted
 * @param ret syscall return value
 * @param body_len sizeof() of the caller's body struct
 * @return pointer to the body region, or NULL if the ring buffer is full
 */
static __always_inline void *fixed_size_event__push(enum event_type type, s64 ret, u32 body_len)
{
	u32 len = shared_size__prefix() + body_len;
	void *reserved;

	stats__account_attempt(type);

	reserved = bpf_ringbuf_reserve(maps__get_ringbuf_map(), len, 0);
	if (!reserved) {
		stats__account_drop(type);
		return NULL;
	}

	event_header__fill(reserved, type, ret, len);
	task_ctx__fill(reserved + sizeof(struct event_hdr));

	return reserved + shared_size__prefix();
}

/**
 * @brief Submit a reservation obtained from fixed_size_event__push().
 * `body` is the pointer that function returned, not the reservation's
 * start -- this walks back to the header before submitting.
 */
static __always_inline void fixed_size_event__submit(void *body)
{
	bpf_ringbuf_submit(body - shared_size__prefix(), 0);
}

#endif /* FIXED_SIZE_EVENT_H */
