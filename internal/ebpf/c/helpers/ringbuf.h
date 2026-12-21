#ifndef RINGBUF_H
#define RINGBUF_H

#include <definitions/events.h>
#include <helpers/context.h>
#include <maps/maps.h>

/*
 * ringbuf.h -- emit fixed-size events.
 *
 * The size is known at compile time, so the parameters are written in place
 * into the ring buffer reservation. Events with strings go through arena.h.
 */

/**
 * @brief Reserve room for a fixed-size event and fill in the header and the
 * task context.
 *
 * @return pointer to the parameters, or NULL if the ring buffer is full. The
 * memory is uninitialized, so every byte has to be written, padding included.
 */
static __always_inline void *
ringbuf__reserve_and_store(struct task_struct *task, event_type type, s64 ret,
                           u32 evt_len)
{
  u32 len = shared_size__prefix() + evt_len;
  void *reserved;

  stats__account_attempt(type);

  reserved = bpf_ringbuf_reserve(maps__get_ringbuf_map(), len, 0);
  if (!reserved)
  {
    stats__account_drop(type);
    return NULL;
  }

  init__event_header(reserved, task, type, ret, len);
  init__task_ctx(reserved + sizeof(struct event_hdr), task);

  return reserved + shared_size__prefix();
}

/**
 * @brief Submit the event returned by ringbuf__reserve_and_store().
 */
static __always_inline void ringbuf__submit_event(void *evt)
{
  bpf_ringbuf_submit(evt - shared_size__prefix(), 0);
}

#endif /* RINGBUF_H */
