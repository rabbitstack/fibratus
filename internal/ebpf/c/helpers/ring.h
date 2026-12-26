#ifndef RING_H
#define RING_H

#include <definitions/events.h>
#include <helpers/common.h>
#include <helpers/record.h>
#include <maps/maps.h>

/*
 * ring.h -- emit records of a fixed size.
 *
 * The size is known at compile time, so the parameters are written in place
 * into the reservation of the ring buffer. Records with strings go through
 * arena.h.
 */

struct ring
{
  void *data;
  u32 pos; /* offset of the next parameter */
};

/*
 * Reserves room for a record with the given size of the parameters and fills
 * in everything that precedes them. Returns false if the event is unwanted, or
 * if it is lost because the ring buffer is full. The memory is not
 * initialized, so all parameters have to be stored.
 */
static __always_inline bool ring__reserve_event(struct ring *ring,
                                                struct task_struct *task,
                                                enum event_type type, u16 nr,
                                                s64 ret, const u32 size)
{
  const enum event_policy policy = maps__get_policy(type);
  const u32 len                  = RECORD_PREFIX_LEN + size;
  struct event_hdr *hdr;

  if (policy == POLICY_DROP)
    return false;

  ring->pos  = RECORD_PREFIX_LEN;
  ring->data = NULL;
  if (maps__has_room(type))
    ring->data = bpf_ringbuf_reserve(&events, len, 0);
  if (!ring->data)
  {
    stats__ringbuf_full(type);
    return false;
  }

  hdr = ring->data;
  record__init_header(hdr, task, type, nr, ret, len);
  if (policy == POLICY_STATE)
    hdr->flags = EVT_FLAG_STATE;
  record__init_task(ring->data + sizeof(*hdr), task);
  return true;
}

static __always_inline void ring__submit_event(struct ring *ring)
{
  const struct event_hdr *hdr = ring->data;

  bpf_ringbuf_submit(ring->data, maps__wakeup_flags(hdr->ts));
}

/* Each function appends exactly one parameter. */
#define DEFINE_RING_STORE(type)                                               \
  static __always_inline void ring__store_##type##_param(struct ring *ring,   \
                                                         type param)          \
  {                                                                           \
    *(type *)(ring->data + ring->pos) = param;                                \
    ring->pos += sizeof(param);                                               \
  }

DEFINE_RING_STORE(u32)
DEFINE_RING_STORE(s32)
DEFINE_RING_STORE(u64)

#endif /* RING_H */
