#ifndef DNS_H
#define DNS_H

#include <bpf/bpf_endian.h>
#include <helpers/arena.h>
#include <helpers/common.h>

/*
 * dns.h -- decode DNS messages.
 *
 * The message is copied into the path buffer of the arena, and the parameters
 * are assembled next to it. All positions refer to the start of the message.
 * Whoever sent it is not to be trusted, so none of them is used unchecked.
 */

#define DNS_PORT 53
#define DNS_MESSAGE_LEN PATH_BUF_LEN /* bytes that are looked at */
#define DNS_NAME_LEN 255             /* longest name */
#define DNS_NAME_STEPS 512           /* its bytes, and as many jumps */
#define DNS_NAME_LABELS 128
#define DNS_MAX_ANSWERS 64
#define DNS_MAX_TEXTS 32

struct dns_header
{
  __be16 id;
  __be16 flags;
  __be16 questions;
  __be16 answers;
  __be16 authorities;
  __be16 additionals;
};

#define DNS_FLAG_REPLY 0x8000
#define DNS_OPCODE 0x7800
#define DNS_FLAG_TRUNCATED 0x0200
#define DNS_RCODE 0x000f

enum dns_type
{
  DNS_TYPE_A     = 1,
  DNS_TYPE_NS    = 2,
  DNS_TYPE_CNAME = 5,
  DNS_TYPE_PTR   = 12,
  DNS_TYPE_MX    = 15,
  DNS_TYPE_TXT   = 16,
  DNS_TYPE_AAAA  = 28,
  DNS_TYPE_SRV   = 33,
  DNS_TYPE_DNAME = 39,
};

/* == message ============================================================ */

/* Copies the message to the arena. Returns its size, or zero. */
static __always_inline u32 dns__load(struct arena *arena,
                                     struct __sk_buff *skb, u32 pos, u32 len)
{
  if (len > DNS_MESSAGE_LEN)
    len = DNS_MESSAGE_LEN;
  if (len < sizeof(struct dns_header))
    return 0;
  barrier_var(len);
  /* it stays the same, but older verifiers have forgotten the comparisons */
  len = ((len - 1) & (DNS_MESSAGE_LEN - 1)) + 1;
  return bpf_skb_load_bytes(skb, pos, arena->path, len) ? 0 : len;
}

static __always_inline const void *dns__at(const struct arena *arena, u32 pos)
{
  barrier_var(pos);
  return &arena->path[pos & (DNS_MESSAGE_LEN - 1)];
}

static __always_inline u8 dns__u8(const struct arena *arena, u32 pos)
{
  return *(const u8 *)dns__at(arena, pos);
}

static __always_inline u16 dns__u16(const struct arena *arena, u32 pos)
{
  return bpf_ntohs(*(const __be16 *)dns__at(arena, pos));
}

/* == names ============================================================== */

static __always_inline void dns__store_char(struct arena *arena, u8 c)
{
  u32 pos = arena__pos(arena);

  arena->data[pos] = c;
  arena->pos       = pos + 1;
}

struct dns_name
{
  struct arena *arena;
  u32 len;   /* of the message */
  u32 pos;   /* of the next byte */
  u32 end;   /* where the message goes on behind the name */
  u32 label; /* bytes left of the current label */
  u32 size;  /* characters stored so far */
  bool complete;
};

/* Examines the next byte of the name. Returns 1 to end the walk. */
static long dns__name_step(u32 i, struct dns_name *name)
{
  struct arena *arena = name->arena;
  const u32 pos       = name->pos;
  u8 c;

  if (pos >= name->len)
    return 1;
  c         = dns__u8(arena, pos);
  name->pos = pos + 1;

  if (name->label)
  {
    name->label--;
    /* a dot would pass for the end of the label */
    if (c < ' ' || c == 0x7f || c == '.')
      c = '?';
  }
  else if (!c)
  {
    if (!name->end)
      name->end = pos + 1;
    name->complete = true;
    return 1;
  }
  else if (c >= 0xc0)
  {
    /* the rest of the name is found elsewhere */
    if (pos + 1 >= name->len)
      return 1;
    if (!name->end)
      name->end = pos + 2;
    name->pos = dns__u16(arena, pos) & 0x3fff;
    return 0;
  }
  else if (c >= 0x40)
    return 1;
  else
  {
    name->label = c;
    if (!name->size)
      return 0;
    c = '.';
  }

  if (name->size >= DNS_NAME_LEN)
    return 1;
  /* the verifier would follow every size on its own if it knew the values */
  name->size += zero + 1;
  dns__store_char(arena, c);
  return 0;
}

/*
 * Appends the name at `pos` as text without a terminator. Returns where the
 * message goes on, or zero if the name is malformed.
 */
__noinline u32 dns__store_name(struct arena *arena, u32 pos, u32 len)
{
  struct dns_name name = {
    .arena = arena,
    .len   = len,
    .pos   = pos,
    .end   = zero,
    .label = zero,
    .size  = zero,
  };

  if (!arena)
    return 0; /* never happens, but the verifier insists on it */
  bpf_loop(DNS_NAME_STEPS, dns__name_step, &name, 0);
  if (!name.complete)
    return 0;
  if (!name.size)
    dns__store_char(arena, '.'); /* the root */
  return name.end;
}

/* Returns where the message goes on behind the name at `pos`, or zero. */
__noinline u32 dns__skip_name(const struct arena *arena, u32 pos, u32 len)
{
  int i;

  if (!arena)
    return 0;
  for (i = 0; i < DNS_NAME_LABELS && pos < len; i++)
  {
    const u8 c = dns__u8(arena, pos);

    if (!c)
      return pos + 1;
    if (c >= 0xc0)
      return pos + 2;
    if (c >= 0x40)
      return 0;
    pos += c + 1;
  }
  return 0;
}

/* == answers ============================================================ */

/* Appends the strings of a TXT record one after another. */
__noinline int dns__store_texts(struct arena *arena, u32 pos, u32 end)
{
  int i;

  if (!arena)
    return 0;
  for (i = 0; i < DNS_MAX_TEXTS && pos < end; i++)
  {
    const u32 dst = arena__pos(arena);
    u32 n         = dns__u8(arena, pos);

    if (n >= end - pos)
      break;
    barrier_var(n);
    n &= 0xff;
    bpf_probe_read_kernel(&arena->data[dst], n, dns__at(arena, pos + 1));
    arena->pos = dst + n;
    pos += n + 1;
  }
  if (pos < end)
    arena->flags |= EVT_FLAG_TRUNCATED;
  return 0;
}

/*
 * Appends the type and the data of a record, given where the data starts and
 * ends. Records of other types than the ones below are left out, and so are
 * malformed ones.
 */
static __always_inline void dns__store_answer(struct arena *arena, u16 type,
                                              u32 pos, u32 end, u32 len)
{
  const u32 start = arena->pos;
  u32 blob;

  arena__store_u16_param(arena, type);
  blob = arena__begin_blob(arena);
  switch (type)
  {
  case DNS_TYPE_A:
    if (end - pos != sizeof(u32))
      goto skip;
    arena__store_u32_param(arena, *(const u32 *)dns__at(arena, pos));
    break;
  case DNS_TYPE_AAAA:
    if (end - pos != sizeof(struct in6_addr))
      goto skip;
    arena__store_u64_param(arena, *(const u64 *)dns__at(arena, pos));
    arena__store_u64_param(arena, *(const u64 *)dns__at(arena, pos + 8));
    break;
  case DNS_TYPE_TXT:
    dns__store_texts(arena, pos, end);
    break;
  case DNS_TYPE_SRV: /* priority, weight and port come first */
  case DNS_TYPE_MX:  /* preference comes first */
    pos += type == DNS_TYPE_SRV ? 6 : 2;
    /* fall through */
  case DNS_TYPE_NS:
  case DNS_TYPE_CNAME:
  case DNS_TYPE_PTR:
  case DNS_TYPE_DNAME:
    if (!dns__store_name(arena, pos, len))
      goto skip;
    break;
  default:
    goto skip;
  }
  arena__end_blob(arena, blob);
  return;
skip:
  arena->pos = start;
}

struct dns_answers
{
  struct arena *arena;
  u32 len; /* of the message */
  u32 pos; /* of the next answer */
  u32 left;
};

/* Appends the next answer. Returns 1 if there is none or it is malformed. */
static long dns__answer_step(u32 i, struct dns_answers *answers)
{
  struct arena *arena = answers->arena;
  const u32 len       = answers->len;
  u32 pos, end;

  if (!answers->left)
    return 1;
  pos = dns__skip_name(arena, answers->pos, len);
  /* the type, the class, the time to live and the size of the data follow */
  if (!pos || pos + 10 > len)
    return 1;
  end = pos + 10 + dns__u16(arena, pos + 8);
  if (end > len)
    return 1;
  dns__store_answer(arena, dns__u16(arena, pos), pos + 10, end, len);
  answers->pos = end;
  answers->left--;
  return 0;
}

/* Appends the answers found behind the question, which every reply repeats. */
static __always_inline void dns__store_answers_param(struct arena *arena,
                                                     u32 len)
{
  const struct dns_header *header = (const void *)arena->path;
  struct dns_answers answers      = {
    .arena = arena,
    .len   = len,
    .pos   = dns__skip_name(arena, sizeof(*header), len),
    .left  = bpf_ntohs(header->answers),
  };
  u32 blob = arena__begin_blob(arena);

  if (answers.pos && header->questions == bpf_htons(1))
  {
    answers.pos += 4; /* the type and the class */
    bpf_loop(DNS_MAX_ANSWERS, dns__answer_step, &answers, 0);
  }
  if (answers.left)
    arena->flags |= EVT_FLAG_TRUNCATED;
  arena__end_blob(arena, blob);
}

#endif /* DNS_H */
