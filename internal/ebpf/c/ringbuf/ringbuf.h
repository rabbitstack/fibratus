#pragma once

struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 8 << 20); } events SEC(".maps");

static __always_inline void hdr_init(struct evt_hdr *h, __u16 type, __u32 len, __u8 ver)
{
	h->ts = bpf_ktime_get_boot_ns();
	h->len = len;
	h->type = type;
	h->version = ver;
	h->_pad0 = 0;
	h->cpu = bpf_get_smp_processor_id();
	h->flags = 0;
	h->_pad1 = 0;
}

/* Declares `var`, reserves sizeof(ctype), fills the header, returns 0 on failure. */
#define EVT_NEW(var, ctype, etype)                                        \
	ctype *var = bpf_ringbuf_reserve(&events, sizeof(ctype), 0);      \
	if (!var) { stats_inc(STAT_DROP_RINGBUF); return 0; }             \
	hdr_init(&var->hdr, etype, sizeof(ctype), etype##_VERSION)

#define EVT_SUBMIT(var) bpf_ringbuf_submit(var, 0)
#define EVT_DISCARD(var) do { bpf_ringbuf_discard(var, 0); stats_inc(STAT_DISCARD); } while (0)


#define EVT_MAX_SIZE   (1 << 15)          /* 32 KiB, power of two */
#define EVT_ARENA_MASK (EVT_MAX_SIZE - 1)
#define EVT_BLOB_MAX   4096

struct evt_scratch { __u8 buf[EVT_MAX_SIZE]; };

struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, 1);
	 __type(key, __u32); __type(value, struct evt_scratch); } evt_build SEC(".maps");

struct builder { struct evt_scratch *s; __u32 pos; __u16 flags; };

static __always_inline int builder_init(struct builder *b, __u32 body_size,
					__u16 type, __u8 ver)
{
	__u32 zero = 0;
	b->s = bpf_map_lookup_elem(&evt_build, &zero);
	if (!b->s)
		return 0;
	b->pos = body_size;   /* arena starts right after the body */
	b->flags = 0;
	hdr_init((struct evt_hdr *)b->s->buf, type, 0, ver);
	return 1;
}

static __always_inline struct blob_ref
builder_str(struct builder *b, const void *src, bool user)
{
	struct blob_ref r = {};
	__u32 pos = b->pos & EVT_ARENA_MASK;
	long n;

	if (pos + EVT_BLOB_MAX > EVT_MAX_SIZE) {
		b->flags |= EVT_F_TRUNCATED;
		return r;
	}
	n = user ? bpf_probe_read_user_str(&b->s->buf[pos], EVT_BLOB_MAX, src)
		 : bpf_probe_read_kernel_str(&b->s->buf[pos], EVT_BLOB_MAX, src);
	if (n <= 0) {
		b->flags |= EVT_F_PARTIAL;
		return r;
	}
	r.off = (__u16)pos;
	r.len = (__u16)n;            /* includes the NUL */
	b->pos = pos + (__u32)n;
	return r;
}

static __always_inline long builder_submit(struct builder *b)
{
	struct evt_hdr *h = (struct evt_hdr *)b->s->buf;
	__u32 len = b->pos & EVT_ARENA_MASK;

	h->len = len;
	h->flags |= b->flags;
	return bpf_ringbuf_output(&events, b->s->buf, len, 0);
}

struct sc_args {
	__u16 type;      /* which member is valid */
	__u16 _pad;
	__u32 syscall_id;
	union {
		struct { __u64 flags; } clone;
		struct { __s32 dfd; __u32 mode; __u64 flags; const char *path; } openat;
		struct { const char *path; const char *const *argv; } execve;
		struct { __s32 fd; const void *addr; __u32 addrlen; } connect;
	};
};

struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 16384);
	 __type(key, __u64); __type(value, struct sc_args); } sc_args SEC(".maps");

static __always_inline int sc_args_store(struct sc_args *a)
{
	__u64 key = bpf_get_current_pid_tgid();
	return bpf_map_update_elem(&sc_args, &key, a, BPF_ANY);
}

/* Returns the entry only if it was stored by the same syscall type. */
static __always_inline struct sc_args *sc_args_peek(__u16 type)
{
	__u64 key = bpf_get_current_pid_tgid();
	struct sc_args *a = bpf_map_lookup_elem(&sc_args, &key);
	return (a && a->type == type) ? a : NULL;
}

static __always_inline void sc_args_drop(void)
{
	__u64 key = bpf_get_current_pid_tgid();
	bpf_map_delete_elem(&sc_args, &key);
}
