/*
 * dns.bpf.c -- DNS lookups
 *
 * A lookup consists of a query and its reply, which the programs see as the
 * packets pass by the socket. The record is assembled when the query leaves,
 * because that is when the kernel knows who asks. It is reported when the
 * reply arrives, or after a while if there is none.
 *
 * Every query yields one event, even if it is sent again for the lack of a
 * reply. There are blind spots. Messages are not recognized if they are
 * encrypted, spread across TCP segments or sent to another port.
 */

#include <helpers/arena.h>
#include <helpers/common.h>
#include <helpers/dns.h>
#include <helpers/packet.h>
#include <helpers/preempt.h>
#include <helpers/record.h>
#include <helpers/sock.h>
#include <helpers/syscall.h>
#include <helpers/task.h>
#include <maps/maps.h>

/* How long to wait for the reply. Resolvers give up after the same time. */
#define DNS_TIMEOUT (5ULL * 1000 * 1000 * 1000) /* ns */

/* The messages a TCP segment or a batch of UDP packets can carry. */
#define DNS_MAX_MESSAGES 16

/* What the reply decides: the response code and the size of the answers. */
#define DNS_OUTCOME_LEN (sizeof(s32) + sizeof(u16))

_Static_assert(RECORD_PREFIX_LEN + DNS_NAME_LEN + 1 + 2 * sizeof(u16)
                       + 2 * (sizeof(struct in6_addr) + sizeof(u16))
                       + DNS_OUTCOME_LEN
                   <= DNS_LOOKUP_LEN,
               "dns_lookup size");

/* == clients ============================================================ */

/*
 * Remembers who points the socket at a DNS server. That is no use if the
 * packet tells the same, but it may not. An address of the host is often
 * redirected to another port, for example to the DNS server of the container
 * runtime.
 */
static __always_inline int dns__note_client(struct bpf_sock_addr *ctx,
                                            const bool ipv6)
{
  struct task_struct *task;
  struct dns_client *client;

  if (ctx->user_port != bpf_htons(DNS_PORT))
    return 1;
  client = bpf_sk_storage_get(&dns_clients,
                              ctx->sk,
                              NULL,
                              BPF_SK_STORAGE_GET_F_CREATE);
  if (!client)
    return 1;
  task = bpf_get_current_task_btf();
  record__init_header(&client->hdr, task, EVT_DNS, 0, 0, 0);
  record__init_task(&client->task, task);
  __builtin_memset(&client->server, 0, sizeof(client->server));
  if (ipv6)
  {
    client->server.in6_u.u6_addr32[0] = ctx->user_ip6[0];
    client->server.in6_u.u6_addr32[1] = ctx->user_ip6[1];
    client->server.in6_u.u6_addr32[2] = ctx->user_ip6[2];
    client->server.in6_u.u6_addr32[3] = ctx->user_ip6[3];
  }
  else
    client->server.in6_u.u6_addr32[0] = ctx->user_ip4;
  return 1;
}

SEC("cgroup/connect4")
int dns_connect4(struct bpf_sock_addr *ctx)
{
  return dns__note_client(ctx, false);
}

SEC("cgroup/connect6")
int dns_connect6(struct bpf_sock_addr *ctx)
{
  return dns__note_client(ctx, true);
}

SEC("cgroup/sendmsg4")
int dns_sendmsg4(struct bpf_sock_addr *ctx)
{
  return dns__note_client(ctx, false);
}

SEC("cgroup/sendmsg6")
int dns_sendmsg6(struct bpf_sock_addr *ctx)
{
  return dns__note_client(ctx, true);
}

/* The definition of the lock varies, and this is all that matters of it. */
struct sock___lock
{
  struct
  {
    int owned;
  } sk_lock;
} __attribute__((preserve_access_index));

/*
 * Whether the current task sends the packet. TCP may hold it back until an
 * acknowledgement arrives, no matter who is running then. The socket isn't
 * locked by anyone in that case. Firewalls in user space can also delay a
 * packet, which goes on its way when they return the verdict through a netlink
 * socket.
 */
static __always_inline bool dns__is_sender(struct task_struct *task,
                                           struct bpf_sock *sk, u8 protocol)
{
  struct pt_regs *regs = (struct pt_regs *)bpf_task_pt_regs(task);
  struct syscall sc
      = { .task = task, .regs = regs, .ia32 = in_ia32_syscall(task) };
  struct sock *other;

  if (task->flags & PF_KTHREAD)
    return false;
  if (protocol == IPPROTO_TCP)
  {
    struct tcp_sock *tcp = bpf_skc_to_tcp_sock(sk);

    return tcp && BPF_CORE_READ((struct sock___lock *)tcp, sk_lock.owned);
  }
  other = extract__sock(extract__file(task, sock__arg(&sc, 0)));
  return !other || sock__family(other) != AF_NETLINK;
}

/* == lookups ============================================================ */

/* Completes a record whose parameters are in place and submits it. */
static __always_inline void dns__submit(struct arena *arena)
{
  arena->hdr.ts  = bpf_ktime_get_boot_ns();
  arena->hdr.len = arena->pos;
  arena->hdr.cpu = bpf_get_smp_processor_id();
  arena->hdr.flags |= arena->flags;
  arena__output(arena, EVT_DNS, arena->pos);
}

/*
 * Moves the lookup to the arena. Returns false if somebody else has been
 * faster.
 */
static __always_inline bool dns__claim(struct arena *arena,
                                       const struct dns_lookup_key *key,
                                       const struct dns_lookup *lookup)
{
  bpf_probe_read_kernel(arena->data, sizeof(*lookup), lookup);
  arena->pos = arena->hdr.len;
  return !bpf_map_delete_elem(&dns_lookups, key);
}

/* Reports a lookup that has got no reply. */
static __always_inline void dns__give_up(const struct dns_lookup_key *key,
                                         const struct dns_lookup *lookup)
{
  struct arena *arena = arena__acquire();

  if (!arena)
    return; /* it is still on hold, so it is going to be found again */
  if (dns__claim(arena, key, lookup))
    dns__submit(arena);
  else
    arena__put(arena);
}

static __always_inline bool same_addr(const struct in6_addr *a,
                                      const struct in6_addr *b)
{
  const u64 *x = (const void *)a;
  const u64 *y = (const void *)b;

  return x[0] == y[0] && x[1] == y[1];
}

/* Puts the query at `pos` on hold until the reply arrives. */
__noinline int dns__handle_query(struct __sk_buff *skb, struct packet *packet,
                                 u32 pos, u32 len)
{
  preempt__guard();
  struct task_struct *task  = bpf_get_current_task_btf();
  struct dns_lookup_key key = {};
  struct bpf_sock *sk       = skb->sk;
  const struct dns_lookup *last;
  struct dns_client *client;
  struct dns_header header;
  struct arena *arena;
  bool is_sender;
  u32 next;

  if (!sk || !packet || len < sizeof(header)
      || bpf_skb_load_bytes(skb, pos, &header, sizeof(header)))
    return 0;
  if (header.flags & bpf_htons(DNS_FLAG_REPLY | DNS_OPCODE)
      || header.questions != bpf_htons(1))
    return 0;

  client    = bpf_sk_storage_get(&dns_clients, sk, NULL, 0);
  is_sender = dns__is_sender(task, sk, packet->protocol);
  if (!is_sender && !client)
    return 0;

  key.socket = bpf_get_socket_cookie(skb);
  key.id     = header.id;
  /*
   * A socket without a peer may ask several servers at once. The reply comes
   * from the address the client has used, which is unknown if it is
   * translated.
   */
  if (!sk->dst_port && client && same_addr(&client->server, &packet->dst.addr))
    key.server = packet->dst.addr;
  /* The query is sent again. If there is a reply, it belongs to this one. */
  last = bpf_map_lookup_elem(&dns_lookups, &key);
  if (last)
    dns__give_up(&key, last);

  arena = arena__get(EVT_DNS);
  if (!arena)
    return 0;
  if (is_sender)
  {
    record__init_header(&arena->hdr, task, EVT_DNS, 0, 0, 0);
    record__init_task(&arena->task, task);
  }
  else
  {
    arena->hdr  = client->hdr;
    arena->task = client->task;
  }
  if (!report_sensor && arena->hdr.pid == sensor.tgid)
    goto discard;

  /* === Parameter 1: name ================================================= */
  len  = dns__load(arena, skb, pos, len);
  next = dns__store_name(arena, sizeof(header), len);
  if (!next)
  {
    /* it is malformed, but part of it is better than nothing */
    arena->flags |= EVT_FLAG_TRUNCATED;
    next = dns__skip_name(arena, sizeof(header), len);
  }
  if (!next || next + 4 > len)
    goto discard;
  dns__store_char(arena, '\0');

  /* === Parameter 2: rr =================================================== */
  arena__store_u16_param(arena, dns__u16(arena, next));

  /* === Parameter 3: sock_family ========================================== */
  arena__store_u16_param(arena, packet->family);

  /* === Parameters 4 and 5: net_dip, net_dport ============================ */
  arena__store_endpoint_params(arena, packet->family, &packet->dst);

  /* === Parameters 6 and 7: net_sip, net_sport ============================ */
  arena__store_endpoint_params(arena, packet->family, &packet->src);

  /* === Parameter 8: rcode ================================================ */
  arena__store_s32_param(arena, -1);

  /* === Parameter 9: answers ============================================== */
  arena__end_blob(arena, arena__begin_blob(arena));

  arena->hdr.ts  = bpf_ktime_get_boot_ns();
  arena->hdr.len = arena->pos;
  arena->hdr.flags |= arena->flags;
  if (bpf_map_update_elem(&dns_lookups, &key, arena->data, BPF_NOEXIST))
  {
    dns__submit(arena); /* there is no room */
    return 0;
  }
discard:
  arena__put(arena);
  return 0;
}

/* Reports the lookup that the message at `pos` is the reply to. */
__noinline int dns__handle_reply(struct __sk_buff *skb, struct packet *packet,
                                 u32 pos, u32 len)
{
  preempt__guard();
  struct dns_lookup_key key       = {};
  struct bpf_sock *sk             = skb->sk;
  const struct dns_lookup *lookup = NULL;
  struct dns_header header;
  struct arena *arena;

  if (!sk || !packet || len < sizeof(header)
      || bpf_skb_load_bytes(skb, pos, &header, sizeof(header))
      || !(header.flags & bpf_htons(DNS_FLAG_REPLY)))
    return 0;

  key.socket = bpf_get_socket_cookie(skb);
  key.id     = header.id;
  if (!sk->dst_port)
  {
    key.server = packet->src.addr;
    lookup     = bpf_map_lookup_elem(&dns_lookups, &key);
  }
  if (!lookup)
  {
    __builtin_memset(&key.server, 0, sizeof(key.server));
    lookup = bpf_map_lookup_elem(&dns_lookups, &key);
  }
  if (!lookup)
    return 0;

  /* without an arena, the lookup is going to be reported when it expires */
  arena = arena__acquire();
  if (!arena)
    return 0;
  if (!dns__claim(arena, &key, lookup))
  {
    arena__put(arena);
    return 0;
  }
  arena->pos -= DNS_OUTCOME_LEN;
  if (header.flags & bpf_htons(DNS_FLAG_TRUNCATED))
    arena->flags |= EVT_FLAG_TRUNCATED;

  /* === Parameter 8: rcode ================================================ */
  arena__store_s32_param(arena, bpf_ntohs(header.flags) & DNS_RCODE);

  /* === Parameter 9: answers ============================================== */
  dns__store_answers_param(arena, dns__load(arena, skb, pos, len));

  dns__submit(arena);
  return 0;
}

/* == packets ============================================================ */

/*
 * Examines a packet that leaves or enters the socket. This happens for every
 * packet on the host, so the ones that have nothing to do with DNS are sorted
 * out as early as possible.
 */
static __always_inline void dns__inspect(struct __sk_buff *skb,
                                         const bool egress)
{
  struct bpf_sock *sk  = skb->sk;
  struct packet packet = {};
  u32 offset           = 0;
  __be16 ports[2];
  u8 protocol;
  int i;

  if (!sk)
    return;
  protocol = packet__protocol(skb, &offset);
  if (protocol != IPPROTO_UDP && protocol != IPPROTO_TCP)
    return;
  if (sk->dst_port != bpf_htons(DNS_PORT))
  {
    /* connected UDP sockets can still send to another address */
    if (protocol == IPPROTO_TCP
        || bpf_skb_load_bytes(skb, offset, ports, sizeof(ports)))
      return;
    if (ports[egress] != bpf_htons(DNS_PORT)
        && !bpf_sk_storage_get(&dns_clients, sk, NULL, 0))
      return;
  }
  if (!packet__parse(skb, &packet, protocol, offset))
    return;

  for (i = 0; i < DNS_MAX_MESSAGES && packet.payload < skb->len; i++)
  {
    u32 len = skb->gso_size;
    u32 left;

    if (protocol == IPPROTO_TCP)
    {
      __be16 prefix; /* the size of the message */

      if (bpf_skb_load_bytes(skb, packet.payload, &prefix, sizeof(prefix)))
        return;
      len = bpf_ntohs(prefix);
      packet.payload += sizeof(prefix);
      if (!len)
        continue;
    }
    /* the last packet of a batch is shorter, and the segment may end early */
    left = skb->len - packet.payload;
    if (!len || len > left)
      len = left;

    if (egress)
      dns__handle_query(skb, &packet, packet.payload, len);
    else
      dns__handle_reply(skb, &packet, packet.payload, len);
    packet.payload += len;
  }
}

SEC("cgroup_skb/egress")
int dns_egress(struct __sk_buff *skb)
{
  dns__inspect(skb, true);
  return 1;
}

SEC("cgroup_skb/ingress")
int dns_ingress(struct __sk_buff *skb)
{
  dns__inspect(skb, false);
  return 1;
}

/* == expiry ============================================================= */

static long dns__expire(struct bpf_map *map, const struct dns_lookup_key *key,
                        const struct dns_lookup *lookup, const u64 *now)
{
  preempt__guard();

  /* the lookup may be newer than `now` */
  if (lookup->hdr.ts + DNS_TIMEOUT <= *now)
    dns__give_up(key, lookup);
  return 0;
}

/* Reports the lookups that have waited too long. Userspace runs it often. */
SEC("syscall")
int dns_expire_lookups(void *ctx)
{
  u64 now = bpf_ktime_get_boot_ns();

  bpf_for_each_map_elem(&dns_lookups, dns__expire, &now, 0);
  return 0;
}
