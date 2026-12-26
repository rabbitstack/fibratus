#ifndef PACKET_H
#define PACKET_H

#include <bpf/bpf_endian.h>
#include <helpers/common.h>
#include <helpers/sock.h>

/*
 * packet.h -- read the headers of a packet.
 *
 * The programs attached to a cgroup see the packets of its sockets from the IP
 * header on. They run before a packet is fragmented, or after it has been put
 * back together.
 */

/* The headers that the IPv6 header and the transport header can enclose. */
#define MAX_IPV6_EXTENSIONS 8

struct packet
{
  struct endpoint src;
  struct endpoint dst;
  u32 payload; /* offset of the data the packet carries */
  u16 family;
  u8 protocol;
};

static __always_inline u8 packet__skip_extensions(struct __sk_buff *skb,
                                                  u8 next, u32 *offset)
{
  struct
  {
    u8 next;
    u8 len; /* in units of 8 bytes, without the first one */
  } header;
  int i;

  for (i = 0; i < MAX_IPV6_EXTENSIONS; i++)
  {
    if (next != NEXTHDR_HOP && next != NEXTHDR_ROUTING && next != NEXTHDR_DEST)
      return next;
    if (bpf_skb_load_bytes(skb, *offset, &header, sizeof(header)))
      return 0;
    next = header.next;
    *offset += (header.len + 1) * 8;
  }
  return 0;
}

/*
 * Returns the transport protocol and the offset of its header. The protocol is
 * zero if the packet is malformed.
 */
static __always_inline u8 packet__protocol(struct __sk_buff *skb, u32 *offset)
{
  const void *data = (const void *)(long)skb->data;
  const void *end  = (const void *)(long)skb->data_end;

  if (skb->protocol == bpf_htons(ETH_P_IP))
  {
    const struct iphdr *ip = data;

    if ((const void *)(ip + 1) > end)
      return 0;
    *offset = ip->ihl * 4;
    return ip->protocol;
  }
  if (skb->protocol == bpf_htons(ETH_P_IPV6))
  {
    const struct ipv6hdr *ip = data;

    if ((const void *)(ip + 1) > end)
      return 0;
    *offset = sizeof(*ip);
    return packet__skip_extensions(skb, ip->nexthdr, offset);
  }
  return 0;
}

static __always_inline bool packet__load_addresses(struct __sk_buff *skb,
                                                   struct packet *packet)
{
  if (skb->protocol == bpf_htons(ETH_P_IP))
  {
    packet->family = AF_INET;
    return !bpf_skb_load_bytes(skb,
                               offsetof(struct iphdr, saddr),
                               &packet->src.addr,
                               sizeof(u32))
           && !bpf_skb_load_bytes(skb,
                                  offsetof(struct iphdr, daddr),
                                  &packet->dst.addr,
                                  sizeof(u32));
  }
  packet->family = AF_INET6;
  return !bpf_skb_load_bytes(skb,
                             offsetof(struct ipv6hdr, saddr),
                             &packet->src.addr,
                             sizeof(struct in6_addr))
         && !bpf_skb_load_bytes(skb,
                                offsetof(struct ipv6hdr, daddr),
                                &packet->dst.addr,
                                sizeof(struct in6_addr));
}

/*
 * Reads the headers of a TCP or UDP packet, given the protocol and the offset
 * of its header. The packet must be zeroed. Returns false if it is malformed.
 */
static __always_inline bool packet__parse(struct __sk_buff *skb,
                                          struct packet *packet, u8 protocol,
                                          u32 offset)
{
  __be16 ports[2];

  if (!packet__load_addresses(skb, packet)
      || bpf_skb_load_bytes(skb, offset, ports, sizeof(ports)))
    return false;
  packet->protocol = protocol;
  packet->src.port = bpf_ntohs(ports[0]);
  packet->dst.port = bpf_ntohs(ports[1]);

  if (protocol == IPPROTO_TCP)
  {
    u8 words; /* size of the header in the upper half */

    if (bpf_skb_load_bytes(skb, offset + 12, &words, sizeof(words)))
      return false;
    packet->payload = offset + (words >> 4) * 4;
  }
  else
    packet->payload = offset + sizeof(struct udphdr);
  return true;
}

#endif /* PACKET_H */
