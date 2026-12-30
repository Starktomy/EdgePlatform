// Early filtering for explicitly dedicated web listeners only. No blanket
// source bans, connection state, L7 decisions, redirects or packet rewriting.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "edge_filter.h"

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct edge_listener);
    __type(value, struct edge_policy);
} edge_listeners SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct edge_source);
    __type(value, struct edge_deny);
} edge_denies SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct edge_counts);
} edge_counts SEC(".maps");

SEC("xdp")
int edge_filter(struct xdp_md *ctx)
{
    void *end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = (void *)(long)ctx->data;
    if ((void *)(eth + 1) > end)
        return XDP_PASS;

    __u16 h_proto = eth->h_proto;
    void *nh = (void *)(eth + 1);
    // Strip up to 2 802.1Q / 802.1AD VLAN tags.
#pragma unroll
    for (int i = 0; i < 2; i++) {
        if (h_proto != bpf_htons(ETH_P_8021Q) && h_proto != bpf_htons(ETH_P_8021AD))
            break;
        if (nh + 4 > end)
            return XDP_PASS;
        h_proto = *(__u16 *)(nh + 2);
        nh += 4;
    }

    struct edge_source key = {};
    key.listener.ifindex = ctx->ingress_ifindex;
    void *payload;
    __u32 length;
    if (h_proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = nh;
        if ((void *)(ip + 1) > end || ip->version != 4 || ip->ihl < 5 ||
            (ip->frag_off & bpf_htons(0x3fff)))
            return XDP_PASS;
        __u32 ihl = (__u32)ip->ihl * 4u;
        __u32 total = bpf_ntohs(ip->tot_len);
        // Linux 6.1 can lose the scalar bounds after the endian conversion.
        // Compare lengths without adding a packet-supplied offset to a pointer.
        if (ihl < sizeof(*ip) || ihl > 60 || total < ihl ||
            total > (__u64)(end - (void *)ip))
            return XDP_PASS;
        length = total - ihl;
        payload = (void *)ip + ihl;
        if (payload > end)
            return XDP_PASS;
        key.listener.ip_version = 4;
        key.listener.protocol = ip->protocol;
        __builtin_memcpy(key.address, &ip->saddr, 4);
        __builtin_memcpy(key.listener.destination, &ip->daddr, 4);
    } else if (h_proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip = nh;
        if ((void *)(ip + 1) > end || ip->version != 6)
            return XDP_PASS;
        payload = ip + 1;
        length = bpf_ntohs(ip->payload_len);
        if (length > (__u64)(end - payload))
            return XDP_PASS;
        __u8 nexthdr = ip->nexthdr;
#pragma unroll
        for (int i = 0; i < 4; i++) {
            if (nexthdr != 0 && nexthdr != 43 && nexthdr != 60)
                break;
            if (payload + 8 > end || length < 8)
                return XDP_PASS;
            __u8 next = *(__u8 *)payload;
            __u32 ext_len = ((__u32)(*(__u8 *)(payload + 1)) + 1u) * 8u;
            if (ext_len > length || payload + ext_len > end)
                return XDP_PASS;
            nexthdr = next;
            payload += ext_len;
            length -= ext_len;
        }
        key.listener.ip_version = 6;
        key.listener.protocol = nexthdr;
        __builtin_memcpy(key.address, &ip->saddr, 16);
        __builtin_memcpy(key.listener.destination, &ip->daddr, 16);
    } else {
        return XDP_PASS;
    }

    // For TCP, limit this stage to initial SYNs. Established flows and
    // nontrivial packet layouts remain subject to the stateful firewall.
    if (key.listener.protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = payload;
        if ((void *)(tcp + 1) > end || length < sizeof(*tcp) ||
            tcp->doff < 5 || tcp->doff * 4u > length ||
            !tcp->syn || tcp->ack || tcp->rst || tcp->fin)
            return XDP_PASS;
        key.listener.port = bpf_ntohs(tcp->dest);
        if (key.listener.port != 80 && key.listener.port != 443)
            return XDP_PASS;
    } else if (key.listener.protocol == IPPROTO_UDP) {
        struct udphdr *udp = payload;
        if ((void *)(udp + 1) > end || length < sizeof(*udp))
            return XDP_PASS;
        __u16 ulen = bpf_ntohs(udp->len);
        if (ulen < sizeof(*udp) || ulen > length || udp->dest != bpf_htons(443))
            return XDP_PASS;
        key.listener.port = 443;
    } else {
        return XDP_PASS;
    }

    struct edge_policy *policy = bpf_map_lookup_elem(&edge_listeners, &key.listener);
    if (!policy || !policy->generation || policy->reserved)
        return XDP_PASS;
    struct edge_deny *deny = bpf_map_lookup_elem(&edge_denies, &key);
    if (!deny || (deny->generation != policy->generation &&
                  (!deny->prev_generation || deny->prev_generation != policy->generation)))
        return XDP_PASS;
    __u64 now = bpf_ktime_get_boot_ns();
    if (now >= policy->until_boot_ns || now >= deny->until_boot_ns)
        return XDP_PASS;

    __u32 index = 0;
    struct edge_counts *counts = bpf_map_lookup_elem(&edge_counts, &index);
    if (policy->action == EDGE_ENFORCE) {
        if (counts)
            counts->dropped++;
        return XDP_DROP;
    }
    if (counts && policy->action == EDGE_OBSERVE)
        counts->observed++;
    return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
