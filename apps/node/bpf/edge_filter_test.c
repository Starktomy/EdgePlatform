// Test in the kernel with BPF_PROG_RUN. Never attach, pin, or transmit.
#include <arpa/inet.h>
#include <assert.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "edge_filter.h"

static int program, listeners, denies;
static __u64 deadline;
static unsigned cases;

static void run(const void *packet, size_t len, __u32 verdict)
{
    struct xdp_md ctx = { .ingress_ifindex = if_nametoindex("lo"), .data_end = len };
    assert(ctx.ingress_ifindex);
    LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = packet, .data_size_in = len,
                .ctx_in = &ctx, .ctx_size_in = sizeof(ctx), .repeat = 1);
    assert(bpf_prog_test_run_opts(program, &opts) == 0);
    assert(opts.retval == verdict);
    cases++;
}

static void update(int fd, const void *key, const void *value)
{
    assert(bpf_map_update_elem(fd, key, value, BPF_ANY) == 0);
}

static void check(int version, int proto)
{
    // Leave two bytes before Ethernet for aligned IP and transport headers.
    _Alignas(8) unsigned char buf[128] = {};
    struct ethhdr *eth = (void *)(buf + 2);
    void *ip = eth + 1;
    size_t len = proto == IPPROTO_TCP ? sizeof(struct tcphdr) : sizeof(struct udphdr);
    struct edge_source key = { .listener = {if_nametoindex("lo"), 443, version, proto, {0}} };
    void *transport;
    if (version == 4) {
        eth->h_proto = htons(ETH_P_IP);
        struct iphdr *h = ip;
        h->version = 4;
        h->ihl = 5;
        h->protocol = proto;
        h->tot_len = htons(len + sizeof(*h));
        assert(inet_pton(AF_INET, "192.0.2.7", &h->saddr) == 1);
        assert(inet_pton(AF_INET, "198.51.100.2", &h->daddr) == 1);
        memcpy(key.address, &h->saddr, 4);
        memcpy(key.listener.destination, &h->daddr, 4);
        transport = h + 1;
    } else {
        eth->h_proto = htons(ETH_P_IPV6);
        struct ipv6hdr *h = ip;
        h->version = 6;
        h->nexthdr = proto;
        h->payload_len = htons(len);
        assert(inet_pton(AF_INET6, "2001:db8::7", &h->saddr) == 1);
        assert(inet_pton(AF_INET6, "2001:db8:1::2", &h->daddr) == 1);
        memcpy(key.address, &h->saddr, 16);
        memcpy(key.listener.destination, &h->daddr, 16);
        transport = h + 1;
    }
    size_t size = (unsigned char *)transport - (unsigned char *)eth + len;
    if (proto == IPPROTO_TCP) {
        struct tcphdr *tcp = transport;
        tcp->syn = 1;
        tcp->doff = 5;
        tcp->dest = htons(443);
    } else {
        struct udphdr *udp = transport;
        udp->len = htons(len);
        udp->dest = htons(443);
    }
    struct edge_policy policy = {4, deadline, EDGE_OBSERVE, 0};
    struct edge_deny deny = { .generation = 4, .until_boot_ns = deadline };
    run(eth, size, XDP_PASS);
    update(denies, &key, &deny);
    run(eth, size, XDP_PASS);
    update(listeners, &key.listener, &policy);
    run(eth, size, XDP_PASS);
    policy.action = EDGE_ENFORCE;
    update(listeners, &key.listener, &policy);
    run(eth, size, XDP_DROP);
    run(eth, size - 1, XDP_PASS);
    if (proto == IPPROTO_TCP) {
        struct tcphdr *tcp = transport;
        tcp->ack = 1;
        run(eth, size, XDP_PASS);
        tcp->ack = 0;
        tcp->dest = htons(179);
        run(eth, size, XDP_PASS);
        tcp->dest = htons(22);
        run(eth, size, XDP_PASS);
        tcp->dest = htons(443);
    } else {
        struct udphdr *udp = transport;
        udp->dest = htons(51820);
        run(eth, size, XDP_PASS);
        udp->dest = htons(443);
    }
    if (version == 4) {
        struct iphdr *h = ip;
        h->tot_len = htons(65535);
        run(eth, size, XDP_PASS);
        h->tot_len = htons(len + sizeof(*h));
        h->frag_off = htons(0x2000);
        run(eth, size, XDP_PASS);
        h->frag_off = 0;
        h->saddr ^= 1;
        run(eth, size, XDP_PASS);
        h->saddr ^= 1;
    } else {
        struct ipv6hdr *h = ip;
        h->payload_len = htons(65535);
        run(eth, size, XDP_PASS);
        h->payload_len = htons(len);
        h->nexthdr = IPPROTO_FRAGMENT;
        run(eth, size, XDP_PASS);
        h->nexthdr = proto;
        h->daddr.s6_addr[15] ^= 1;
        run(eth, size, XDP_PASS);
        h->daddr.s6_addr[15] ^= 1;
    }
    deny.generation++;
    update(denies, &key, &deny);
    run(eth, size, XDP_PASS);
    // A retained deny must apply on both sides of the listener switch.
    deny.prev_generation = policy.generation;
    update(denies, &key, &deny);
    run(eth, size, XDP_DROP);
    deny.until_boot_ns = 1;
    update(denies, &key, &deny);
    run(eth, size, XDP_PASS);
    policy.generation = deny.generation;
    update(listeners, &key.listener, &policy);
    deny.until_boot_ns = deadline;
    update(denies, &key, &deny);
    run(eth, size, XDP_DROP);
    deny.until_boot_ns = 1;
    update(denies, &key, &deny);
    run(eth, size, XDP_PASS);
    deny.until_boot_ns = deadline;
    update(denies, &key, &deny);
    policy.until_boot_ns = 1;
    update(listeners, &key.listener, &policy);
    run(eth, size, XDP_PASS);
}

int main(int argc, char **argv)
{
    assert(argc == 2);
    struct timespec now;
    assert(clock_gettime(CLOCK_BOOTTIME, &now) == 0);
    deadline = (now.tv_sec + 120ULL) * 1000000000;
    struct bpf_object *obj = bpf_object__open_file(argv[1], NULL);
    assert(obj && bpf_object__load(obj) == 0);
    program = bpf_program__fd(bpf_object__find_program_by_name(obj, "edge_filter"));
    listeners = bpf_object__find_map_fd_by_name(obj, "edge_listeners");
    denies = bpf_object__find_map_fd_by_name(obj, "edge_denies");
    check(4, IPPROTO_TCP);
    check(4, IPPROTO_UDP);
    check(6, IPPROTO_TCP);
    check(6, IPPROTO_UDP);
    int n = libbpf_num_possible_cpus();
    assert(n > 0);
    struct edge_counts *counts = calloc(n, sizeof(*counts));
    int zero = 0;
    assert(counts && bpf_map_lookup_elem(bpf_object__find_map_fd_by_name(obj, "edge_counts"), &zero, counts) == 0);
    unsigned long long observed = 0, dropped = 0;
    for (int i = 0; i < n; i++) {
        observed += counts[i].observed;
        dropped += counts[i].dropped;
    }
    assert(observed == 4 && dropped == 12);
    free(counts);
    bpf_object__close(obj);
    printf("PASS: %u in-kernel packet tests, %llu observed and %llu dropped, no attachment\n", cases, observed, dropped);
}
