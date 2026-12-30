#ifndef EDGE_FILTER_H
#define EDGE_FILTER_H

#include <linux/types.h>

// Host byte order except IP addresses, which are network order with the
// last 12 bytes zero for IPv4. Both tables belong to a single netns.
struct edge_listener {
    __u32 ifindex;
    __u16 port;
    __u8 ip_version;
    __u8 protocol;
    __u8 destination[16];
};

struct edge_source {
    struct edge_listener listener;
    __u8 address[16];
};

enum edge_action { EDGE_OBSERVE = 1, EDGE_ENFORCE = 2 };

struct edge_policy {
    __u64 generation;
    __u64 until_boot_ns;
    __u32 action;
    __u32 reserved;
};

struct edge_deny {
    __u64 generation;
    __u64 prev_generation;
    __u64 until_boot_ns;
};

struct edge_counts {
    __u64 observed;
    __u64 dropped;
};

#endif
