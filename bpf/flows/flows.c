/*
    Flows v2.
    Flow monitor: A Flow-metric generator using TC.

    This program can be hooked on to TC ingress/egress hook to monitor packets
    to/from an interface.

    Logic:
        1) Store flow information in a hash map.
        2) Periodically evict the entry from map from userspace.
        3) When the map is full/busy, we send the new flow entry to userspace via ringbuffer,
            until an entry is available.
*/
#include <vmlinux.h>
#include <bpf_helpers.h>
#include "configs.h"
#include "maps.h"

// Feature headers
#include "../common/filter.h"
#include "pkt_drops.h"
#include "dns_tracker.h"
#include "tls_tracker.h"
#include "rtt_tracker.h"
#include "network_events_monitoring.h"
#include "pkt_translation.h"
#include "ipsec.h"
#include "quic_tracker.h"

#define MISC_FLAGS_SSL_MISMATCH 0x01
#define OBSERVED_DIRECTION_BOTH 3

/*
 * bpf_cast_to_kern_ctx (kernel 6.3+) returns the real "struct sk_buff" behind the "struct __sk_buff"
 * UAPI view, so we can reach fields the view doesn't expose. It is a pure type cast: the verifier
 * rewrites the call into a register move, so it costs nothing at runtime.
 *
 * Declared weak on purpose: when the kfunc or kernel BTF is missing, the loader poisons the call,
 * and the program only loads because enable_netns_cookie == 0 makes it dead code.
 */
extern void *bpf_cast_to_kern_ctx(void *obj) __ksym __weak;

/*
 * Returns the network namespace cookie of the *device* this program is attached to.
 *
 * We deliberately do NOT use bpf_get_netns_cookie(skb): for TC programs that helper returns the
 * cookie of skb->sk, falling back to init_net when the skb carries no socket. On ingress there is
 * never a socket, so every ingress packet would be tagged with the host cookie regardless of the
 * namespace its device actually lives in, misattributing interfaces on secondary networks.
 */
static __always_inline u64 get_netns_cookie(struct __sk_buff *skb) {
    struct sk_buff *kskb = bpf_cast_to_kern_ctx(skb);
    if (kskb == NULL) {
        return 0;
    }
    struct net_device *dev = BPF_CORE_READ(kskb, dev);
    if (dev == NULL) {
        return 0;
    }
    return BPF_CORE_READ(dev, nd_net.net, net_cookie);
}

// return 0 on success, 1 if capacity reached
static __always_inline int add_observed_intf(flow_metrics *value, pkt_info *pkt, u32 if_index, u64 netns_cookie,
                                             u8 direction) {
    if (value->nb_observed_intf >= MAX_OBSERVED_INTERFACES) {
        return 1;
    }
    for (u8 i = 0; i < value->nb_observed_intf; i++) {
        if (value->observed_intf[i] == if_index && value->observed_netns_cookie[i] == netns_cookie) {
            if (value->observed_direction[i] != direction && value->observed_direction[i] != OBSERVED_DIRECTION_BOTH) {
                // Same interface seen on a different direction => mark as both directions
                value->observed_direction[i] = OBSERVED_DIRECTION_BOTH;
            }
            // Interface already seen -> skip
            return 0;
        }
    }
    value->observed_intf[value->nb_observed_intf] = if_index;
    value->observed_netns_cookie[value->nb_observed_intf] = netns_cookie;
    value->observed_direction[value->nb_observed_intf] = direction;
    value->nb_observed_intf++;
    return 0;
}

static __always_inline void update_existing_flow(flow_metrics *aggregate_flow, pkt_info *pkt, u64 len, u32 sampling,
                                                 u32 if_index, u64 netns_cookie, u8 direction, tls_info *tls) {
    // Count only packets seen from the same interface as previously to avoid duplicate counts.
    int maxReached = 0;
    bpf_spin_lock(&aggregate_flow->lock);
    if (aggregate_flow->if_index_first_seen == if_index && aggregate_flow->netns_cookie_first_seen == netns_cookie) {
        aggregate_flow->packets += 1;
        aggregate_flow->bytes += len;
        aggregate_flow->end_mono_time_ts = pkt->current_ts;
        aggregate_flow->flags |= pkt->flags;
        aggregate_flow->dscp = pkt->dscp;
        aggregate_flow->sampling = sampling;
        if (tls->hello_version > 0 && aggregate_flow->ssl_version != tls->hello_version) {
            if (aggregate_flow->ssl_version == 0) {
                aggregate_flow->ssl_version = tls->hello_version;
            } else {
                // Inconsistency: different client/server hello received with different versions
                aggregate_flow->misc_flags |= MISC_FLAGS_SSL_MISMATCH;
            }
        }
        if (tls->cipher_suite > 0 && tls->type == TLSTRACKER_BF_SERVER_HELLO) {
            aggregate_flow->tls_cipher_suite = tls->cipher_suite;
        }
        if (tls->key_share > 0 && tls->type == TLSTRACKER_BF_SERVER_HELLO) {
            aggregate_flow->tls_key_share = tls->key_share;
        }
        aggregate_flow->tls_types |= tls->type;
    } else if (if_index != 0) {
        // Only add info that we've seen this interface (we can also update end time & flags)
        aggregate_flow->end_mono_time_ts = pkt->current_ts;
        aggregate_flow->flags |= pkt->flags;
        maxReached = add_observed_intf(aggregate_flow, pkt, if_index, netns_cookie, direction);
    }
    bpf_spin_unlock(&aggregate_flow->lock);
    if (maxReached > 0) {
        BPF_PRINTK("observed interface missed (array capacity reached); ifindex=%d, eth_type=%d, "
                   "proto=%d, sport=%d, dport=%d\n",
                   if_index, aggregate_flow->eth_protocol, pkt->id->transport_protocol, pkt->id->src_port,
                   pkt->id->dst_port);
        if (pkt->id->transport_protocol != 0) {
            // Only raise counter on non-zero proto; zero proto traffic is very likely to have its interface max count reached
            increase_counter(OBSERVED_INTF_MISSED);
        }
    }
}

static inline void update_dns(dns_metrics *dns_metrics, pkt_info *pkt, int dns_errno) {
    bpf_spin_lock(&dns_metrics->lock);
    if (pkt->dns_id != 0) {
        dns_metrics->mono_time_ts = pkt->current_ts;
        dns_metrics->id = pkt->dns_id;
        dns_metrics->flags = pkt->dns_flags;
        dns_metrics->latency = pkt->dns_latency;
        if (pkt->dns_name != NULL) {
            __builtin_memcpy(dns_metrics->name, pkt->dns_name, DNS_NAME_MAX_LEN);
        }
    }
    if (dns_errno != 0) {
        dns_metrics->errno = dns_errno;
    }
    bpf_spin_unlock(&dns_metrics->lock);
}

static inline int flow_monitor(struct __sk_buff *skb, u8 direction) {
    u32 flow_sampling = 0;
    if (!has_filter_sampling) {
        // When no filter sampling is defined, run the sampling check at the earliest for better performances
        // If sampling is defined, will only parse 1 out of "sampling" flows
        if (sampling > 1 && (bpf_get_prandom_u32() % sampling) != 0) {
            do_sampling = 0;
            return TC_ACT_OK;
        }
        flow_sampling = sampling;
        do_sampling = 1;
    }

    u16 eth_protocol = 0;
    pkt_info pkt;
    __builtin_memset(&pkt, 0, sizeof(pkt));

    flow_id id;
    __builtin_memset(&id, 0, sizeof(id));

    pkt.current_ts = bpf_ktime_get_ns(); // Record the current time first.
    pkt.id = &id;

    void *data_end = (void *)(long)skb->data_end;
    void *data = (void *)(long)skb->data;
    struct ethhdr *eth = (struct ethhdr *)data;
    u64 len = skb->len;

    if (fill_ethhdr(eth, data_end, &pkt, &eth_protocol) == DISCARD) {
        return TC_ACT_OK;
    }

    // check if this packet need to be filtered if filtering feature is enabled
    bool skip = check_and_apply_filter(&id, pkt.flags, 0, eth_protocol, &flow_sampling, direction);
    if (has_filter_sampling) {
        if (flow_sampling == 0) {
            flow_sampling = sampling;
        }
        // If sampling is defined, will only parse 1 out of "sampling" flows
        if (flow_sampling > 1 && (bpf_get_prandom_u32() % flow_sampling) != 0) {
            do_sampling = 0;
            return TC_ACT_OK;
        }
        do_sampling = 1;
    }
    if (skip) {
        return TC_ACT_OK;
    }

    int dns_errno = 0;
    if (enable_dns_tracking) {
        dns_errno = track_dns_packet(skb, &pkt);
    }

    tls_info tls;
    __builtin_memset(&tls, 0, sizeof(tls));
    track_tls(skb, pkt.id->transport_protocol, pkt.l4_hdr, pkt.flags, &tls);
    if (enable_quic_tracking) {
        track_quic_packet(skb, &pkt, eth_protocol, direction, len);
    }

    // Network namespace cookie of the interface capturing this packet. Gated by a load-time
    // constant so the kfunc call and CO-RE reads are dead-code-eliminated when off.
    u64 netns_cookie = enable_netns_cookie ? get_netns_cookie(skb) : 0;

    flow_metrics *aggregate_flow = (flow_metrics *)bpf_map_lookup_elem(&aggregated_flows, &id);
    if (aggregate_flow != NULL) {
        update_existing_flow(aggregate_flow, &pkt, len, flow_sampling, skb->ifindex, netns_cookie, direction, &tls);
    } else {
        // Key does not exist in the map, and will need to create a new entry.
        flow_metrics new_flow;
        __builtin_memset(&new_flow, 0, sizeof(new_flow));
        new_flow.if_index_first_seen = skb->ifindex;
        new_flow.netns_cookie_first_seen = netns_cookie;
        new_flow.direction_first_seen = direction;
        new_flow.packets = 1;
        new_flow.bytes = len;
        new_flow.eth_protocol = eth_protocol;
        new_flow.start_mono_time_ts = pkt.current_ts;
        new_flow.end_mono_time_ts = pkt.current_ts;
        new_flow.flags = pkt.flags;
        new_flow.dscp = pkt.dscp;
        new_flow.sampling = flow_sampling;
        __builtin_memcpy(new_flow.dst_mac, eth->h_dest, ETH_ALEN);
        __builtin_memcpy(new_flow.src_mac, eth->h_source, ETH_ALEN);
        new_flow.ssl_version = tls.hello_version;
        new_flow.tls_cipher_suite = tls.cipher_suite;
        new_flow.tls_key_share = tls.key_share;
        new_flow.tls_types = tls.type;

        long ret = bpf_map_update_elem(&aggregated_flows, &id, &new_flow, BPF_NOEXIST);
        if (ret != 0) {
            if (ret == -EEXIST) {
                flow_metrics *aggregate_flow = (flow_metrics *)bpf_map_lookup_elem(&aggregated_flows, &id);
                if (aggregate_flow != NULL) {
                    update_existing_flow(aggregate_flow, &pkt, len, flow_sampling, skb->ifindex, netns_cookie,
                                         direction, &tls);
                } else {
                    if (trace_messages) {
                        bpf_printk("failed to update an exising flow\n");
                    }
                    // Update global counter for hashmap update errors
                    increase_counter(HASHMAP_FAIL_UPDATE_FLOW);
                }
            } else if (enable_directflows_ringbuf > 0) {
                // usually error -16 (-EBUSY) or -7 (E2BIG) is printed here.
                // In this case, we send the single-packet flow via ringbuffer as in the worst case we can have
                // a repeated INTERSECTION of flows (different flows aggregating different packets),
                // which can be re-aggregated at userpace.
                // other possible values https://chromium.googlesource.com/chromiumos/docs/+/master/constants/errnos.md
                new_flow.errno = -ret;
                flow_record *record = (flow_record *)bpf_ringbuf_reserve(&direct_flows, sizeof(flow_record), 0);
                if (!record) {
                    if (trace_messages) {
                        bpf_printk("couldn't reserve space in the ringbuf. Dropping flow");
                    }
                    return TC_ACT_OK;
                }
                record->id = id;
                record->metrics = new_flow;
                bpf_ringbuf_submit(record, 0);
            } else {
                if (trace_messages) {
                    bpf_printk("error adding flow %d\n", ret);
                }
                // Update global counter for hashmap create errors
                increase_counter(HASHMAP_FAIL_CREATE_FLOW);
            }
        }
    }

    // Update additional metrics (per-CPU map)
    if (pkt.dns_id != 0 || dns_errno != 0) {
        dns_metrics *extra_metrics = (dns_metrics *)bpf_map_lookup_elem(&aggregated_flows_dns, &id);
        if (extra_metrics != NULL) {
            update_dns(extra_metrics, &pkt, dns_errno);
        } else {
            dns_metrics new_metrics;
            __builtin_memset(&new_metrics, 0, sizeof(new_metrics));
            new_metrics.mono_time_ts = pkt.current_ts;
            new_metrics.eth_protocol = eth_protocol;
            new_metrics.id = pkt.dns_id;
            new_metrics.flags = pkt.dns_flags;
            new_metrics.latency = pkt.dns_latency;
            if (pkt.dns_name != NULL) {
                __builtin_memcpy(new_metrics.name, pkt.dns_name, DNS_NAME_MAX_LEN);
            }
            new_metrics.errno = dns_errno;
            long ret = bpf_map_update_elem(&aggregated_flows_dns, &id, &new_metrics, BPF_NOEXIST);
            if (ret != 0) {
                if (trace_messages && ret != -EEXIST) {
                    bpf_printk("error adding DNS %d\n", ret);
                }
                if (ret == -EEXIST) {
                    // Concurrent write from another CPU; retry
                    dns_metrics *extra_metrics = (dns_metrics *)bpf_map_lookup_elem(&aggregated_flows_dns, &id);
                    if (extra_metrics != NULL) {
                        update_dns(extra_metrics, &pkt, dns_errno);
                    } else {
                        if (trace_messages) {
                            bpf_printk("failed to update DNS\n");
                        }
                        increase_counter(HASHMAP_FAIL_UPDATE_DNS);
                    }
                } else {
                    increase_counter(HASHMAP_FAIL_UPDATE_DNS);
                }
            }
        }
    }

    return TC_ACT_OK;
}

SEC("classifier/tc_ingress")
int tc_ingress_flow_parse(struct __sk_buff *skb) {
    return flow_monitor(skb, INGRESS);
}

SEC("classifier/tc_egress")
int tc_egress_flow_parse(struct __sk_buff *skb) {
    return flow_monitor(skb, EGRESS);
}

SEC("classifier/tcx_ingress")
int tcx_ingress_flow_parse(struct __sk_buff *skb) {
    flow_monitor(skb, INGRESS);
    // return TCX_NEXT to allow existing with other TCX hooks
    return TCX_NEXT;
}

SEC("classifier/tcx_egress")
int tcx_egress_flow_parse(struct __sk_buff *skb) {
    flow_monitor(skb, EGRESS);
    // return TCX_NEXT to allow existing with other TCX hooks
    return TCX_NEXT;
}

SEC("netkit/primary")
int netkit_primary_flow_parse(struct __sk_buff *skb) {
    flow_monitor(skb, EGRESS);
    return NETKIT_NEXT;
}

SEC("netkit/peer")
int netkit_peer_flow_parse(struct __sk_buff *skb) {
    flow_monitor(skb, INGRESS);
    return NETKIT_NEXT;
}

char _license[] SEC("license") = "GPL";
