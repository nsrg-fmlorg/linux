// 2026-12-12.  A UDP tunnel made by a BPF program with
// bpf_skb_adjust_room(): outer IPv4, UDP to port 7777, a 4-byte header
// (HDR, given at build time), then the IP packet.  encap goes on the
// egress of a device, decap on the ingress of the peer.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#ifndef HDR
#define HDR 0x00040000
#endif
#define PORT 7777

struct hd {
	struct iphdr ip;
	struct udphdr udp;
	__u32 t;
} __attribute__((packed));

SEC("tc")
int encap(struct __sk_buff *skb)
{
	void *data = (void *)(long)skb->data;
	void *end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;
	struct iphdr *ip = (void *)(eth + 1);
	struct hd h = {};
	__u32 sum;

	if ((void *)(ip + 1) > end)
		return TC_ACT_OK;
	if (eth->h_proto != bpf_htons(ETH_P_IP) || ip->ihl != 5 ||
	    ip->protocol != IPPROTO_TCP)
		return TC_ACT_OK;

	h.ip = *ip;
	h.ip.protocol = IPPROTO_UDP;
	h.ip.tot_len = bpf_htons(bpf_ntohs(ip->tot_len) + sizeof(h));
	h.ip.check = 0;
	sum = bpf_csum_diff(0, 0, (void *)&h.ip, sizeof(h.ip), 0);
	sum = (sum & 0xffff) + (sum >> 16);
	sum = (sum & 0xffff) + (sum >> 16);
	h.ip.check = ~sum;
	h.udp.source = bpf_htons(40000);
	h.udp.dest = bpf_htons(PORT);
	h.udp.len = bpf_htons(bpf_ntohs(ip->tot_len) + sizeof(h) -
			      sizeof(h.ip));
	h.t = bpf_htonl(HDR);

	if (bpf_skb_adjust_room(skb, sizeof(h), BPF_ADJ_ROOM_MAC,
				BPF_F_ADJ_ROOM_ENCAP_L3_IPV4 |
				BPF_F_ADJ_ROOM_ENCAP_L4_UDP))
		return TC_ACT_SHOT;
	if (bpf_skb_store_bytes(skb, ETH_HLEN, &h, sizeof(h),
				BPF_F_INVALIDATE_HASH))
		return TC_ACT_SHOT;
	return TC_ACT_OK;
}

SEC("tc")
int decap(struct __sk_buff *skb)
{
	void *data = (void *)(long)skb->data;
	void *end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;
	struct hd *h = (void *)(eth + 1);

	if ((void *)(h + 1) > end)
		return TC_ACT_OK;
	if (eth->h_proto != bpf_htons(ETH_P_IP) || h->ip.ihl != 5 ||
	    h->ip.protocol != IPPROTO_UDP || h->udp.dest != bpf_htons(PORT))
		return TC_ACT_OK;
	/* DECAP_L3_IPV4 | DECAP_L4_UDP */
	if (bpf_skb_adjust_room(skb, -(int)sizeof(*h), BPF_ADJ_ROOM_MAC,
				(1ULL << 7) | (1ULL << 10)))
		return TC_ACT_SHOT;
	return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
