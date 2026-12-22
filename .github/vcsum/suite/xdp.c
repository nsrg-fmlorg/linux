// 2026-12-11: the smallest XDP and tc programs, for the hook checks.
#include <linux/bpf.h>
#define SEC(n) __attribute__((section(n), used))
SEC("xdp") int xpass(struct xdp_md *ctx) { return XDP_PASS; }
SEC("tc") int tpass(struct __sk_buff *skb) { return -1; }
char _license[] SEC("license") = "GPL";
