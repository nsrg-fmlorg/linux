#!/usr/bin/env python3
# 2026-12-11.  Optional stage, for a kernel with the test-only counters
# (patches/cnt-v14.diff, /proc/vnet_test_cnt).  Two findings that leave
# nothing to see from user space:
#
#   v12 p5   skb->encapsulation stays set after the inner checksum of a
#            tunnel packet was completed.  The patch counts, in tun, the
#            frames that come back "completed in software" with the bit
#            still set.
#   v12 p6   the opt-out knob is looked at twice per packet.  The patch
#            counts the looks while the static key is on.
from shapes import *
from entries import *

CNT = "/proc/vnet_test_cnt"


def counters():
    return {l.split()[0]: int(l.split()[1]) for l in open(CNT)}


def main():
    res = Results("cnt")
    print("# kernel", os.uname().release, flush=True)
    if not os.path.exists(CNT):
        res.skipped("all", "test-only counters", "no %s in this kernel" % CNT)
        return res.done()
    sh("sysctl -qw net.ipv6.conf.all.disable_ipv6=1")
    e = TunTap("tapC", vsz=24)
    time.sleep(0.3)
    n = 50
    b = counters()
    fl = F_NEEDS_CSUM | F_UDP_TUNNEL_CSUM
    sent = 0
    for i in range(n):
        # padding behind the datagram: the offsets are right, but the
        # outer checksum cannot be had by local checksum offload, so the
        # inner one is completed first
        p = eth(udp_encap(ippkt(False, 6, paylen=101), VXLAN, 4789,
                          csum=True))
        if not e.send(vh(fl, GSO_TCPV4 | GSO_TNL4, 1400, p.th, 16, 0, 24,
                         p.outer_th, p.inner_nh), p.data + bytes(18), p):
            sent += 1
        # the inner packet is a fragment: completed on the mismatch path
        p = eth(udp_encap(ippkt(False, 6, paylen=101, frag=0x2000), VXLAN,
                          4789, csum=True))
        if not e.send(vh(fl, GSO_TCPV4 | GSO_TNL4, 1400, p.th, 16, 0, 24,
                         p.outer_th, p.inner_nh), p.data, p):
            sent += 1
    a = counters()
    d = {k: a[k] - b[k] for k in a}
    res.line(sent == 2 * n and d["encap_left"] == 0 and
             d["tnl_small"] == n and d["tnl_inner_fail"] == n and
             d["outer_full"] == 2 * n, "v12-p5/encapsulation",
             "%d small tunnel frames whose inner checksum is completed at "
             "the entry: how many keep skb->encapsulation" % (2 * n),
             "0 (all %d accepted; %d completed on the too-small path, %d "
             "on the mismatch path)" % (2 * n, n, n),
             "%d (accepted %d; fill %d, outer_full %d, tnl_small %d, "
             "tnl_inner_fail %d)" % (d["encap_left"], sent, d["fill"],
                                     d["outer_full"], d["tnl_small"],
                                     d["tnl_inner_fail"]))
    # the knob: turn the static key on from another namespace
    sh("ip netns add nsC; ip netns exec nsC sysctl -qw "
       "net.core.virtio_net_hdr_validate=0", check=True)
    b = counters()
    sent = 0
    for i in range(n):
        p = eth(ippkt(False, 6))
        sent += not e.send(vh(F_NEEDS_CSUM, 0, 0, p.th, 16, 0, 24), p.data,
                           p)
        p = eth(udp_encap(ippkt(False, 6, paylen=3000), VXLAN, 4789,
                          csum=False))
        sent += not e.send(vh(F_NEEDS_CSUM, GSO_TCPV4 | GSO_TNL4, 1000, p.th,
                              16, 0, 24, p.outer_th, p.inner_nh), p.data, p)
        p = eth(ippkt(False, 6))
        sent += not e.send(vh(0, 0, 0, 0, 0, 0, 24), p.data, p)
    a = counters()
    d = a["disabled_check"] - b["disabled_check"]
    res.line(sent == 3 * n and d == 2 * n, "v12-p6/knob-read-once",
             "%d frames with NEEDS_CSUM (half with a tunnel GSO type) and "
             "%d without, while another netns has validate=0: how often "
             "the knob is read" % (2 * n, n), "%d (once per frame that "
             "asks for a checksum; all %d accepted)" % (2 * n, 3 * n),
             "%d (accepted %d)" % (d, sent))
    sh("ip netns del nsC")
    e.close()
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
