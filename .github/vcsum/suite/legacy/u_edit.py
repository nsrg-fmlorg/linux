#!/usr/bin/env python3
# 2026-12-11.  The second open issue, made concrete: a program on the path
# edits the payload and leaves the checksum to CHECKSUM_PARTIAL.
#
# tap0 and tap1 are bridged.  tap1 has no checksum offload, so a checksum
# that is still partial is completed when the frame leaves through it.  A
# tc pedit on the egress of tap1 sets one payload byte and has no csum
# action.  Each frame is written into tap0 with NEEDS_CSUM and read back
# from tap1; its TCP checksum is then verified.
from lib13 import *

P = "/proc/sys/net/core/virtio_net_hdr_validate"


def inner_tcp_ok(frame, ip_off):
    ihl = (frame[ip_off] & 15) * 4
    tot = struct.unpack("!H", frame[ip_off + 2:ip_off + 4])[0]
    seg = frame[ip_off + ihl:ip_off + tot]
    return l4_ok(frame[ip_off + 12:ip_off + 16], frame[ip_off + 16:ip_off + 20], 6, seg)


def one(name, t0, t1, frame, start, ip_off, tag):
    while fd_read(t1, 0.05):
        pass
    before = csum_sw("tap0")
    e = wr(t0, vhdr(F_NEEDS_CSUM, 0, 0, start) + frame)
    if e:
        out(name, "write " + e)
        return
    got = None
    for _ in range(20):
        r = fd_read(t1, 0.3)
        if r is None:
            break
        if tag in r[5] or tag.replace(b"X", b"U", 1) in r[5]:
            got = r[5]
            break
    after = csum_sw("tap0")
    sw = "" if before is None else "completed at ingress: %s; " % ("yes" if after > before else "no")
    if got is None:
        out(name, sw + "not seen on tap1")
        return
    edited = tag.replace(b"X", b"U", 1) in got
    out(name, sw + "byte edited: %s; TCP checksum on tap1: %s" % (
        "yes" if edited else "no", "correct" if inner_tcp_ok(got, ip_off) else "WRONG"))


def main():
    print(os.uname().release, flush=True)
    sh("sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1")
    t0 = tun("tap0", IFF_TAP | IFF_NO_PI | IFF_VNET_HDR)
    t1 = tun("tap1", IFF_TAP | IFF_NO_PI | IFF_VNET_HDR)
    sh("ip link add br0 type bridge; ip link set tap0 master br0; ip link set tap1 master br0")
    sh("ip link set tap0 up; ip link set tap1 up; ip link set br0 up")
    time.sleep(1.5)
    modes = [None]
    if os.path.exists(P):
        modes = [1]
        sh("echo 2 > %s" % P)
        if open(P).read().strip() == "2":
            modes = [1, 2]
    tagp = b"EDIT-X-PLAIN" + bytes(52)
    tagv = b"EDIT-X-VXLAN" + bytes(52)
    plain = eth(ip4(I4S, I4D, 6, tcp_seeded(I4S, I4D, tagp)))
    vx = struct.pack("!II", 0x08000000, 42 << 8)
    inner = eth(ip4(I4S, I4D, 6, tcp_seeded(I4S, I4D, tagv)))
    def tnl(port):
        return eth(udp4(O4S, O4D, 40000, port, vx + inner))
    # GUE (fou): UDP, a 4-byte header that says IPIP is next, then the
    # inner IP packet.  Not a tunnel the series follows.
    tagg = b"EDIT-X-GUEIP" + bytes(52)
    gue = eth(udp4(O4S, O4D, 40000, 6080, struct.pack("!BBH", 0, 4, 0) +
                   ip4(I4S, I4D, 6, tcp_seeded(I4S, I4D, tagg))))
    for m in modes:
        if m is not None:
            sh("echo %d > %s" % (m, P))
        label = "" if m is None else "validate=%d, " % m
        for edit in (False, True):
            sh("tc qdisc del dev tap1 clsact")
            if edit:
                # the X of the tag: byte 5 of the TCP payload
                sh("tc qdisc add dev tap1 clsact", check=True)
                sh("tc filter add dev tap1 egress protocol ip prio 1 u32 match ip protocol 6 0xff "
                   "action pedit ex munge offset 45 u8 set 0x55", check=True)
                sh("tc filter add dev tap1 egress protocol ip prio 2 u32 match ip protocol 17 0xff "
                   "match ip dport 6080 0xffff "
                   "action pedit ex munge offset 77 u8 set 0x55", check=True)
                sh("tc filter add dev tap1 egress protocol ip prio 3 u32 match ip protocol 17 0xff "
                   "action pedit ex munge offset 95 u8 set 0x55", check=True)
            w = "pedit" if edit else "no pedit"
            one(label + w + ": tcp", t0, t1, plain, 34, 14, b"EDIT-X-PLAIN")
            one(label + w + ": vxlan on 4789, inner tcp", t0, t1, tnl(4789), 84, 64, b"EDIT-X-VXLAN")
            one(label + w + ": vxlan on 8472, inner tcp", t0, t1, tnl(8472), 84, 64, b"EDIT-X-VXLAN")
            one(label + w + ": gue on 6080, inner tcp", t0, t1, gue, 66, 46, b"EDIT-X-GUEIP")
    sh("tc qdisc del dev tap1 clsact; ip link del br0")
    if os.path.exists(P):
        sh("echo 1 > %s" % P)
    print("kernel BUG/WARNING lines:", dmesg_bad(), flush=True)


if __name__ == "__main__":
    sys.exit(main())
