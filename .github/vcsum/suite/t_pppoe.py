#!/usr/bin/env python3
# 2026-12-29.  TCP behind a PPPoE session header (RFC 2516 4), written
# into a tap device with a virtio net header.  pppoe.c registers a
# packet_offload for ETH_P_PPP_SES, so the stack segments such a GSO
# frame: the tap is bridged to a veth without TSO and checksum offload,
# and the far end of the veth says what arrived.
import select
from vlib import *

PPPOE_SES, PPP_IP, PPP_IPV6 = 0x8864, 0x0021, 0x0057
PPPOE_HLEN = 8                          # 6 of PPPoE, 2 of PPP protocol
MSS = 1000


def pppoe_frame(v6, paylen):
    p = ippkt(v6, 6, paylen=paylen)
    hdr = DST_MAC + SRC_MAC + struct.pack("!H", PPPOE_SES) + \
        struct.pack("!BBHHH", 0x11, 0, 1, 2 + len(p.data),
                    PPP_IPV6 if v6 else PPP_IP)
    return p.prepend(hdr, "pppoe")


def setup():
    fd = tun_open("pp0", IFF_TAP | IFF_VNET_HDR | IFF_NO_PI, 10)
    for c in ("ip link add ppbr type bridge",
              "ip link add ppv0 type veth peer name ppv1",
              "ethtool -K ppv0 tx off tso off gso off",
              "ip link set pp0 master ppbr",
              "ip link set ppv0 master ppbr",
              "ip link set ppbr up", "ip link set pp0 up",
              "ip link set ppv0 up", "ip link set ppv1 up"):
        sh(c, check=True)
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                      socket.htons(PPPOE_SES))
    s.bind(("ppv1", PPPOE_SES))
    time.sleep(1)
    return fd, s


def collect(s):
    got = []
    while select.select([s], [], [], 1.0)[0]:
        got.append(s.recv(65535))
    return got


def judge_seg(f, v6):
    """One received frame: the TCP payload length, or why it is wrong."""
    if len(f) < 22 or f[12:14] != struct.pack("!H", PPPOE_SES):
        return "not PPPoE"
    plen = struct.unpack("!H", f[18:20])[0]
    nh = 14 + PPPOE_HLEN
    if v6:
        iplen = 40 + struct.unpack("!H", f[nh + 4:nh + 6])[0]
        th, src, dst = nh + 40, f[nh + 8:nh + 24], f[nh + 24:nh + 40]
    else:
        iplen = struct.unpack("!H", f[nh + 2:nh + 4])[0]
        th, src, dst = nh + 20, f[nh + 12:nh + 16], f[nh + 16:nh + 20]
        if csum_add(f[nh:th]) != 0xffff:
            return "IPv4 header checksum wrong"
    if plen != 2 + iplen:
        return "PPPoE length %d, IP packet %d" % (plen, iplen)
    if len(f) < nh + iplen:
        return "short"
    seg = f[th:nh + iplen]
    if csum_add(seg, pseudo(src, dst, 6, len(seg))) != 0xffff:
        return "TCP checksum wrong"
    return len(seg) - 20


def one(res, fd, s, cid, desc, v6, paylen, gso):
    p = pppoe_frame(v6, paylen)
    h = vh(F_NEEDS_CSUM, gso, MSS if gso else 0, p.th, p.co,
           p.th + 20 if gso else 0)
    collect(s)
    try:
        os.write(fd, h + p.data)
        err = None
    except OSError as e:
        err = errname(e)
    got = [judge_seg(f, v6) for f in collect(s)]
    want = "%d segments, %d bytes, checksums right" % (
        -(-paylen // MSS) if gso else 1, paylen)
    if err:
        res.line(False, cid, desc, want, "write: " + err)
        return
    bad = [g for g in got if not isinstance(g, int)]
    ok = not bad and sum(got) == paylen and \
        len(got) == (-(-paylen // MSS) if gso else 1)
    res.line(ok, cid, desc, want, "; ".join(bad) if bad else
             "%d segments, %d bytes, checksums right" % (len(got), sum(got)))


def main():
    res = Results("pppoe")
    print("# kernel", os.uname().release, flush=True)
    fd, s = setup()
    one(res, fd, s, "csum-tcp4", "TCP/IPv4 behind PPPoE, NEEDS_CSUM",
        False, 500, GSO_NONE)
    one(res, fd, s, "csum-tcp6", "TCP/IPv6 behind PPPoE, NEEDS_CSUM",
        True, 500, GSO_NONE)
    one(res, fd, s, "gso-tcp4", "TCP/IPv4 behind PPPoE, GSO_TCPV4",
        False, 3000, GSO_TCPV4)
    one(res, fd, s, "gso-tcp6", "TCP/IPv6 behind PPPoE, GSO_TCPV6",
        True, 3000, GSO_TCPV6)
    s.close()
    os.close(fd)
    sh("ip link del ppv0; ip link del ppbr")
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
