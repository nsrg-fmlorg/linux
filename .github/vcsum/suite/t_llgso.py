#!/usr/bin/env python3
# 2026-12-29.  TCP GSO through a packet socket with a vnet header on an
# NBMA ipgre device: the sender writes the 24 bytes ipgre_header() would
# (outer IPv4 header and GRE header), ipgre_xmit() pulls them and sends
# what follows.  The underlay is a veth without TSO and checksum offload;
# what leaves it is read there.
#
# POSITIVE=1: only the frames a kernel without the validation takes too.
import select
from vlib import *

MSS = 1000
HLEN = 24
OUT_SRC, OUT_DST = socket.inet_aton("10.9.0.1"), socket.inet_aton("10.9.0.2")


def tmpl(proto):
    return ip4hdr(OUT_SRC, OUT_DST, 47, 0) + struct.pack("!HH", 0, proto)


def setup():
    for c in ("ip netns add pn",
              "ip link add u0 type veth peer name u1 netns pn",
              "ip addr add 10.9.0.1/24 dev u0", "ip link set u0 up",
              "ethtool -K u0 tx off tso off gso off",
              "ip -n pn addr add 10.9.0.2/24 dev u1",
              "ip -n pn link set u1 up",
              "ip link add gn type gre local 10.9.0.1",
              "ip link set gn up"):
        sh(c, check=True)
    sh("ping -c1 -W1 10.9.0.2")
    time.sleep(1)
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                      socket.htons(ETH_P_ALL))
    s.bind(("u0", ETH_P_ALL))
    return s


def collect(s):
    got = []
    while select.select([s], [], [], 1.0)[0]:
        f, a = s.recvfrom(65535)
        if a[2] == 4 and len(f) > 34 and f[23] in (47, 17):   # PACKET_OUTGOING
            got.append(f)
    return got


def judge_seg(f, v6, gre=14 + 20):
    """One frame on the underlay: the TCP payload length, or why it is
    wrong."""
    if f[gre + 2:gre + 4] != struct.pack("!H", 0x86dd if v6 else 0x0800):
        return "GRE protocol %s" % f[gre + 2:gre + 4].hex()
    nh = gre + 4
    if v6:
        iplen = 40 + struct.unpack("!H", f[nh + 4:nh + 6])[0]
        th, src, dst = nh + 40, f[nh + 8:nh + 24], f[nh + 24:nh + 40]
    else:
        iplen = struct.unpack("!H", f[nh + 2:nh + 4])[0]
        th, src, dst = nh + 20, f[nh + 12:nh + 16], f[nh + 16:nh + 20]
        if csum_add(f[nh:th]) != 0xffff:
            return "inner IPv4 header checksum wrong"
    if len(f) < nh + iplen:
        return "short"
    seg = f[th:nh + iplen]
    if csum_add(seg, pseudo(src, dst, 6, len(seg))) != 0xffff:
        return "TCP checksum wrong"
    return len(seg) - 20


def one(res, cap, dev, cid, desc, v6, paylen, proto, want_drop=False,
        start_off=0, extra=b""):
    p = ippkt(v6, 6, paylen=paylen)
    p.prepend(tmpl(0x86dd if v6 else 0x0800) + extra)
    h = vh(F_NEEDS_CSUM, GSO_TCPV6 if v6 else GSO_TCPV4, MSS,
           p.th + start_off, p.co, p.th + 20)
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(proto))
    s.setsockopt(SOL_PACKET, PACKET_VNET_HDR, 1)
    s.bind((dev, proto))
    collect(cap)
    try:
        s.send(h + p.data)
        err = None
    except OSError as e:
        err = errname(e)
    s.close()
    got = [judge_seg(f, v6, 14 + 20 + len(extra)) for f in collect(cap)]
    n = -(-paylen // MSS)
    if want_drop:
        res.line(err == "EINVAL", cid, desc, "send: EINVAL",
                 "send: " + err if err else "accepted, %d frames" % len(got))
        return
    want = "%d segments, %d bytes, checksums right" % (n, paylen)
    if err:
        res.line(False, cid, desc, want, "send: " + err)
        return
    bad = [g for g in got if not isinstance(g, int)]
    ok = not bad and len(got) == n and sum(got) == paylen
    res.line(ok, cid, desc, want, "; ".join(bad) if bad else
             "%d segments, %d bytes, checksums right" % (len(got), sum(got)))


def stacked(res, cap, kind):
    """A bond or team over the NBMA device has its type and header_ops,
    and can hold a point-to-point ipgre port that pulls nothing."""
    sh("ip link set gn down")
    if kind == "team":
        rc, m = sh("ip link add t0 type team && teamnl t0 setoption mode "
                   "activebackup")
    else:
        rc, m = sh("ip link add t0 type bond mode active-backup miimon 0")
    if not rc:
        rc, m = sh("ip link set gn master t0")
    if rc:
        res.skipped(kind + "-gso-tcp4", "setup", m[-80:])
        sh("ip link del t0")
        sh("ip link set gn up")
        return
    if kind == "team":
        sh("teamnl t0 setoption activeport %s" %
           open("/sys/class/net/gn/ifindex").read().strip())
    sh("ip link set gn up; ip link set t0 up")
    time.sleep(1.5)
    one(res, cap, "t0", kind + "-gso-tcp4", "GSO_TCPV4 on a %s over the "
        "NBMA device" % kind, False, 3000, 0x0800, want_drop=True)
    sh("ip link del t0")
    time.sleep(0.3)
    sh("ip link set gn up")


def mtu(dev):
    return int(open("/sys/class/net/%s/mtu" % dev).read())


def fou(res, cap):
    """FOU added by changelink: ipgre_header() pushes and ipgre_xmit()
    pulls the 8 bytes of its UDP header too, and hard_header_len and the
    MTU have to follow."""
    m0 = mtu("gn")
    rc, m = sh("ip link change gn type gre encap fou encap-sport 5555 "
               "encap-dport 5555")
    res.line(not rc, "fou-add", "FOU added to the NBMA device", "done",
             m[-80:] if rc else "done")
    if rc:
        return
    res.line(mtu("gn") == m0 - 8, "fou-mtu", "MTU with FOU added",
             str(m0 - 8), str(mtu("gn")))
    one(res, cap, "gn", "fou-gso-tcp4", "GSO_TCPV4 behind 32 bytes of "
        "header", False, 3000, 0x0800, extra=bytes(8))
    one(res, cap, "gn", "fou-gso-tcp4-24", "GSO_TCPV4 behind 24 bytes of "
        "header", False, 3000, 0x0800, want_drop=True)
    rc, m = sh("ip link change gn type gre encap none")
    res.line(not rc and mtu("gn") == m0, "fou-off-mtu", "MTU with FOU "
             "taken away", str(m0), m[-80:] if rc else str(mtu("gn")))
    one(res, cap, "gn", "fou-off-gso-tcp4", "GSO_TCPV4 behind 24 bytes of "
        "header, FOU taken away", False, 3000, 0x0800)


def main():
    res = Results("llgso")
    print("# kernel", os.uname().release, flush=True)
    cap = setup()
    one(res, cap, "gn", "gso-tcp4", "GSO_TCPV4, socket protocol IPv4",
        False, 3000, 0x0800)
    one(res, cap, "gn", "gso-tcp4-any", "GSO_TCPV4, socket protocol 0",
        False, 3000, 0)
    one(res, cap, "gn", "gso-tcp6", "GSO_TCPV6, socket protocol IPv6",
        True, 3000, 0x86dd)
    if not os.environ.get("POSITIVE") and not os.path.exists(
            os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "positive")):
        one(res, cap, "gn", "gso-tcp4-start+4", "GSO_TCPV4, csum_start 4 "
            "bytes behind the TCP header start", False, 3000, 0x0800,
            want_drop=True, start_off=4)
        one(res, cap, "gn", "gso-tcp4-proto6", "GSO_TCPV4 and an IPv4 "
            "packet, socket protocol IPv6", False, 3000, 0x86dd,
            want_drop=True)
        fou(res, cap)
        stacked(res, cap, "bond")
        stacked(res, cap, "team")
    cap.close()
    sh("ip link del gn; ip link del u0; ip netns del pn")
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
