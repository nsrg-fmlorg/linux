#!/usr/bin/env python3
# 2026-12-11.  The matrix: every packet shape x every virtio header
# variant, written into tun/tap devices.  See shapes.py for how the
# expectation of a case is derived.
#
#   tap0   IFF_TAP, 24-byte header (tunnel fields), bridged to a veth
#          whose peer shows what leaves the host: for honest headers
#          every checksum there must be right, GSO must be segmented
#   tap1   IFF_TAP, 10-byte header
#   tap2   IFF_TAP with struct tun_pi
#   tap3   IFF_TAP | IFF_NAPI | IFF_NAPI_FRAGS: the frame arrives in
#          page fragments, cut at 14 and 40 or in the middle of headers
#   tap4   IFF_TAP | IFF_NAPI
#   tap5   IFF_TAP, legacy big-endian header (TUNSETVNETBE)
#   tun0   IFF_TUN | IFF_NO_PI
#   tun1   IFF_TUN with struct tun_pi
from shapes import *
from entries import *

SEQ = [0]


def newid():
    SEQ[0] += 1
    return SEQ[0]


def build(f, wrap, n, paylen):
    tag = b"T%07d" % n
    p = f(tag=tag, sport=1024 + n % 60000, paylen=paylen)
    if wrap:
        p = wrap(p)
    return p, tag


def plain_cases(res, ent, shapes, wraps, metas=None, gso=True, prefix=""):
    """Not GSO, then GSO where the shape has TCP or UDP innermost."""
    for sname, f in shapes:
        for wname, wrap in wraps:
            p, _ = build(f, wrap, 0, 64)
            for i, (mname, fl, st, off, verdict) in \
                    enumerate(meta_variants(p, len(p.data))):
                if metas and mname not in metas:
                    continue
                n = newid()
                p, tag = build(f, wrap, n, 64)
                mv = meta_variants(p, len(p.data))[i]
                judge(res, ent, "%s%s/%s/%s" % (prefix, wname or "l3", sname,
                                                mname),
                      "%s, %s; csum_start %d offset %d" % (
                          p.name, mname, mv[2], mv[3]),
                      p, p.data, mv[1], 0, 0, mv[2], mv[3],
                      expect_for(p, verdict, False), verdict == "honest",
                      tag=tag)
            if not gso or p.proto not in (6, 17):
                continue
            gso_cases(res, ent, sname, f, wname, wrap, prefix)


def gso_cases(res, ent, sname, f, wname, wrap, prefix=""):
    p, _ = build(f, wrap, 0, 3000)
    inner6 = p.inner_v6 if p.depth else p.v6
    if p.proto == 6:
        right = GSO_TCPV6 if inner6 else GSO_TCPV4
        wrong = GSO_TCPV4 if inner6 else GSO_TCPV6
        types = [("tso", right, True), ("tso+ecn", right | GSO_ECN, True),
                 ("tso of the other family", wrong, False),
                 ("uso type on tcp", GSO_UDP_L4, False)]
    else:
        types = [("uso", GSO_UDP_L4, True), ("ufo", GSO_UDP, True),
                 ("tso type on udp", GSO_TCPV4, False)]
    # A packet behind an encapsulation needs the tunnel GSO type to be
    # segmented; with a plain type it is dropped.
    plain = p.depth == 0 and p.known
    for tname, gt, tok in types:
        for mname in ("true", "start+4", "other offset", "no NEEDS_CSUM"):
            n = newid()
            p, tag = build(f, wrap, n, 3000)
            mv = [m for m in meta_variants(p, len(p.data))
                  if m[0].startswith(mname)][0]
            verdict = mv[4]
            if verdict == "none":
                # GSO without NEEDS_CSUM: the stack dissects the packet
                # itself.  USO requires NEEDS_CSUM.
                exp = {"PASS"} if tok and plain and gt != GSO_UDP_L4 and \
                    "nsh" not in p.name else {"DROP", "PASS"}
                if gt == GSO_UDP_L4 or not tok:
                    exp = {"DROP"}
            else:
                exp = expect_for(p, verdict, True, tok and plain)
            if gt == GSO_UDP:
                # UFO: a packet socket cannot show the skb, so all that
                # is known is whether the write was accepted.
                exp = {"UFO", "DROP"} if verdict == "none" or (
                    verdict == "honest" and plain) else {"DROP"}
            judge(res, ent, "%s%s/%s/%s/%s" % (prefix, wname or "l3", sname,
                                               tname, mname),
                  "%s, %s gso_size 1000, %s; csum_start %d offset %d" % (
                      p.name, tname, mname, mv[2], mv[3]),
                  p, p.data, mv[1], gt, 1000, mv[2], mv[3], exp,
                  verdict == "honest" and tok and plain and gt != GSO_UDP,
                  is_gso=True, tag=tag)
    # gso_size at the edges, honest header
    hl = (p.data[p.th + 12] >> 4) * 4 if p.proto == 6 else 8
    pay = len(p.data) - p.th - hl
    gt = types[0][1]
    for gname, gs, isg, exp in (
            ("gso_size 0", 0, False, {"DROP"}),
            ("gso_size 1", 1, True, None),
            ("gso_size = payload - 1", pay - 1, True, None),
            ("gso_size = payload (not gso)", pay, False, None),
            ("gso_size = payload + 1 (not gso)", pay + 1, False, None),
            ("gso_size 65535 (GSO_BY_FRAGS)", 65535, False, {"DROP"}),
            ("gso_size 65534 (not gso)", 65534, False, None)):
        n = newid()
        p, tag = build(f, wrap, n, 3000)
        if exp is None:
            exp = expect_for(p, "honest", isg, plain)
            # Behind an encapsulation a plain GSO type is never taken
            # for a match, GSO or not: the checksum is completed.
            if not isg and p.depth and p.known:
                exp = {"FILL"}
        if gname == "gso_size 1" and p.proto == 6:
            # TCP: raised to TCP_MIN_GSO_SIZE, still GSO
            pass
        if gname == "gso_size 1" and p.proto == 17:
            # more than UDP_MAX_SEGMENTS segments
            exp = {"DROP"}
        judge(res, ent, "%s%s/%s/%s" % (prefix, wname or "l3", sname, gname),
              "%s, %s, true header" % (p.name, gname), p, p.data,
              F_NEEDS_CSUM, gt, gs, p.th, p.co, exp,
              isg and plain and gname != "gso_size 1", is_gso=isg, tag=tag)


def length_cases(res, ent, wrap, prefix=""):
    """Lengths in the packet that disagree with the frame, and frames cut
    short.  The checksum request itself is honest: csum_start is at the
    transport header."""
    def one(cid, desc, p, data, exp, honest=False, **kw):
        judge(res, ent, prefix + "len/" + cid, desc, p, data, F_NEEDS_CSUM,
              0, 0,
              kw.pop("start", p.th), kw.pop("off", p.co), exp, honest, **kw)

    for v6 in (False, True):
        fam = "ip6" if v6 else "ip4"
        for proto, pn in ((6, "tcp"), (17, "udp")):
            def mk(**kw):
                n = newid()
                p = ippkt(v6, proto, tag=b"T%07d" % n, sport=1024 + n, **kw)
                return wrap(p) if wrap else p, b"T%07d" % n
            p, tag = mk()
            # trailing bytes behind the IP packet (Ethernet padding)
            one("%s/%s/padded" % (fam, pn), "%s, 18 bytes of padding behind"
                % p.name, p, p.data + b"\x01" * 18, {"KEEP"}, tag=tag)
            # cut inside the transport header, behind the checksum field
            p, tag = mk(paylen=0)
            cut = p.th + p.co + 2
            # For UDP that is the whole header: the request is honest.
            # A TCP header cut at 18 bytes is not one.
            one("%s/%s/cut behind the checksum field" % (fam, pn),
                "%s cut to %d bytes" % (p.name, cut), p, p.data[:cut],
                {"KEEP"} if proto == 17 else {"FILL"},
                tag=p.data[p.th - 8:p.th])
            # cut in front of the checksum field
            one("%s/%s/cut before the checksum field" % (fam, pn),
                "%s cut to %d bytes" % (p.name, cut - 2), p,
                p.data[:cut - 2], {"DROP"}, tag=p.data[p.th - 8:p.th])
            if proto == 17:
                for ul, un in ((4, "4 (below the header)"),
                               (8, "8 (no payload)"),
                               (9999, "9999 (beyond the frame)")):
                    p, tag = mk(ulen=ul)
                    one("%s/udp/uh->len %s" % (fam, un),
                        "%s, uh->len %s" % (p.name, un), p, p.data,
                        {"KEEP", "FILL"}, tag=tag)
        if not v6:
            p = ippkt(False, 6, tot=28)
            p = wrap(p) if wrap else p
            n = newid()
            for tl, tn in ((28, "28 (ends inside tcp)"), (20, "20"),
                           (9000, "9000 (beyond the frame)"), (0, "0")):
                n = newid()
                p = ippkt(False, 6, tot=tl, tag=b"T%07d" % n)
                p = wrap(p) if wrap else p
                one("ip4/tcp/tot_len %s" % tn, "%s, tot_len %s" % (p.name, tn),
                    p, p.data, {"KEEP", "FILL"}, tag=b"T%07d" % n)
            for ihl, hn in ((4, "4 (below the minimum)"), (0, "0")):
                n = newid()
                p = ippkt(False, 6, tag=b"T%07d" % n)
                d = bytearray(p.data)
                d[0] = 0x40 | ihl
                p = wrap(p) if wrap else p
                d = p.data[:len(p.data) - len(d)] + bytes(d)
                one("ip4/tcp/ihl %s" % hn, "%s, ihl %s" % (p.name, hn), p, d,
                    {"FILL", "DROP"}, tag=b"T%07d" % n)
            n = newid()
            p = ippkt(False, 6, tag=b"T%07d" % n)
            d = bytearray(p.data)
            d[0] = 0x55
            p = wrap(p) if wrap else p
            d = p.data[:len(p.data) - len(d)] + bytes(d)
            one("ip4/tcp/version 5", "%s, version nibble 5" % p.name, p, d,
                {"FILL", "DROP"}, tag=b"T%07d" % n)
        else:
            for pl, pn_ in ((0, "0"), (4, "4"), (9000, "9000")):
                n = newid()
                p = ippkt(True, 6, paylen6=pl, tag=b"T%07d" % n)
                p = wrap(p) if wrap else p
                one("ip6/tcp/payload_len %s" % pn_,
                    "%s, payload length %s" % (p.name, pn_), p, p.data,
                    {"KEEP", "FILL"}, tag=b"T%07d" % n)
    # tcp data offset
    for doff in (0, 4, 15):
        n = newid()
        p = ippkt(False, 6, tag=b"T%07d" % n)
        d = bytearray(p.data)
        d[p.th + 12] = doff << 4
        p = wrap(p) if wrap else p
        d = p.data[:len(p.data) - len(d)] + bytes(d)
        one("ip4/tcp/doff %d" % doff, "%s, tcp data offset %d" % (p.name,
            doff), p, d, {"KEEP", "FILL"}, tag=b"T%07d" % n)


def paged_cases(res, ent, wrap):
    """Frames big enough that tun puts most of them in page fragments
    (hdr_len in the virtio header says how much stays linear)."""
    for sname, f in l3_shapes()[:4] + encap_shapes()[:1] + \
            [s for s in encap_shapes() if s[0] in ("gre ip4/tcp@4",
                                                    "vxlan in vxlan")]:
        for hl, hn in ((0, "hdr_len 0"), (14, "hdr_len 14"),
                       (64, "hdr_len 64")):
            for mname in ("true", "start+4"):
                n = newid()
                p, tag = build(f, wrap, n, 6000)
                mv = [m for m in meta_variants(p, len(p.data))
                      if m[0] == mname][0]
                judge(res, ent, "paged/%s/%s/%s" % (sname, hn, mname),
                      "%s, %d bytes, %s, %s" % (p.name, len(p.data), hn,
                                                mname),
                      p, p.data, mv[1], 0, 0, mv[2], mv[3],
                      expect_for(p, mv[4], False), mv[4] == "honest",
                      hdr_len=hl, tag=tag)


def main():
    res = Results("matrix")
    print("# kernel", os.uname().release, flush=True)
    sh("sysctl -qw net.ipv6.conf.all.disable_ipv6=1 "
       "net.ipv6.conf.default.disable_ipv6=1")
    sh("ip link add br0 type bridge; ip link add vA type veth peer name vB")
    sh("ip link set vA mtu 9000 master br0; ip link set vB mtu 9000 up; "
       "ip link set vA up; ip link set br0 mtu 9000 up")
    sh("ethtool -K vA tx off sg off tso off gso off gro off; "
       "ethtool -K vB gro off", check=True)
    quick = os.environ.get("QUICK")
    tap0 = TunTap("tap0", vsz=24, bridge="br0")
    tap0.eobs = Cap("vB")
    time.sleep(0.5)
    shapes = l3_shapes() + encap_shapes()
    wraps = l2_wraps()
    if quick:
        shapes, wraps = shapes[:3], wraps[:2]
    # 1. tap0: everything behind plain Ethernet
    plain_cases(res, tap0, shapes, wraps[:1])
    # 2. tap0: the other link layers, on a subset of shapes and variants
    sub = [s for s in shapes if s[0] in (
        "ip4/tcp", "ip4/udp", "ip6/tcp", "ip6/udp", "ip4/icmp",
        "ip6+hbh/tcp", "ip4+opt4/udp", "vxlan4789 ip4/tcp@4",
        "gre ip6/udp@4", "ipip/sit ip4/tcp@6", "vxlan on 8472",
        "vxlan in vxlan")]
    plain_cases(res, tap0, sub, wraps[1:],
                metas=("true", "start+4", "other offset 6",
                       "other offset 16", "no NEEDS_CSUM"))
    length_cases(res, tap0, lambda p: eth(p))
    paged_cases(res, tap0, lambda p: eth(p))
    tap0.close()
    # 3. the other tun/tap flavours
    few = ("true", "start+4", "start-8,off+8 (same field)", "offset 0",
           "start past the frame", "no NEEDS_CSUM")
    cuts = (("cut 14,40", None),
            ("cut 1 byte", lambda f: [1]),
            ("cut mid ip", lambda f: [14, 24]),
            ("cut 2 before the end", lambda f: [14, len(f) - 2]),
            ("every 9 bytes", lambda f: list(range(14, min(len(f), 150), 9))))
    for mk, pre in (
            (lambda: TunTap("tap1", vsz=10), "tap10/"),
            (lambda: TunTap("tap1", vsz=12), "tap12/"),
            (lambda: TunTap("tap2", pi=True), "tappi/"),
            (lambda: TunTap("tap4", napi=True), "tapnapi/"),
            (lambda: TunTap("tap5", be=True), "tapbe/")):
        try:
            e = mk()
        except OSError as x:
            res.skipped(pre + "*", "device setup", "%s (CONFIG_TUN_VNET_"
                        "CROSS_LE?)" % errname(x))
            sh("ip link del tap5")
            continue
        time.sleep(0.2)
        plain_cases(res, e, sub, wraps[:2], metas=few, prefix=pre)
        e.close()
    for cname, split in cuts:
        e = TunTap("tap3", frags=True, split=split)
        e.name += " " + cname
        time.sleep(0.2)
        plain_cases(res, e, sub, wraps[:2], metas=few,
                    prefix="tapfrags/%s/" % cname)
        e.close()
    for pi in (False, True):
        e = TunTap("tun%d" % pi, tap=False, pi=pi)
        time.sleep(0.2)
        pre = "tunpi/" if pi else "tun/"
        plain_cases(res, e, shapes, [(None, None)], prefix=pre,
                    metas=None if not pi else few)
        length_cases(res, e, None, pre)
        if pi:
            # NSH and MPLS have no version nibble: only the protocol in
            # struct tun_pi says what the packet is.
            plain_cases(res, e, sub, [("nsh", lambda p: nsh(p)),
                                      ("nsh+nsh", lambda p: nsh(nsh(p))),
                                      ("mpls", lambda p: mpls(p))],
                        metas=few, prefix=pre)
        e.close()
    sh("ip link del br0; ip link del vA")
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
