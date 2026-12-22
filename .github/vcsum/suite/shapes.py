# 2026-12-11.  The packet shapes and the virtio header variants of the
# matrix.  Every case carries its own expectation:
#
#   a header that tells the truth about a TCP or UDP checksum the series
#   can find                      -> KEEP (CHECKSUM_PARTIAL survives)
#   a header that tells the truth about a checksum the series does not
#   parse (ICMP, UDP-Lite, three encapsulations deep, ...)
#                                 -> FILL, and the value is right
#   a header that does not match the packet, not GSO
#                                 -> FILL or DROP, never KEEP
#   the same, GSO                 -> DROP
#   a header the basic checks refuse (out of range, gso_size 0, ...)
#                                 -> DROP
#   no NEEDS_CSUM                 -> PASS
from vlib import *

# FOLLOW_ANY=1: the kernel under test follows VXLAN (plain, GBP, GPE) and
# GENEVE headers on any UDP port for a plain partial checksum too (the
# prototype for the second open issue), not only on 4789 and 6081.
ANY = os.environ.get("FOLLOW_ANY") == "1"
NOTANY = None if ANY else False


def l3_shapes():
    """(name, factory(**kw) -> Pkt at L3).  Not encapsulated."""
    S = []

    def add(name, f):
        S.append((name, f))

    for v6 in (False, True):
        fam = "ip6" if v6 else "ip4"
        for proto, pn in ((6, "tcp"), (17, "udp")):
            add("%s/%s" % (fam, pn),
                lambda v6=v6, proto=proto, **kw: ippkt(v6, proto, **kw))
        for proto, pn in ((136, "udplite"), (132, "sctp"), (33, "dccp"),
                          (58 if v6 else 1, "icmp")):
            add("%s/%s" % (fam, pn),
                lambda v6=v6, proto=proto, **kw: ippkt(v6, proto, **kw))
    for proto, pn in ((6, "tcp"), (17, "udp")):
        add("ip4+opt4/%s" % pn,
            lambda proto=proto, **kw: ippkt(False, proto, ihl=6, **kw))
        add("ip4+opt40/%s" % pn,
            lambda proto=proto, **kw: ippkt(False, proto, ihl=15, **kw))
        add("ip4 first fragment/%s" % pn,
            lambda proto=proto, **kw: ippkt(False, proto, frag=0x2000, **kw))
        add("ip4 later fragment/%s" % pn,
            lambda proto=proto, **kw: ippkt(False, proto, frag=0x0010, **kw))
        add("ip4 DF/%s" % pn,
            lambda proto=proto, **kw: ippkt(False, proto, frag=0x4000, **kw))
        for ext in (("hbh",), ("dst",), ("dst16",), ("rt0left",), ("srh",),
                    ("rt2",), ("hbh", "dst"), ("hbh", "rt0left", "dst"),
                    ("frag0",), ("fragm",), ("ah",), ("dst", "ah"),
                    ("hbh", "dst", "dst16", "dst", "dst16", "dst", "dst16",
                     "dst")):
            add("ip6+%s/%s" % ("+".join(ext) if len(ext) < 5 else "8 ext",
                               pn),
                lambda proto=proto, ext=ext, **kw:
                ippkt(True, proto, ext=ext, **kw))
    add("ip4/tcp+options", lambda **kw: ippkt(False, 6, tcpopt=b"\x01" * 12,
                                              **kw))
    return S


def encap_shapes():
    """Plain encapsulation as a guest without tunnel offload sends it:
    checksum partial at the inner transport header, the outer UDP
    checksum 0.  (name, factory)."""
    S = []

    def add(name, f):
        S.append((name, f))

    for o6 in (False, True):
        on = "@6" if o6 else "@4"
        for i6 in (False, True):
            for proto in (6, 17):
                nm = "%s/%s%s" % ("ip6" if i6 else "ip4",
                                  "tcp" if proto == 6 else "udp", on)

                def inner(i6=i6, proto=proto, **kw):
                    return ippkt(i6, proto, **kw)
                add("vxlan4789 " + nm, lambda o6=o6, inner=inner, **kw:
                    udp_encap(inner(**kw), VXLAN, 4789, o6, csum=False))
                add("geneve6081 " + nm, lambda o6=o6, inner=inner, **kw:
                    udp_encap(inner(**kw), GENEVE, 6081, o6, csum=False))
                add("gre " + nm, lambda o6=o6, inner=inner, **kw:
                    ip_encap(inner(**kw), "gre", o6))
                add("ipip/sit " + nm, lambda o6=o6, inner=inner, **kw:
                    ip_encap(inner(**kw), "ip", o6))
    t4 = lambda **kw: ippkt(False, 6, **kw)
    u6 = lambda **kw: ippkt(True, 17, **kw)
    # UDP tunnels the series does not follow: csum is completed.  (With
    # FOLLOW_ANY the ones that have a VXLAN or GENEVE header are.)
    add("vxlan on 8472", lambda **kw:
        udp_encap(t4(**kw), VXLAN, 8472, csum=False, known=NOTANY))
    add("vxlan-gpe on 4790, inner ip4", lambda **kw:
        udp_encap(t4(**kw), gpe(1), 4790, teb=False, csum=False,
                  known=NOTANY))
    add("vxlan-gpe on 4789, inner ip4", lambda **kw:
        udp_encap(t4(**kw), gpe(1), 4789, teb=False, csum=False,
                  known=NOTANY))
    add("vxlan flags I|O on 4789", lambda **kw:
        udp_encap(t4(**kw), struct.pack("!II", 0x09000000, 42 << 8), 4789,
                  csum=False, known=False))
    add("vxlan version 1 on 4789", lambda **kw:
        udp_encap(t4(**kw), struct.pack("!II", 0x18000000, 42 << 8), 4789,
                  csum=False, known=False))
    add("vxlan GBP flag on 4789", lambda **kw:
        udp_encap(t4(**kw), struct.pack("!II", 0x88000000, 42 << 8), 4789,
                  csum=False, known=NOTANY))
    add("vxlan reserved byte set on 4789", lambda **kw:
        udp_encap(t4(**kw), struct.pack("!II", 0x08000000, (42 << 8) | 1),
                  4789, csum=False, known=False))
    add("geneve options 8", lambda **kw:
        udp_encap(t4(**kw), geneve(8), 6081, csum=False))
    add("geneve options 252", lambda **kw:
        udp_encap(t4(**kw), geneve(252), 6081, csum=False))
    add("geneve OAM", lambda **kw:
        udp_encap(t4(**kw), geneve(oam=True), 6081, csum=False,
                  known=False))
    add("geneve version 1", lambda **kw:
        udp_encap(t4(**kw), geneve(ver=1), 6081, csum=False, known=False))
    add("geneve proto ip4 (no inner eth)", lambda **kw:
        udp_encap(t4(**kw), geneve(proto=0x0800), 6081, teb=False,
                  csum=False))
    add("geneve proto ip6 (no inner eth)", lambda **kw:
        udp_encap(u6(**kw), geneve(proto=0x86dd), 6081, teb=False,
                  csum=False))
    add("geneve on 4789", lambda **kw:
        udp_encap(t4(**kw), GENEVE, 4789, csum=False, known=NOTANY))
    add("vxlan on 6081", lambda **kw:
        udp_encap(t4(**kw), VXLAN, 6081, csum=False, known=NOTANY))
    add("udp to 53, vxlan-like payload", lambda **kw:
        udp_encap(t4(**kw), VXLAN, 53, csum=False, known=NOTANY))
    add("vxlan4789, outer ip4 options", lambda **kw:
        udp_encap(t4(**kw), VXLAN, 4789, csum=False, ihl=7))
    add("vxlan4789, outer ip6 hbh", lambda **kw:
        udp_encap(t4(**kw), VXLAN, 4789, True, csum=False, ext=("hbh",)))
    add("vxlan4789, inner vlan", lambda **kw:
        udp_encap(eth_inner_vlan(t4(**kw)), VXLAN, 4789, teb=False,
                  csum=False))
    add("vxlan4789, inner ip4 options", lambda **kw:
        udp_encap(ippkt(False, 6, ihl=8, **kw), VXLAN, 4789, csum=False))
    add("vxlan4789, inner ip6 dstopt", lambda **kw:
        udp_encap(ippkt(True, 17, ext=("dst",), **kw), VXLAN, 4789,
                  csum=False))
    add("vxlan4789, inner fragment", lambda **kw:
        udp_encap(ippkt(False, 17, frag=0x2000, **kw), VXLAN, 4789,
                  csum=False))
    add("vxlan4789, inner icmp", lambda **kw:
        udp_encap(ippkt(False, 1, **kw), VXLAN, 4789, csum=False))
    for key, gc, seq in ((1, 0, 0), (0, 1, 0), (0, 0, 1), (1, 1, 1)):
        add("gre%s%s%s" % ("+key" * key, "+csum" * gc, "+seq" * seq),
            lambda key=key, gc=gc, seq=seq, **kw:
            ip_encap(t4(**kw), "gre", key=key, gcsum=gc, seq=seq))
    add("gre teb", lambda **kw: ip_encap(t4(**kw), "gre", teb=True))
    add("gre teb+key @6", lambda **kw:
        ip_encap(u6(**kw), "gre", True, teb=True, key=True))
    add("gre version 1 (pptp)", lambda **kw:
        ip_encap(t4(**kw), "gre", grever=1))
    add("gre routing bit", lambda **kw:
        ip_encap(t4(**kw), "gre", routing=True))
    # Two deep: followed (VIRTIO_NET_ENCAP_MAX_DEPTH).  Three deep: not.
    add("vxlan in vxlan", lambda **kw:
        udp_encap(udp_encap(t4(**kw), VXLAN, 4789, csum=False), VXLAN,
                  4789, csum=False))
    add("vxlan in geneve", lambda **kw:
        udp_encap(udp_encap(t4(**kw), VXLAN, 4789, csum=False), GENEVE,
                  6081, csum=False))
    add("gre in vxlan", lambda **kw:
        udp_encap(ip_encap(t4(**kw), "gre"), VXLAN, 4789, csum=False))
    add("ipip in ipip", lambda **kw:
        ip_encap(ip_encap(t4(**kw), "ip"), "ip"))
    add("ipip in gre @6", lambda **kw:
        ip_encap(ip_encap(u6(**kw), "ip"), "gre", True))
    add("vxlan in geneve with 8 bytes of options", lambda **kw:
        udp_encap(udp_encap(t4(**kw), VXLAN, 4789, csum=False), geneve(8),
                  6081, csum=False))
    add("vxlan on 8472 in vxlan", lambda **kw:
        udp_encap(udp_encap(t4(**kw), VXLAN, 8472, csum=False, known=NOTANY),
                  VXLAN, 4789, csum=False))
    add("vxlan in vxlan in vxlan", lambda **kw:
        udp_encap(udp_encap(udp_encap(t4(**kw), VXLAN, 4789, csum=False),
                            VXLAN, 4789, csum=False), VXLAN, 4789,
                  csum=False))
    add("ipip in ipip in gre", lambda **kw:
        ip_encap(ip_encap(ip_encap(t4(**kw), "ip"), "ip"), "gre"))
    return S


def eth_inner_vlan(p):
    p.prepend(DST_MAC + SRC_MAC + struct.pack("!HHH", 0x8100, 7, p.l3proto))
    return p


def l2_wraps():
    """(name, f(Pkt) -> Pkt with link layer, known-adjust)."""
    return [
        ("eth", lambda p: eth(p)),
        ("eth+vlan", lambda p: eth(p, vlans=(0x8100,))),
        ("eth+qinq", lambda p: eth(p, vlans=(0x88a8, 0x8100))),
        ("eth+nsh", lambda p: eth(nsh(p))),
        ("eth+nsh+md16", lambda p: eth(nsh(p, mdlen=16))),
        ("eth+nsh+nsh", lambda p: eth(nsh(nsh(p)))),
        ("eth+mpls", lambda p: eth(mpls(p))),
        ("eth+vlan+nsh", lambda p: eth(nsh(p), vlans=(0x8100,))),
    ]


def meta_variants(p, n):
    """Virtio header variants for the frame of @p, @n bytes long:
    (name, flags, start, off, verdict) with verdict one of
    honest / bogus / invalid / none."""
    th, co = p.th, p.co
    alt = 6 if co == 16 else 16
    V = [("true", F_NEEDS_CSUM, th, co, "honest"),
         ("start-4", F_NEEDS_CSUM, th - 4, co, "bogus"),
         ("start+4", F_NEEDS_CSUM, th + 4, co, "bogus"),
         ("start+1", F_NEEDS_CSUM, th + 1, co, "bogus"),
         ("start-8,off+8 (same field)", F_NEEDS_CSUM, th - 8, co + 8,
          "bogus"),
         ("other offset %d" % alt, F_NEEDS_CSUM, th, alt, "bogus"),
         ("offset 0", F_NEEDS_CSUM, th, 0, "bogus"),
         ("start at the ip header, offset 10", F_NEEDS_CSUM,
          p.l4[0][0] if p.l4 else 14, 10, "bogus"),
         ("last two bytes", F_NEEDS_CSUM, n - 2, 0, "bogus"),
         ("field ends past the frame", F_NEEDS_CSUM, n - 1, 0, "invalid"),
         ("start past the frame", F_NEEDS_CSUM, n + 20, co, "invalid"),
         ("start 0xfff0", F_NEEDS_CSUM, 0xfff0, co, "invalid"),
         ("no NEEDS_CSUM", 0, 0, 0, "none"),
         ("DATA_VALID", F_DATA_VALID, 0, 0, "none")]
    return V


def expect_for(p, verdict, is_gso, gso_ok=True):
    if verdict == "invalid":
        return {"DROP"}
    if verdict == "none":
        return {"PASS"}
    if is_gso:
        return {"KEEP"} if verdict == "honest" and p.known and gso_ok \
            else {"DROP"}
    if verdict == "honest":
        return {"KEEP"} if p.known else {"FILL"}
    return {"FILL", "DROP"}
