#!/usr/bin/env python3
# 2026-12-11.  Frames with the tunnel fields of the virtio header
# (VIRTIO_NET_HDR_GSO_UDP_TUNNEL_*, outer_th_offset, inner_nh_offset),
# written into a tap with a 24-byte header.  tap0 is bridged to a veth
# without offloads; its peer shows what leaves the host.
#
# Expectations (v14, 2026-12-11: inner_nh_offset is checked against the
# tunnel header by the form of that header, not by the UDP port;
# 2026-12-12: a GSO packet behind a header that is not followed passes
# again if its offsets and lengths agree with the frame, and a tunnel in
# the tunnel does not):
#   a header that is followed: VXLAN (plain, GBP, GPE to IPv4/IPv6/
#   Ethernet), GENEVE, or an IP header right behind UDP (bareudp), on
#   any port
#     GSO, offsets true            KEEP; on egress segmented, inner and
#                                  (with UDP_TUNNEL_CSUM) outer checksums
#                                  right
#     GSO, any offset untrue       DROP
#     GSO, inner_nh in a second    DROP (segmentation sets the lengths of
#     tunnel inside the first      one tunnel only)
#     not GSO (too small), true    KEEP
#   a header that is not followed (GUE, MPLS over UDP, anything else)
#     GSO, an IP header at         KEEP; segmented, checksums right
#     inner_nh, lengths within
#     the frame, csum_start at
#     its transport header
#     GSO, otherwise               DROP
#     not GSO                      FILL
#   with UDP_TUNNEL_CSUM and not GSO the outer checksum is right on egress
from shapes import *
from entries import *

N = [50000]


def nid():
    N[0] += 1
    return N[0]


def gpe_ip(i6):
    return gpe(2 if i6 else 1)


TUNNELS = (
    # name, header (or a function of "inner is IPv6"), port, inner
    # Ethernet, followed
    ("vxlan on 4789", VXLAN, 4789, True, True),
    ("geneve on 6081", GENEVE, 6081, True, True),
    ("geneve+8 bytes of options on 6081", geneve(8), 6081, True, True),
    ("geneve on 4789", GENEVE, 4789, True, True),
    ("vxlan on 6081", VXLAN, 6081, True, True),
    ("vxlan on 8472", VXLAN, 8472, True, True),
    ("vxlan-gpe on 4790, inner ip", gpe_ip, 4790, False, True),
    ("vxlan-gpe on 4789, inner ip", gpe_ip, 4789, False, True),
    ("vxlan-gpe on 4790, inner eth", gpe(3), 4790, True, True),
    ("vxlan-gbp on 4789", gbp(), 4789, True, True),
    ("vxlan-gbp on 8472", gbp(0xffff, True, True), 8472, True, True),
    ("geneve proto ip on 6081", lambda i6: geneve(proto=0x86dd if i6
                                                  else 0x0800), 6081, False,
     True),
    ("ip right behind udp on 6635 (bareudp)", b"", 6635, False, True),
    ("geneve+252 bytes of options on 12345", geneve(252), 12345, True, True),
    # not followed: a GSO packet passes on the strength of its offsets
    ("8-byte header on 5555", bytes(8), 5555, True, False),
    # 2026-12-22, v15: a reading counts only with a whole IP header
    # where it puts one (Sashiko 12-3), so a header that names the other
    # IP version is a header not followed.
    ("vxlan-gpe to the other ip version on 4790",
     lambda i6: gpe(1 if i6 else 2), 4790, False, False),
    ("vxlan-gpe to nsh on 4790", gpe(4), 4790, False, False),
    ("vxlan-gpe with the oam flag on 4790", lambda i6: struct.pack(
        "!BBBBI", 0x0d, 0, 0, 2 if i6 else 1, 42 << 8), 4790, False, False),
    # 2026-12-22, v15: a device with GBP takes any of the low 24 flag
    # bits (VXLAN_GBP_USED_BITS, Sashiko 12-2 and 12-7), RCO among them.
    ("vxlan with the rco flag on 4789", struct.pack("!II", 0x08200000,
                                                    42 << 8), 4789, True,
     True),
    ("vxlan-gbp with the rco flag on 4789", struct.pack("!II", 0x88200000,
                                                        42 << 8), 4789,
     True, True),
    ("vxlan with the reserved byte set on 4789",
     struct.pack("!II", 0x08000000, (42 << 8) | 1), 4789, True, False),
    # 2026-12-22, v15: geneve_udp_encap_recv() takes OAM (Sashiko 12-9).
    ("geneve oam on 6081", geneve(oam=True), 6081, True, True),
    ("geneve version 1 on 6081", geneve(ver=1), 6081, True, False),
    ("geneve proto mpls on 6081", geneve(proto=0x8847), 6081, False, False),
    ("gue on 6080", struct.pack("!BBH", 0, 4, 0), 6080, False, False),
    ("gue with 8 bytes of private data on 5555",
     struct.pack("!BBH", 2, 4, 0) + bytes(8), 5555, False, False),
    ("mpls over udp on 6635", struct.pack("!I", 0x64140), 6635, False,
     False),
)


def mk(o6, i6, proto, hdr, port, teb, paylen, csum, n, **kw):
    if callable(hdr):
        hdr = hdr(i6)
    tag = b"T%07d" % n
    inner = ippkt(i6, proto, tag=tag, sport=1024 + n % 60000, paylen=paylen,
                  **kw.pop("inner", {}))
    p = udp_encap(inner, hdr, port, o6, teb=teb, csum=csum,
                  sport=20000 + n % 40000, **kw)
    return eth(p), tag


def tnl_judge(res, ent, cid, desc, p, tag, flags, gso, gso_size, exp,
              honest, is_gso, d_start=0, d_inner=0, d_outer=0, data=None,
              **kw):
    return judge(res, ent, "tnl/" + cid, desc, p,
                 data if data is not None else p.data, flags, gso, gso_size,
                 p.th + d_start, p.co, exp, honest, outer_th=p.outer_th +
                 d_outer, inner_nh=p.inner_nh + d_inner, is_gso=is_gso,
                 tag=tag, want_outer_csum=bool(flags & F_UDP_TUNNEL_CSUM),
                 **kw)


def gso_matrix(res, ent):
    for name, hdr, port, teb, followed in TUNNELS:
        for o6 in (False, True):
            for i6 in (False, True):
                for proto in (6, 17):
                    if proto == 17 and (i6 != o6):
                        continue
                    it = (GSO_TCPV6 if i6 else GSO_TCPV4) if proto == 6 \
                        else GSO_UDP_L4
                    gt = it | (GSO_TNL6 if o6 else GSO_TNL4)
                    d = "%s, outer ip%d, inner ip%d/%s, gso" % (
                        name, 6 if o6 else 4, 6 if i6 else 4,
                        "tcp" if proto == 6 else "udp")
                    cid = "gso/%s/o%d/i%d%s" % (name, 6 if o6 else 4,
                                                6 if i6 else 4,
                                                "t" if proto == 6 else "u")
                    for csum in (False, True):
                        n = nid()
                        p, tag = mk(o6, i6, proto, hdr, port, teb, 3000,
                                    csum, n)
                        fl = F_NEEDS_CSUM | (F_UDP_TUNNEL_CSUM if csum else 0)
                        tnl_judge(res, ent, cid + "/true" + "+csum" * csum,
                                  d + ", true offsets" +
                                  ", UDP_TUNNEL_CSUM" * csum, p, tag, fl, gt,
                                  1000, {"DROP"} if followed == "other"
                                  else {"KEEP"}, followed != "other", True)
                    for vn, kw in (
                            ("inner_nh+4", dict(d_inner=4, d_start=4)),
                            ("csum_start+4", dict(d_start=4)),
                            ("outer_th+4", dict(d_outer=4)),
                            ("outer_th-4", dict(d_outer=-4)),
                            ("outer_th 0", dict(d_outer=-1000)),
                            ("inner_nh inside the outer udp header",
                             dict(d_inner=-1001))):
                        n = nid()
                        p, tag = mk(o6, i6, proto, hdr, port, teb, 3000,
                                    False, n)
                        if kw.get("d_outer") == -1000:
                            kw = dict(d_outer=-p.outer_th)
                        if kw.get("d_inner") == -1001:
                            kw = dict(d_inner=p.outer_th + 4 - p.inner_nh)
                        tnl_judge(res, ent, cid + "/" + vn, d + ", " + vn, p,
                                  tag, F_NEEDS_CSUM, gt, 1000, {"DROP"},
                                  False, True, **kw)
                    for vn, g2, f2 in (
                            ("outer family bit of the other family",
                             it | (GSO_TNL4 if o6 else GSO_TNL6),
                             F_NEEDS_CSUM),
                            ("both tunnel bits", it | GSO_TNL4 | GSO_TNL6,
                             F_NEEDS_CSUM),
                            ("tunnel bit, no inner gso type",
                             GSO_TNL6 if o6 else GSO_TNL4, F_NEEDS_CSUM),
                            ("tunnel bit, inner ufo",
                             GSO_UDP | (GSO_TNL6 if o6 else GSO_TNL4),
                             F_NEEDS_CSUM),
                            ("no NEEDS_CSUM", gt, 0),
                            ("NEEDS_CSUM and DATA_VALID", gt,
                             F_NEEDS_CSUM | F_DATA_VALID)):
                        if proto == 17 and vn != "no NEEDS_CSUM":
                            continue
                        n = nid()
                        p, tag = mk(o6, i6, proto, hdr, port, teb, 3000,
                                    False, n)
                        exp = {"DROP"}
                        if vn == "NEEDS_CSUM and DATA_VALID":
                            exp = {"DROP", "KEEP"}
                        tnl_judge(res, ent, cid + "/" + vn, d + ", " + vn, p,
                                  tag, f2, g2, 1000, exp, False, True)


def small_matrix(res, ent):
    """Too small to segment: gso_size above the payload."""
    for name, hdr, port, teb, followed in TUNNELS:
        for o6 in (False, True):
            for i6, proto in ((False, 6), (True, 6), (False, 17)):
                it = (GSO_TCPV6 if i6 else GSO_TCPV4) if proto == 6 \
                    else GSO_UDP_L4
                gt = it | (GSO_TNL6 if o6 else GSO_TNL4)
                d = "%s, outer ip%d, inner ip%d/%s, not gso" % (
                    name, 6 if o6 else 4, 6 if i6 else 4,
                    "tcp" if proto == 6 else "udp")
                cid = "small/%s/o%d/i%d%s" % (name, 6 if o6 else 4,
                                              6 if i6 else 4,
                                              "t" if proto == 6 else "u")
                for csum in (False, True):
                    fl = F_NEEDS_CSUM | (F_UDP_TUNNEL_CSUM if csum else 0)
                    cs = "+csum" * csum
                    n = nid()
                    p, tag = mk(o6, i6, proto, hdr, port, teb, 64, csum, n)
                    tnl_judge(res, ent, cid + "/true" + cs, d +
                              ", true offsets" + ", UDP_TUNNEL_CSUM" * csum,
                              p, tag, fl, gt, 1400,
                              {"KEEP"} if followed is True else {"FILL"},
                              True, False)
                    n = nid()
                    p, tag = mk(o6, i6, proto, hdr, port, teb, 64, csum, n)
                    tnl_judge(res, ent, cid + "/csum_start+4" + cs, d +
                              ", csum_start+4", p, tag, fl, gt, 1400,
                              {"FILL", "DROP"}, False, False, d_start=4)
                    n = nid()
                    p, tag = mk(o6, i6, proto, hdr, port, teb, 64, csum, n)
                    tnl_judge(res, ent, cid + "/outer_th+4" + cs, d +
                              ", outer_th+4", p, tag, fl, gt, 1400, {"DROP"},
                              False, False, d_outer=4)
                    # 18 bytes behind the datagram
                    for pad, pn in ((bytes(18), "zero padding"),
                                    (b"\x01" * 18, "non-zero padding")):
                        n = nid()
                        p, tag = mk(o6, i6, proto, hdr, port, teb, 64, csum,
                                    n)
                        # Non-zero padding: the device sums it into the
                        # inner checksum, with or without the series;
                        # only the outer one is judged.
                        tnl_judge(res, ent, cid + "/" + pn + cs,
                                  d + ", 18 bytes of %s" % pn, p, tag, fl, gt,
                                  1400, {"KEEP", "FILL"} if followed is True
                                  else {"FILL"}, csum or pad[0] == 0, False,
                                  data=p.data + pad, outer_only=pad[0] == 1)


def crafted(res, ent):
    """An inner packet that carries a second, valid-looking IP header:
    inner_nh_offset names that one."""
    for port, hdr, tn in ((4789, VXLAN, "vxlan on 4789"),
                          (6081, GENEVE, "geneve on 6081"),
                          (5555, bytes(8), "port 5555")):
        for big in (True, False):
            n = nid()
            tag = b"T%07d" % n
            # real inner: IPv4/UDP; its payload holds IPv4 + TCP
            fake = ippkt(False, 6, tag=tag, paylen=3000 if big else 64)
            real = ippkt(False, 17, payload=bytes(8) + fake.data)
            p = eth(udp_encap(real, hdr, port, csum=False))
            fake_nh = p.th + 8 + 8
            # behind a header that is not followed the claim is all
            # there is: see the pieces in forms()
            exp = ({"KEEP"} if port == 5555 else {"DROP"}) if big else \
                {"FILL", "DROP"}
            judge(res, ent, "tnl/crafted/%s/%s" % (tn, "gso" if big else
                                                   "small"),
                  "%s, inner_nh at an ip header inside the inner udp "
                  "payload, %s" % (tn, "gso" if big else "not gso"), p,
                  p.data, F_NEEDS_CSUM, GSO_TCPV4 | GSO_TNL4, 1000,
                  fake_nh + 20, 16, exp, False, outer_th=p.outer_th,
                  inner_nh=fake_nh, is_gso=big, tag=tag)
    # GENEVE on 4789 with opt_len 9: the first byte, 0x09, has VXLAN's I
    # flag.  Read as VXLAN the "inner frame" is in the options.
    for where in ("real", "options"):
        n = nid()
        tag = b"T%07d" % n
        opts = bytearray(36)
        opts[12:14] = b"\x08\x00"
        opts[14:34] = ip4hdr(A4[2], A4[3], 6, 3020)
        inner = ippkt(False, 6, tag=tag, paylen=3000)
        g9 = struct.pack("!BBHI", 9, 0, 0x6558, 42 << 8) + bytes(opts)
        p = eth(udp_encap(inner, g9, 4789, csum=False))
        nh = p.inner_nh if where == "real" else p.outer_th + 8 + 8 + 14
        judge(res, ent, "tnl/geneve-on-4789-optlen9/" + where,
              "geneve on 4789 with opt_len 9, inner_nh at the %s, gso" %
              ("real inner header" if where == "real" else
               "ip header written into the options"), p, p.data,
              F_NEEDS_CSUM, GSO_TCPV4 | GSO_TNL4, 1000, nh + 20, 16,
              # 2026-12-22, v15: a VXLAN device with GBP reads this header
              # too, and puts the inner header in the options; either
              # reading is a receiver's.
              {"KEEP"} if where == "real" else {"DROP", "KEEP"},
              where == "real",
              outer_th=p.outer_th, inner_nh=nh, is_gso=True, tag=tag)
    # Two encapsulations, inner_nh at the innermost header: the stack
    # would segment it as one tunnel with a long header and leave the
    # lengths of the tunnel in between as they were.
    n = nid()
    tag = b"T%07d" % n
    p = eth(udp_encap(udp_encap(ippkt(False, 6, tag=tag, paylen=3000),
                                VXLAN, 4789, csum=False), VXLAN, 4789,
                      csum=False))
    judge(res, ent, "tnl/vxlan-in-vxlan/gso/innermost",
          "vxlan in vxlan, inner_nh at the innermost ip header, gso", p,
          p.data, F_NEEDS_CSUM, GSO_TCPV4 | GSO_TNL4, 1000, p.th, 16,
          {"DROP"}, False, outer_th=p.outer_th, inner_nh=p.inner_nh,
          is_gso=True, tag=tag)
    # Not a tunnel: a datagram to port 53 whose payload reads as one.
    for port in (53, 4789):
        n = nid()
        tag = b"T%07d" % n
        p = eth(udp_encap(ippkt(False, 6, tag=tag), bytes(8), port,
                          csum=False))
        judge(res, ent, "tnl/port%d-zero-header/small" % port,
              "udp to %d, 8 zero bytes then eth/ip/tcp, tunnel gso type, "
              "not gso" % port, p, p.data, F_NEEDS_CSUM,
              GSO_TCPV4 | GSO_TNL4, 9000, p.th, 16, {"FILL"}, False,
              outer_th=p.outer_th, inner_nh=p.inner_nh, tag=tag)
    # NSH in front of the outer IP header: the stack does not segment a
    # UDP tunnel behind NSH.
    for big in (True, False):
        n = nid()
        tag = b"T%07d" % n
        p = udp_encap(ippkt(False, 6, tag=tag, paylen=3000 if big else 64),
                      VXLAN, 4789, csum=False)
        p = eth(nsh(p))
        judge(res, ent, "tnl/nsh-outer/%s" % ("gso" if big else "small"),
              "eth/nsh/ip4/udp 4789/vxlan/eth/ip4/tcp, tunnel gso type, %s"
              % ("gso" if big else "not gso"), p, p.data, F_NEEDS_CSUM,
              GSO_TCPV4 | GSO_TNL4, 1000, p.th, 16, {"DROP"}, False,
              outer_th=p.outer_th, inner_nh=p.inner_nh, is_gso=big, tag=tag)
    # VLAN in front of the outer IP header
    n = nid()
    tag = b"T%07d" % n
    p = eth(udp_encap(ippkt(False, 6, tag=tag, paylen=3000), VXLAN, 4789,
                      csum=True), vlans=(0x8100,))
    judge(res, ent, "tnl/vlan-outer/gso",
          "eth+vlan/ip4/udp 4789/vxlan/eth/ip4/tcp, gso, UDP_TUNNEL_CSUM", p,
          p.data, F_NEEDS_CSUM | F_UDP_TUNNEL_CSUM, GSO_TCPV4 | GSO_TNL4,
          1000, p.th, 16, {"KEEP"}, True, outer_th=p.outer_th,
          inner_nh=p.inner_nh, is_gso=True, tag=tag, want_outer_csum=True)


def piece_fate(f, p):
    """Walk one frame seen on egress the way a receiver does, outermost
    header first: IPv4 header checksum, the lengths in the IP and UDP
    headers against what is there, every transport checksum.  "right",
    or the first check a receiver drops it at."""
    for nh, th, proto, src, dst, n in p.l4:
        left = len(f) - nh
        if len(src) == 4:
            ihl = (f[nh] & 15) * 4
            if csum_add(f[nh:nh + ihl]) != 0xffff:
                return "dropped: ip header checksum at %d" % nh
            tot = struct.unpack("!H", f[nh + 2:nh + 4])[0]
            if tot > left:
                return "dropped: ip total length beyond the frame at %d" % nh
            n2 = tot - (th - nh)
        else:
            pl = struct.unpack("!H", f[nh + 4:nh + 6])[0]
            if pl + 40 > left:
                return "dropped: ip6 payload length beyond the frame at " \
                    "%d" % nh
            n2 = pl - (th - nh - 40)
        if proto == 17:
            ul = struct.unpack("!H", f[th + 4:th + 6])[0]
            if ul > n2 or ul < 8:
                return "dropped: udp length beyond the datagram at %d" % th
            n2 = ul
        v = verify_l4(f, (nh, th, proto, src, dst, n2))
        if v not in ("ok", "zero"):
            return "dropped: transport checksum at %d" % th
    return "right"


def pieces(res, ent, cid, desc, p, tag, gt, fl, want, inner_nh=None,
           start=None):
    """Send a tunnel GSO frame and say what becomes of every piece that
    leaves the host.  @want: "right" (all pieces right, the payload whole),
    "none wrong" (a piece is right or one a receiver drops; nothing
    passes every check with other bytes than were sent) or "refused"
    (the write fails).  The pieces are read the way @p.l4 lays the frame
    out; @start and @inner_nh are what the virtio header says."""
    ent.obs.drain()
    ent.eobs.drain()
    frame = p.data
    err = ent.send(vh(fl, gt, 1000, p.th if start is None else start,
                      p.co if start is None else 16, 0, ent.vsz, p.outer_th,
                      p.inner_nh if inner_nh is None else inner_nh), frame,
                   p)
    if err or want == "refused":
        res.line(bool(err) and want == "refused", "tnl/pieces/" + cid, desc,
                 "the write is refused" if want == "refused" else want,
                 "write " + err if err else "accepted")
        if not err:
            ent.eobs.get(all_for=0.3)
        return
    key = frame[p.outer_th:p.outer_th + 4]
    segs = ent.eobs.get(all_for=0.3, pred=lambda r:
                        r["frame"][:12] == frame[:12] and
                        r["frame"][p.outer_th:p.outer_th + 4] == key)
    th = p.th
    doff = (frame[th + 12] >> 4) * 4 if p.proto == 6 else 8
    sent = frame[th + doff:]
    fates, got, silent = {}, {}, 0
    for r in segs:
        f = r["frame"]
        fate = piece_fate(f, p)
        fates[fate] = fates.get(fate, 0) + 1
        if fate != "right":
            continue
        nh = p.l4[-1][0]
        tot = struct.unpack("!H", f[nh + 2:nh + 4])[0] if not p.inner_v6 \
            else struct.unpack("!H", f[nh + 4:nh + 6])[0] + 40
        pay = f[th + doff:nh + tot]
        seq = struct.unpack("!I", f[th + 4:th + 8])[0] - 1 if p.proto == 6 \
            else len(b"".join(got[k] for k in sorted(got)))
        if sent[seq:seq + len(pay)] != pay:
            silent += 1
        got[seq] = pay
    whole = b"".join(got[k] for k in sorted(got)) == sent
    n = len(segs)
    text = "%d piece%s: %s%s" % (n, "" if n == 1 else "s", ", ".join(
        "%d %s" % (v, k) for k, v in sorted(fates.items())) or "nothing",
        "; payload whole" if whole else "")
    if silent:
        text += "; %d PASS EVERY CHECK WITH OTHER BYTES" % silent
    if want == "right":
        ok = n > 1 and fates == {"right": n} and whole and not silent
    else:
        ok = n > 0 and not silent
    res.line(ok, "tnl/pieces/" + cid, "%s: %s" % (ent.name, desc),
             "every piece right, payload whole" if want == "right" else
             "no piece wrong and accepted: each is right or one a "
             "receiver drops", text)


def forms(res, ent):
    """The header says where the inner packet is, not the port."""
    fl = F_NEEDS_CSUM
    gt = GSO_TCPV4 | GSO_TNL4
    # A header that reads one way, with inner_nh where another reading
    # would put it and a TCP/IP header waiting there.
    def other(cid, desc, hdr, teb, port, at):
        n = nid()
        tag = b"T%07d" % n
        fake = ippkt(False, 6, tag=tag, paylen=3000)
        real = ippkt(False, 17, payload=bytes(64) + fake.data)
        p = eth(udp_encap(real, hdr, port, teb=teb, csum=False))
        tnl = p.outer_th + 8
        pay = p.th + 8                    # the real inner UDP payload
        fake_nh = tnl + at
        assert pay <= fake_nh <= pay + 64, (cid, pay, fake_nh)
        data = bytearray(p.data)
        # move the fake packet so that it starts at fake_nh
        body = fake.data
        data[fake_nh:fake_nh + len(body)] = body
        data = bytes(data[:len(p.data)])
        judge(res, ent, "tnl/other-reading/" + cid, desc, p, data, fl, gt,
              1000, fake_nh + 20, 16, {"DROP"}, False, outer_th=p.outer_th,
              inner_nh=fake_nh, is_gso=True, tag=tag)

    # inner eth 14 + ip 20 + udp 8 = 42 bytes behind an 8-byte header
    other("vxlan-as-geneve", "vxlan on 4789 (08 00 00 00): inner_nh where "
          "GENEVE with opt_len 8 would put it", VXLAN, True, 4789,
          8 + 32 + 14)
    other("gpe-as-geneve", "vxlan-gpe to ip on 4790 (0c 00 00 01): inner_nh"
          " where GENEVE with opt_len 12 would put it", gpe(1), False, 4790,
          8 + 48)
    other("gbp-as-vxlan+4", "vxlan-gbp on 4789: inner_nh 12 bytes behind "
          "the real inner udp header", gbp(), True, 4789, 8 + 42 + 12)
    other("bare-as-vxlan", "ip right behind udp on 6635: inner_nh where "
          "VXLAN would put it", b"", False, 6635, 8 + 14 + 8)
    # 2026-12-22, Sashiko 12-5 and Fable: an inner IPv6 header right
    # behind UDP whose payload_len is shorter than the datagram, as
    # ip6_rcv_core() takes it, with inner_nh on a TCP/IP header placed
    # in its payload.  v15 took no reading for a header then, and let
    # the claim through the weaker check of a header not followed.
    for short in (0, 4):
        n = nid()
        tag = b"T%07d" % n
        fake = ippkt(False, 6, tag=tag, paylen=3000)
        seglen = 8 + 64 + len(fake.data)
        real = ippkt(True, 17, payload=bytes(64) + fake.data,
                     paylen6=seglen - short)
        p = eth(udp_encap(real, b"", 6635, teb=False, csum=False))
        fake_nh = p.th + 8 + 64
        judge(res, ent, "tnl/bare6-short%d" % short,
              "ip6 right behind udp on 6635, payload_len %d short, "
              "inner_nh on a tcp/ip header in its payload" % short, p,
              p.data, fl, gt, 1000, fake_nh + 20, 16, {"DROP"}, False,
              outer_th=p.outer_th, inner_nh=fake_nh, is_gso=True, tag=tag)
    # 2026-12-22, Sashiko 12-6: nine VLAN tags in the inner Ethernet
    # header, one more than the stack walks (VLAN_MAX_DEPTH), and
    # inner_nh on a TCP/IP header in the inner UDP payload.
    for tags in (8, 9):
        n = nid()
        tag = b"T%07d" % n
        fake = ippkt(False, 6, tag=tag, paylen=3000)
        real = ippkt(False, 17, payload=bytes(64) + fake.data)
        hdr = DST_MAC + SRC_MAC + struct.pack("!HH", 0x8100, 5) * tags + \
            struct.pack("!H", 0x0800)
        real.prepend(hdr, "eth+%dvlan" % tags)
        p = eth(udp_encap(real, VXLAN, 4789, teb=False, csum=False))
        fake_nh = p.outer_th + 8 + 8 + len(hdr) + 20 + 8 + 64
        judge(res, ent, "tnl/vlan%d-fake" % tags,
              "vxlan on 4789, inner eth with %d vlan tags, inner_nh on a "
              "tcp/ip header in the inner udp payload, gso" % tags, p,
              p.data, fl, gt, 1000, fake_nh + 20, 16, {"DROP"}, False,
              outer_th=p.outer_th, inner_nh=fake_nh, is_gso=True, tag=tag)
    # 2026-12-22, Sashiko 12-8: inner IPv4 total length 0, as BIG TCP
    # writes it, behind a header that is followed and one that is not.
    # Through a virtio header the packet is below 64K; recorded.
    for cid, hdr, port, teb in (("vxlan", VXLAN, 4789, True),
                                ("gue-like on 5555", b"\0" * 4, 5555,
                                 False)):
        n = nid()
        p, tag = mk(False, False, 6, hdr, port, teb, 3000, False, n,
                    inner=dict(tot=0))
        judge(res, ent, "tnl/tot0/" + cid,
              "%s, inner ipv4 tot_len 0, gso, true offsets" % cid, p,
              p.data, fl, gt, 1000, p.th, 16, {"DROP", "KEEP"}, True,
              outer_th=p.outer_th, inner_nh=p.inner_nh, is_gso=True,
              tag=tag)
    # 2026-12-22, Sashiko 13-3: a plain datagram to 4789 whose payload is
    # not VXLAN, NEEDS_CSUM at the outer UDP header, not GSO.
    n = nid()
    tag = b"T%07d" % n
    p = eth(ippkt(False, 17, tag=tag, dport=4789, paylen=200))
    judge(res, ent, "tnl/plain-udp-4789", "plain udp to 4789, payload not"
          " vxlan, csum at the udp header, not gso", p, p.data, fl, 0, 0,
          p.th, p.co, {"KEEP"}, True, tag=tag)
    # GENEVE whose first byte is VXLAN's I flag: opt_len 8 words
    for where in ("real", "options"):
        n = nid()
        tag = b"T%07d" % n
        opts = bytearray(32)
        opts[12:14] = b"\x08\x00"
        opts[14:32] = ip4hdr(A4[2], A4[3], 6, 3020)[:18]
        inner = ippkt(False, 6, tag=tag, paylen=3000)
        g8 = struct.pack("!BBHI", 8, 0, 0x6558, 42 << 8) + bytes(opts)
        p = eth(udp_encap(inner, g8, 4789, csum=False))
        nh = p.inner_nh if where == "real" else p.outer_th + 8 + 8 + 14
        judge(res, ent, "tnl/geneve-on-4789-optlen8/" + where,
              "geneve on 4789 with opt_len 8 (first byte 0x08), inner_nh at "
              "the %s, gso" % ("real inner header" if where == "real" else
                               "ip header written into the options"), p,
              p.data, fl, gt, 1000, nh + 20, 16,
              # 2026-12-22, v15: a VXLAN device with GBP reads this header
              # too, and puts the inner header in the options; either
              # reading is a receiver's.
              {"KEEP"} if where == "real" else {"DROP", "KEEP"},
              where == "real",
              outer_th=p.outer_th, inner_nh=nh, is_gso=True, tag=tag)
    # What becomes of the pieces.  Datagrams to ports nothing tunnels on,
    # whose payload has the form of a tunnel.
    for cid, hdr, teb, port in (("vxlan-form on 53", VXLAN, True, 53),
                                ("geneve-form on 53", geneve(16), True, 53),
                                ("gpe-form on 443", gpe(1), False, 443),
                                ("gbp-form on 123", gbp(), True, 123),
                                ("ip-form on 5353", b"", False, 5353)):
        for csum in (False, True):
            n = nid()
            p, tag = mk(False, False, 6, hdr, port, teb, 3000, csum, n)
            pieces(res, ent, cid + "+csum" * csum,
                   "udp to %d whose payload has the form of a tunnel, gso%s"
                   % (port, ", UDP_TUNNEL_CSUM" * csum), p, tag, gt,
                   fl | (F_UDP_TUNNEL_CSUM if csum else 0), "right")
    # Two tunnels deep, inner_nh at the innermost header.
    t4 = lambda tag: ippkt(False, 6, tag=tag, paylen=3000)
    for cid, mid, mport, mteb, out, oport, exp in (
            ("vxlan in vxlan", VXLAN, 4789, True, VXLAN, 4789, "DROP"),
            ("vxlan in geneve", VXLAN, 4789, True, GENEVE, 6081, "DROP"),
            ("geneve+options in vxlan on 8472", geneve(8), 6081, True,
             VXLAN, 8472, "DROP"),
            ("ip-in-udp in vxlan", b"", 6635, False, VXLAN, 4789, "DROP")):
        for csum in (False, True):
            n = nid()
            tag = b"T%07d" % n
            p = eth(udp_encap(udp_encap(t4(tag), mid, mport, teb=mteb,
                                        csum=csum), out, oport, csum=csum))
            f2 = fl | (F_UDP_TUNNEL_CSUM if csum else 0)
            judge(res, ent, "tnl/nested/%s/gso%s" % (cid, "+csum" * csum),
                  "%s, inner_nh at the innermost ip header, gso%s" %
                  (cid, ", UDP_TUNNEL_CSUM" * csum), p, p.data, f2, gt,
                  1000, p.th, 16, {exp}, False, outer_th=p.outer_th,
                  inner_nh=p.inner_nh, is_gso=True, tag=tag)
            n = nid()
            tag = b"T%07d" % n
            p = eth(udp_encap(udp_encap(t4(tag), mid, mport, teb=mteb,
                                        csum=csum), out, oport, csum=csum))
            pieces(res, ent, "nested/%s%s" % (cid, "+csum" * csum),
                   "%s, inner_nh at the innermost ip header, gso%s" %
                   (cid, ", UDP_TUNNEL_CSUM" * csum), p, tag, gt, f2,
                   "refused")
    unknown_forms(res, ent)
    # Three deep, and a tunnel that is not UDP in the middle: not followed.
    for cid, build in (
            ("vxlan in vxlan in vxlan", lambda tag: udp_encap(udp_encap(
                udp_encap(t4(tag), VXLAN, 4789, csum=False), VXLAN, 4789,
                csum=False), VXLAN, 4789, csum=False)),
            ("gre in vxlan", lambda tag: udp_encap(ip_encap(
                t4(tag), "gre"), VXLAN, 4789, csum=False))):
        n = nid()
        tag = b"T%07d" % n
        p = eth(build(tag))
        if p.inner_nh is None:
            p.inner_nh = p.th - 20
        judge(res, ent, "tnl/nested/%s/gso" % cid,
              "%s, inner_nh at the innermost ip header, gso" % cid, p,
              p.data, fl, gt, 1000, p.th, 16, {"DROP"}, False,
              outer_th=p.outer_th, inner_nh=p.inner_nh, is_gso=True, tag=tag)


def unknown_forms(res, ent):
    """A GSO packet behind a tunnel header that is not followed."""
    fl = F_NEEDS_CSUM
    gt = GSO_TCPV4 | GSO_TNL4
    GUE = struct.pack("!BBH", 0, 4, 0)
    # every piece that leaves is right
    for cid, hdr, teb, port in (
            ("gue on 6080", GUE, False, 6080),
            ("gue with private data on 5555",
             struct.pack("!BBH", 2, 4, 0) + bytes(8), False, 5555),
            ("mpls over udp on 6635", struct.pack("!I", 0x64140), False,
             6635),
            ("8 zero bytes on 5555", bytes(8), True, 5555),
            ("vxlan with the rco flag on 4789",
             struct.pack("!II", 0x08200000, 42 << 8), True, 4789)):
        for csum in (False, True):
            n = nid()
            p, tag = mk(False, False, 6, hdr, port, teb, 3000, csum, n)
            pieces(res, ent, "unknown/" + cid + "+csum" * csum,
                   "%s, gso%s" % (cid, ", UDP_TUNNEL_CSUM" * csum), p, tag,
                   gt, fl | (F_UDP_TUNNEL_CSUM if csum else 0), "right")
    # A second IP header in the payload of the inner UDP datagram, and
    # inner_nh at that one.  Nothing says which is the inner packet:
    # read by the claim every piece is right, read the other way every
    # piece is one a receiver drops.
    for view in ("claim", "frame"):
        n = nid()
        tag = b"T%07d" % n
        fake = ippkt(False, 6, tag=tag, paylen=3000)
        real = ippkt(False, 17, payload=bytes(8) + fake.data)
        p = eth(udp_encap(real, GUE, 6080, teb=False, csum=False))
        fake_nh = p.th + 8 + 8
        q = p
        if view == "claim":
            q = Pkt(p.data, fake_nh + 20, 16, 6, False, True, p.name)
            q.outer_th, q.inner_nh = p.outer_th, fake_nh
            q.l4 = [p.l4[0], (fake_nh, fake_nh + 20, 6, A4[2], A4[3],
                              len(fake.data) - 20)]
        pieces(res, ent, "unknown/second ip header in the payload, read "
               "by the %s" % view,
               "gue on 6080, inner_nh at an ip header inside the inner udp "
               "payload, gso; the pieces read %s" %
               ("as the virtio header says" if view == "claim" else
                "with the inner packet right behind the gue header"), q,
               tag, gt, fl, "right" if view == "claim" else "none wrong",
               inner_nh=fake_nh, start=fake_nh + 20)
    # Lengths that do not agree with the frame.
    for cid, what in (("inner total length beyond the frame", "tot"),
                      ("inner total length below the header", "tot0"),
                      ("inner total length 0", "tot00"),
                      ("outer udp length beyond the frame", "ulen"),
                      ("outer udp length 4", "ulen4"),
                      ("inner ip6 payload length beyond the frame", "pl6"),
                      ("inner ip6 payload length 0", "pl0")):
        n = nid()
        tag = b"T%07d" % n
        i6 = what in ("pl6", "pl0")
        inner = ippkt(i6, 6, tag=tag, paylen=3000, sport=1024 + n % 60000)
        ul = 8 + 4 + len(inner.data)
        p = eth(udp_encap(inner, GUE, 6080, teb=False, csum=False,
                          ulen={"ulen": ul + 64, "ulen4": 4}.get(what)))
        d = bytearray(p.data)
        if what == "tot":
            d[p.inner_nh + 2:p.inner_nh + 4] = struct.pack(
                "!H", len(d) - p.inner_nh + 1)
        elif what == "tot0":
            d[p.inner_nh + 2:p.inner_nh + 4] = struct.pack("!H", 19)
        elif what == "tot00":
            # iph_totlen(): on a TCP GSO packet 0 stands for the rest
            d[p.inner_nh + 2:p.inner_nh + 4] = b"\0\0"
        elif what == "pl6":
            d[p.inner_nh + 4:p.inner_nh + 6] = struct.pack(
                "!H", len(d) - p.inner_nh - 40 + 1)
        elif what == "pl0":
            d[p.inner_nh + 4:p.inner_nh + 6] = b"\0\0"
        judge(res, ent, "tnl/unknown/lengths/" + cid,
              "gue on 6080, gso, %s" % cid, p, bytes(d), fl,
              (GSO_TCPV6 if i6 else GSO_TCPV4) | GSO_TNL4, 1000, p.th, 16,
              {"KEEP"} if what in ("pl0", "tot00") else {"DROP"}, False,
              outer_th=p.outer_th, inner_nh=p.inner_nh, is_gso=True, tag=tag)


def outer_csum(res, ent):
    """UDP_TUNNEL_CSUM on packets too small to segment: the outer
    checksum is computed at the entry."""
    fl = F_NEEDS_CSUM | F_UDP_TUNNEL_CSUM
    for o6 in (False, True):
        gt = GSO_TCPV4 | (GSO_TNL6 if o6 else GSO_TNL4)
        v = "o6" if o6 else "o4"
        # stray bytes between the VXLAN header and the inner frame
        for junk in (1, 2, 3):
            n = nid()
            p, tag = mk(o6, False, 6, VXLAN + b"\x01" * junk, 4789, True,
                        101, True, n)
            tnl_judge(res, ent, "outer/%s/junk%d" % (v, junk),
                      "vxlan on 4789 with %d stray byte(s) behind the header,"
                      " not gso" % junk, p, tag, fl, gt, 1400, {"FILL"},
                      True, False)
        # uh->len that is not the datagram's
        for un, delta, exp in (("40 short", -40, {"KEEP", "FILL"}),
                               ("64 long", 64, {"DROP"}),
                               ("4", None, {"DROP"})):
            n = nid()
            tag = b"T%07d" % n
            inner = ippkt(False, 6, tag=tag, paylen=101, sport=1024 + n % 60000)
            ul = 8 + 8 + 14 + len(inner.data)
            p = eth(udp_encap(inner, VXLAN, 4789, o6, csum=True,
                              ulen=4 if delta is None else ul + delta,
                              sport=20000 + n % 40000))
            got, rec = tnl_judge(res, ent, "outer/%s/uh->len %s" % (v, un),
                                 "vxlan on 4789, outer uh->len %s, not gso"
                                 % un, p, tag, fl, gt, 1400, exp, False,
                                 False)
            if rec is not None and delta == -40:
                # judged over the length the UDP header gives
                o = ent.eobs.get(0.5, lambda r: tag in r["frame"])
                nh, th, proto, src, dst, _ = p.l4[0]
                v2 = "not seen" if o is None else verify_l4(
                    o["frame"], (nh, th, 17, src, dst, ul - 40))
                res.line(v2 == "ok", "tnl/outer/%s/uh->len 40 short/egress"
                         % v, "the outer checksum over uh->len on egress",
                         "ok", v2)
    # Outer IPv6 Routing headers (RFC 8200 8.1: the pseudo-header has the
    # final destination)
    gt = GSO_TCPV4 | GSO_TNL6
    for ext, exp in ((("srh",), None), (("rt0left",), None), (("rt2",), None),
                     (("rt0",), {"DROP"}), (("rt3",), {"DROP"}),
                     (("srh", "srh"), {"DROP"}),
                     (("rt0left", "rt2"), None), (("hbh", "srh", "dst"),
                                                  None)):
        for full in (False, True):
            n = nid()
            ikw = dict(frag=0x2000) if full else {}
            p, tag = mk(True, False, 6, VXLAN, 4789, True, 100, True, n,
                        ext=ext, inner=ikw)
            e = exp or ({"FILL"} if full else {"KEEP"})
            tnl_judge(res, ent, "outer/rh/%s/%s" % ("+".join(ext), "full" if
                      full else "lco"),
                      "outer ip6 with %s, vxlan on 4789, not gso, inner %s" %
                      ("+".join(ext), "first fragment (summed in full)" if
                       full else "partial (lco)"), p, tag, fl, gt, 1400, e,
                      exp is None, False, outer_only=True)


def not_negotiated(res):
    for vsz in (10, 12):
        e = TunTap("tap1", vsz=vsz)
        n = nid()
        p, tag = mk(False, False, 6, VXLAN, 4789, True, 3000, False, n)
        tnl_judge(res, e, "nonego/vnet%d" % vsz,
                  "tunnel gso type on a device with a %d-byte header" % vsz,
                  p, tag, F_NEEDS_CSUM, GSO_TCPV4 | GSO_TNL4, 1000, {"DROP"},
                  False, True)
        e.close()


def main():
    res = Results("tnl")
    print("# kernel", os.uname().release, flush=True)
    sh("sysctl -qw net.ipv6.conf.all.disable_ipv6=1 "
       "net.ipv6.conf.default.disable_ipv6=1")
    sh("ip link add br0 type bridge; ip link add vA type veth peer name vB")
    sh("ip link set vA mtu 9000 master br0; ip link set vB mtu 9000 up; "
       "ip link set vA up; ip link set br0 mtu 9000 up")
    sh("ethtool -K vA tx off sg off tso off gso off gro off; "
       "ethtool -K vB gro off", check=True)
    tap0 = TunTap("tap0", vsz=24, bridge="br0")
    tap0.eobs = Cap("vB")
    time.sleep(0.5)
    gso_matrix(res, tap0)
    small_matrix(res, tap0)
    crafted(res, tap0)
    forms(res, tap0)
    outer_csum(res, tap0)
    tap0.close()
    not_negotiated(res)
    sh("ip link del br0; ip link del vA")
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
