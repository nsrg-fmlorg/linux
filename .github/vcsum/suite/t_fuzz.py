#!/usr/bin/env python3
# 2026-12-11.  Mutation fuzzer for the virtio net header paths.
#
# Seeds are the shapes of the matrix with their true headers.  Each round
# mutates the virtio header, the frame, or both, sends the result through
# one entry and checks what must hold whatever the input:
#
#   I1  the kernel does not warn, oops or trip a sanitizer
#   I2  a frame that is still CHECKSUM_PARTIAL behind the entry has
#       csum_start/csum_offset at a TCP or UDP checksum field that an
#       independent parser (ref_allowed() below) finds by walking the
#       frame from its first byte
#   I3  a frame whose checksum was completed has the value
#       skb_checksum_help() computes
#   I4  a frame without NEEDS_CSUM is not modified
#
# On a kernel built with the test-only counters (/proc/vnet_test_cnt) the
# number of times each branch of the validation was reached is printed,
# and a branch never reached fails the stage: a fuzzer that does not get
# past the first check proves nothing.
#
# FUZZ_SECS (per entry, default 60), FUZZ_SEED.
import random
from shapes import *
from entries import *

SECS = float(os.environ.get("FUZZ_SECS", "60"))
SEED = int(os.environ.get("FUZZ_SEED", "20261211"))
CNT = "/proc/vnet_test_cnt"


# ------------------------------------------------- reference parser

def ref_l3(f, off, proto, depth=0):
    """-> (th, ipproto, is_v6) or None.  Strict: anything odd is None."""
    if proto == 0x0800:
        if len(f) < off + 20 or f[off] >> 4 != 4:
            return None
        ihl = (f[off] & 15) * 4
        if ihl < 20 or len(f) < off + ihl:
            return None
        if struct.unpack("!H", f[off + 6:off + 8])[0] & 0x3fff:
            return None
        return off + ihl, f[off + 9], False
    if proto == 0x86dd:
        if len(f) < off + 40 or f[off] >> 4 != 6:
            return None
        nh, th = f[off + 6], off + 40
        for _ in range(12):
            if nh in (0, 60, 43):
                if len(f) < th + 8:
                    return None
                nh, th = f[th], th + (f[th + 1] + 1) * 8
            elif nh in (44, 51, 59):
                return None
            else:
                return th, nh, True
        return None
    return None


def ref_start(f, kind, pi_proto):
    """Where the outermost L3 header is: (off, ethertype) or None."""
    if kind == "l3":
        if pi_proto == 0x894f:
            off, proto = 0, 0x894f
        elif not f:
            return None
        elif f[0] >> 4 == 4:
            off, proto = 0, 0x0800
        elif f[0] >> 4 == 6:
            off, proto = 0, 0x86dd
        else:
            return None
        if pi_proto not in (0, proto):
            return None
    else:
        if len(f) < 14:
            return None
        proto = struct.unpack("!H", f[12:14])[0]
        off = 14
        n = 0
        while proto in (0x8100, 0x88a8):
            if len(f) < off + 4 or n == 8:
                return None
            proto = struct.unpack("!H", f[off + 2:off + 4])[0]
            off += 4
            n += 1
    n = 0
    while proto == 0x894f:
        if n == 4 or len(f) < off + 8:
            return None
        ln = (struct.unpack("!H", f[off:off + 2])[0] & 0x3f) * 4
        if ln < 8:
            return None
        proto = {1: 0x0800, 2: 0x86dd, 3: 0x6558, 4: 0x894f,
                 5: 0x8847}.get(f[off + 3], 0)
        off += ln
        n += 1
    return off, proto


def ref_teb(f, off):
    if len(f) < off + 14:
        return None
    proto = struct.unpack("!H", f[off + 12:off + 14])[0]
    off += 14
    n = 0
    while proto in (0x8100, 0x88a8):
        if len(f) < off + 4 or n == 8:
            return None
        proto = struct.unpack("!H", f[off + 2:off + 4])[0]
        off += 4
        n += 1
    return off, proto


def ref_udp_tnl(f, th):
    """Inner (off, ethertype) of VXLAN on 4789 / GENEVE on 6081; with
    FOLLOW_ANY by the form of the header on any port, but not for an IP
    header right behind the UDP header."""
    if ANY:
        if len(f) > th + 8 and f[th + 8] >> 4 in (4, 6):
            return None
        return ref_tnl_hdr(f, th)
    if len(f) < th + 16:
        return None
    dport = struct.unpack("!H", f[th + 2:th + 4])[0]
    o = th + 8
    if dport == 4789:
        if f[o] != 0x08 or f[o + 1:o + 4] != b"\0\0\0" or f[o + 7]:
            return None
        return ref_teb(f, o + 8)
    if dport == 6081:
        if f[o] >> 6 or f[o + 1] & 0x80:
            return None
        proto = struct.unpack("!H", f[o + 2:o + 4])[0]
        o += 8 + (f[o] & 0x3f) * 4
        return ref_teb(f, o) if proto == 0x6558 else (o, proto)
    return None


def ref_teb_deep(f, off):
    """True if the Ethernet header at @off has more VLAN tags than the
    stack walks, and the frame holds the next one."""
    if len(f) < off + 14:
        return False
    proto = struct.unpack("!H", f[off + 12:off + 14])[0]
    off += 14
    for _ in range(8):
        if proto not in (0x8100, 0x88a8) or len(f) < off + 4:
            return False
        proto = struct.unpack("!H", f[off + 2:off + 4])[0]
        off += 4
    return proto in (0x8100, 0x88a8) and len(f) >= off + 4


def ref_tnl_reading(f, th, geneve):
    """One reading of what is behind the UDP header at @th, whatever the
    port (v15, 2026-12-22): without @geneve an IP header (bareudp) or
    VXLAN (plain, with GBP any of the low 24 flag bits, GPE to IPv4/
    IPv6/Ethernet); with @geneve GENEVE, OAM too.  (off, ethertype), or
    "deep" for an inner Ethernet header with too many VLAN tags, or
    None."""
    o = th + 8
    if len(f) < o + 1:
        return None
    if not geneve:
        if f[o] >> 4 == 4:
            return o, 0x0800
        if f[o] >> 4 == 6:
            return o, 0x86dd
    if len(f) < o + 8:
        return None
    b = f[o:o + 8]
    if not geneve:
        if b[7]:
            return None
        if bytes(b[:4]) == b"\x08\0\0\0" or b[0] in (0x08, 0x88):
            proto = 0x6558
        elif b[0] == 0x0c and b[1] == 0 and b[2] == 0 and b[3] in (1, 2, 3):
            proto = {1: 0x0800, 2: 0x86dd, 3: 0x6558}[b[3]]
        else:
            return None
        o += 8
    else:
        if b[0] >> 6:
            return None
        proto = struct.unpack("!H", b[2:4])[0]
        o += 8 + (b[0] & 0x3f) * 4
    if proto == 0x6558:
        if ref_teb_deep(f, o):
            return "deep"
        r = ref_teb(f, o)
        if not r:
            return None
        o, proto = r
    return (o, proto) if proto in (0x0800, 0x86dd) else None


def ref_tnl_check(f, th, inner_nh, want):
    """1 if a reading puts the inner header at @inner_nh, -1 if some
    reading finds a whole IP header elsewhere (or cannot be segmented),
    0 if no reading counts."""
    found = False
    for g in (False, True):
        r = ref_tnl_reading(f, th, g)
        if r == "deep":
            found = True
            continue
        if not r:
            continue
        if r == (inner_nh, want):
            return 1
        if ref_ip_whole(f, th, r[0], r[1]):
            found = True
    return -1 if found else 0


def ref_tnl_hdr(f, th):
    """The first reading, for FOLLOW_ANY in ref_udp_tnl()."""
    for g in (False, True):
        r = ref_tnl_reading(f, th, g)
        if r and r != "deep":
            return r
    return None


DEPTH = 2                       # VIRTIO_NET_ENCAP_MAX_DEPTH


def l4_field_ok(f, th, ipproto, start, off, end=None):
    end = len(f) if end is None else end
    if start != th:
        return False
    if ipproto == 6:
        return off == 16 and len(f) >= th + 20
    if ipproto == 17:
        return off == 6 and len(f) >= th + 8
    return False


def gso_ok(gso, ipproto, v6):
    g = gso & 0x1f
    if g == 0:
        return True
    if g == GSO_TCPV4:
        return ipproto == 6 and not v6
    if g == GSO_TCPV6:
        return ipproto == 6 and v6
    if g in (GSO_UDP, GSO_UDP_L4):
        return ipproto == 17
    return False


def ref_encap(f, th, ipproto):
    """Inner ((off, ethertype), end) of IPIP, IPv6-in-IP, GRE, or VXLAN
    on 4789 / GENEVE on 6081, or None."""
    end = len(f)
    if ipproto == 4:
        return (th, 0x0800), end
    if ipproto == 41:
        return (th, 0x86dd), end
    if ipproto == 47:
        if len(f) < th + 4:
            return None
        fl = struct.unpack("!H", f[th:th + 2])[0]
        if fl & 0x4007:
            return None
        proto = struct.unpack("!H", f[th + 2:th + 4])[0]
        o = th + 4 + 4 * (bool(fl & 0x8000) + bool(fl & 0x2000) +
                          bool(fl & 0x1000))
        inner = ref_teb(f, o) if proto == 0x6558 else (o, proto)
        return (inner, end) if inner else None
    if ipproto == 17:
        inner = ref_udp_tnl(f, th)
        if not inner:
            return None
        ul = struct.unpack("!H", f[th + 4:th + 6])[0]
        if ul < 8 or ul > len(f) - th:
            return None
        return inner, th + ul
    return None


def ref_ip_whole(f, th, off, proto):
    """An IPv4 header whose checksum is right, or an IPv6 packet that
    ends no later than the UDP datagram at @th."""
    if proto == 0x0800:
        if len(f) < off + 20:
            return False
        ihl = (f[off] & 15) * 4
        if ihl < 20 or len(f) < off + ihl:
            return False
        return csum_add(f[off:off + ihl]) == 0xffff
    if len(f) < off + 40 or f[off] >> 4 != 6:
        return False
    pl = struct.unpack("!H", f[off + 4:off + 6])[0]
    ul = struct.unpack("!H", f[th + 4:th + 6])[0]
    # v15: shorter is a header too, ip6_rcv_core() trims to it
    return (pl + 40 + off - th) & 0xffff <= ul


def ref_unknown_ok(f, th, inner_nh, want, tcp=False):
    """A tunnel header that is not followed: do the lengths in the outer
    UDP header and in the IP header at inner_nh agree with the frame?"""
    if len(f) < inner_nh + (40 if want == 0x86dd else 20):
        return False
    ul = struct.unpack("!H", f[th + 4:th + 6])[0]
    if len(f) - th <= 0xffff and (ul < 8 or ul > len(f) - th):
        return False
    left = len(f) - inner_nh
    if want == 0x0800:
        tot = struct.unpack("!H", f[inner_nh + 2:inner_nh + 4])[0]
        if not tot and tcp:
            return True
        return (f[inner_nh] & 15) * 4 <= tot <= left
    pl = struct.unpack("!H", f[inner_nh + 4:inner_nh + 6])[0]
    return not pl or pl + 40 <= left


def ref_allowed(f, kind, pi_proto, start, off, sent_gso, inner_nh,
                is_gso=False):
    """May a frame keep CHECKSUM_PARTIAL with this csum_start/offset?"""
    s = ref_start(f, kind, pi_proto)
    if not s:
        return False
    r = ref_l3(f, s[0], s[1])
    if not r:
        return False
    th, ipproto, v6 = r
    if sent_gso & (GSO_TNL4 | GSO_TNL6):
        # Tunnel GSO type: the inner network header is where the tunnel
        # header puts it (one tunnel: a tunnel in the tunnel is not
        # segmented right), and the transport header found from there
        # must be the one named.  Behind a header that is not followed a
        # GSO packet passes if its lengths agree with the frame.
        v6 = (sent_gso & 0x1f) == GSO_TCPV6
        if (sent_gso & 0x1f) == GSO_UDP_L4 and len(f) > inner_nh:
            v6 = f[inner_nh] >> 4 == 6
        want = 0x86dd if v6 else 0x0800
        if ipproto != 17:
            return False
        c = ref_tnl_check(f, th, inner_nh, want)
        if c < 0:
            return False
        if c == 0 and (not is_gso or not ref_unknown_ok(
                f, th, inner_nh, want, (sent_gso & 0x1f) == GSO_TCPV4)):
            return False
        r = ref_l3(f, inner_nh, want)
        return bool(r) and l4_field_ok(f, r[0], r[1], start, off)
    if start <= th:
        return l4_field_ok(f, th, ipproto, start, off) and \
            gso_ok(sent_gso, ipproto, v6)
    if sent_gso & 0x1f:
        return False
    end = len(f)
    for _ in range(DEPTH):
        e = ref_encap(f, th, ipproto)
        if not e:
            return False
        end = min(end, e[1])
        r = ref_l3(f, e[0][0], e[0][1])
        if not r:
            return False
        th, ipproto, v6 = r
        if start > th:
            continue
        return l4_field_ok(f, th, ipproto, start, off) and \
            start + off + 2 <= end
    return False


# ------------------------------------------------------------ seeds

def seeds(kind):
    out = []
    sh_ = l3_shapes() + encap_shapes()
    for i, (name, f) in enumerate(sh_):
        for big in (False, True):
            wraps = [(None, None)] if kind == "l3" else l2_wraps()
            for wname, wrap in wraps:
                p = f(sport=2000 + i, paylen=2500 if big else 40)
                if wrap:
                    p = wrap(p)
                gso = 0
                if big and p.proto in (6, 17):
                    i6 = p.inner_v6 if p.depth else p.v6
                    gso = GSO_UDP_L4 if p.proto == 17 else \
                        GSO_TCPV6 if i6 else GSO_TCPV4
                out.append(dict(p=p, f=p.data, flags=F_NEEDS_CSUM, gso=gso,
                                gs=1000 if gso else 0, st=p.th, off=p.co,
                                hl=0, oth=0, inh=0, pi=p.l3proto))
    if kind == "eth":
        for name, hdr, port, teb in (("vx", VXLAN, 4789, True),
                                     ("gn", GENEVE, 6081, True),
                                     ("gn8", geneve(8), 6081, True),
                                     ("vx8472", VXLAN, 8472, True),
                                     ("gn4789", GENEVE, 4789, True),
                                     ("gbp", gbp(), 4789, True),
                                     ("bare", b"", 6635, False),
                                     ("gpe", None, 4790, False),
                                     ("gue", struct.pack("!BBH", 0, 4, 0),
                                      6080, False),
                                     ("mplsudp", struct.pack("!I", 0x64140),
                                      6635, False),
                                     ("vxvx", VXLAN, 4789, True)):
            for o6 in (False, True):
                for i6 in (False, True):
                    for proto in (6, 17):
                        for big in (False, True):
                            for cs in (0, F_UDP_TUNNEL_CSUM):
                                h = gpe(2 if i6 else 1) if hdr is None \
                                    else hdr
                                p = udp_encap(
                                    ippkt(i6, proto,
                                          paylen=2500 if big else 40),
                                    h, port, o6, teb=teb, csum=bool(cs))
                                if name == "vxvx":
                                    p = udp_encap(p, VXLAN, 4789, o6,
                                                  csum=bool(cs))
                                p = eth(p)
                                it = GSO_UDP_L4 if proto == 17 else \
                                    GSO_TCPV6 if i6 else GSO_TCPV4
                                out.append(dict(
                                    p=p, f=p.data, flags=F_NEEDS_CSUM | cs,
                                    gso=it | (GSO_TNL6 if o6 else GSO_TNL4),
                                    gs=1000, st=p.th, off=p.co, hl=0,
                                    oth=p.outer_th, inh=p.inner_nh,
                                    pi=p.l3proto))
        for ext in (("srh",), ("rt2",), ("rt0left",), ("hbh", "srh"),
                    ("srh", "srh"), ("rt3",)):
            for big in (False, True):
                p = eth(udp_encap(ippkt(False, 6, paylen=2500 if big else
                                        40), VXLAN, 4789, True, csum=True,
                                  ext=ext))
                out.append(dict(p=p, f=p.data,
                                flags=F_NEEDS_CSUM | F_UDP_TUNNEL_CSUM,
                                gso=GSO_TCPV4 | GSO_TNL6, gs=1000, st=p.th,
                                off=p.co, hl=0, oth=p.outer_th,
                                inh=p.inner_nh, pi=p.l3proto))
    return out


def mutate(rnd, s, allseeds):
    c = dict(s)
    f = bytearray(c["f"])
    p = c["p"]
    for _ in range(rnd.choice((1, 1, 1, 2, 2, 3))):
        k = rnd.randrange(22)
        if k == 0:
            c["st"] = max(0, c["st"] + rnd.choice((-8, -4, -2, -1, 1, 2, 4,
                                                   8, 14, 20, 40)))
        elif k == 1:
            c["st"] = rnd.randrange(len(f) + 8)
        elif k == 2:
            c["off"] = rnd.choice((0, 2, 6, 8, 10, 16, 18, 24,
                                   rnd.randrange(64)))
        elif k == 3:
            c["flags"] = rnd.choice((0, 1, 2, 3, 8, 9, 11, rnd.randrange(16),
                                     rnd.randrange(256)))
        elif k == 4:
            c["gso"] = rnd.choice((0, 1, 3, 4, 5, 0x81, 0x84, 0x21, 0x24,
                                   0x25, 0x41, 0x44, 0x45, 0x61, 0x23,
                                   2, 6, 7, rnd.randrange(256)))
            if c["gso"] and not c["gs"]:
                c["gs"] = 1000
            if c["gso"] & 0x60 and not c["inh"] and p.depth:
                c["oth"], c["inh"] = p.outer_th or 34, p.inner_nh or 50
        elif k == 5:
            pay = max(1, len(f) - c["st"] - 20)
            c["gs"] = rnd.choice((0, 1, 7, 8, 9, pay - 1, pay, pay + 1, 536,
                                  1000, 1400, 65534, 65535,
                                  rnd.randrange(65536))) & 0xffff
        elif k == 6:
            c["hl"] = rnd.choice((0, 14, c["st"], c["st"] + c["off"] + 2,
                                  len(f), rnd.randrange(200)))
        elif k == 7:
            c["oth"] = max(0, c["oth"] + rnd.choice((-20, -4, -1, 1, 4, 8,
                                                     20)))
        elif k == 8:
            c["inh"] = max(0, c["inh"] + rnd.choice((-22, -14, -8, -4, 4, 8,
                                                     14, 20, 34)))
        elif k == 9:
            c["inh"] = rnd.randrange(len(f) + 4)
        elif k in (10, 11) and f:
            i = rnd.randrange(min(len(f), 160))
            f[i] ^= 1 << rnd.randrange(8)
        elif k == 12 and f:
            i = rnd.randrange(min(len(f), 160))
            f[i] = rnd.choice((0, 1, 4, 6, 17, 41, 43, 44, 47, 0x45, 0x46,
                               0x60, 0xff, rnd.randrange(256)))
        elif k == 13 and len(f) > 16:
            f = f[:rnd.randrange(1, len(f))]
        elif k == 14:
            f += bytes(rnd.randrange(256) for _ in range(rnd.randrange(1,
                                                                       40)))
        elif k == 15 and len(f) > 60:
            # the bytes of another seed from some offset on
            o = allseeds[rnd.randrange(len(allseeds))]["f"]
            cut = rnd.randrange(14, min(len(f), len(o), 120))
            f = f[:cut] + o[cut:]
        elif k == 16 and len(f) > 40:
            # a 16-bit length field somewhere in the headers
            i = rnd.randrange(0, min(len(f) - 2, 120), 2)
            f[i:i + 2] = struct.pack("!H", rnd.choice((0, 4, 8, 20, 40,
                                                       len(f), 0xffff)))
        elif k == 17:
            # not a VLAN type: the receive path would take the first
            # four bytes of the packet for a tag, with or without the
            # series
            c["pi"] = rnd.choice((0, 0x0800, 0x86dd, 0x894f, 0x8847, 0x0806,
                                  0x88cc))
        elif k == 18 and len(f) > 14:
            f[12:14] = struct.pack("!H", rnd.choice((
                0x0800, 0x86dd, 0x8100, 0x88a8, 0x894f, 0x8847, 0x0806,
                0x88cc)))
        elif k == 19 and len(f) > 30:
            # insert bytes: everything behind moves
            i = rnd.randrange(12, min(len(f), 100))
            f[i:i] = bytes(rnd.choice((1, 2, 4, 8)))
        elif k == 20 and len(f) > 30:
            i = rnd.randrange(12, min(len(f) - 4, 100))
            del f[i:i + rnd.choice((1, 2, 4))]
        else:
            c["st"] = p.th
            c["off"] = p.co
    c["f"] = bytes(f)
    return c


def counters():
    try:
        return {l.split()[0]: int(l.split()[1]) for l in open(CNT)}
    except OSError:
        return None


def fuzz_entry(res, ent, rnd, corpus, secs):
    st = dict(sent=0, DROP=0, KEEP=0, DEFER=0, FILL=0, PASS=0, UNSEEN=0,
              UFO=0)
    fs = FastStat(ent.statdev) if ent.statdev else None
    if fs is not None and not fs.ok:
        fs = None
    viol = []
    before = counters()
    end = time.time() + secs
    stat0 = ethtool_stat(ent.statdev) if ent.statdev else None
    fills = 0
    while time.time() < end:
        c = mutate(rnd, corpus[rnd.randrange(len(corpus))], corpus)
        f = c["f"]
        if not f:
            continue
        v = vh(c["flags"] & 0xff, c["gso"] & 0xff, c["gs"], c["st"] & 0xffff,
               c["off"] & 0xffff, c["hl"] & 0xffff, ent.vsz,
               c["oth"] & 0xffff, c["inh"] & 0xffff)
        ent.obs.drain()
        st["sent"] += 1
        c["p"].l3proto = c["pi"]
        cnt0 = fs.get() if fs else 0
        err = ent.send(v, f, c["p"])
        if err:
            st["DROP"] += 1
            continue
        rec = ent.obs.get(0.03)
        if rec is None:
            st["UNSEEN"] += 1
            continue
        if rec.get("unrep"):
            st["UFO"] += 1
            continue
        g = rec["frame"]
        if len(g) != len(f) and not (ent.kind == "eth" and len(f) < 60):
            # not ours (or padded/segmented): do not judge
            st["UNSEEN"] += 1
            continue
        sent_gso = c["gso"] & 0xff if ent.vsz >= 24 else c["gso"] & 0x9f
        if rec["flags"] & F_NEEDS_CSUM:
            st["KEEP"] += 1
            # Without NEEDS_CSUM from the sender the stack itself made
            # the skb partial (a GSO packet it dissected and segmented):
            # not a request of the sender's, and not judged.
            asked = bool(c["flags"] & F_NEEDS_CSUM)
            if not asked:
                st["KEEP"] -= 1
                st["PASS"] += 1
            elif fs and fs.get() - cnt0 == 1 and \
                    (rec["start"], rec["off"]) == (c["st"], c["off"]):
                # Counted as not verified and left partial: with the
                # deferred completion (v14) the checksum is completed
                # before a device sees the frame.  t_exit.py runs these
                # mutations through a device and checks I2 and I3 there.
                st["KEEP"] -= 1
                st["DEFER"] += 1
                fills += 1
            elif (rec["start"], rec["off"]) != (c["st"], c["off"]) or \
                    not ref_allowed(g, ent.kind, c["pi"] if ent.pi else 0,
                                    rec["start"], rec["off"], sent_gso,
                                    c["inh"], bool(rec["gso"])):
                viol.append(("I2 kept partial at %d+%d" % (rec["start"],
                                                           rec["off"]), v, f))
        elif c["flags"] & F_NEEDS_CSUM:
            st["FILL"] += 1
            fills += 1
            pos = c["st"] + c["off"]
            want = filled_value(f, c["st"], c["off"])
            got = struct.unpack("!H", g[pos:pos + 2])[0]
            tn = c["flags"] & F_UDP_TUNNEL_CSUM and sent_gso & 0x60
            if got != want and not (got == 0xffff and want == 0) and not tn:
                viol.append(("I3 filled %04x, sum %04x" % (got, want), v, f))
        else:
            st["PASS"] += 1
            if g[:len(f)] != f:
                i = next(i for i in range(len(f)) if g[i] != f[i])
                viol.append(("I4 frame changed at byte %d: %s -> %s" % (
                    i, f[i:i + 8].hex(), g[i:i + 8].hex()), v, f))
    after = counters()
    d = None
    if before is not None:
        d = {k: after[k] - before[k] for k in after}
    name = ent.name
    res.line(not viol, "fuzz/%s/invariants" % name,
             "%d frames in %d s (seed %d): %s" % (
                 st["sent"], secs, SEED, ", ".join(
                     "%s %d" % (k, st[k]) for k in
                     ("DROP", "KEEP", "DEFER", "FILL", "PASS", "UFO",
                      "UNSEEN"))),
             "0 violations", "%d violations" % len(viol))
    for what, v, f in viol[:4]:
        print("#   %s: vnet %s frame %s" % (what, v.hex(), f[:400].hex()),
              flush=True)
    if stat0 is not None:
        ds = ethtool_stat(ent.statdev) - stat0
        res.line(ds >= fills, "fuzz/%s/rx_csum_sw" % name,
                 "rx_csum_sw moved at least as far as the frames seen "
                 "completed (frames nobody captured count too)",
                 ">= %d" % fills, "+%d" % ds)
    if d is not None:
        print("#   reached, %s: %s" % (name, ", ".join(
            "%s %d" % kv for kv in d.items())), flush=True)
    return d


def main():
    res = Results("fuzz")
    print("# kernel", os.uname().release, "seed", SEED, flush=True)
    sh("sysctl -qw net.ipv6.conf.all.disable_ipv6=1 "
       "net.ipv6.conf.default.disable_ipv6=1")
    rnd = random.Random(SEED)
    total = {}
    ce, cl = seeds("eth"), seeds("l3")
    print("# seeds: %d ethernet, %d l3" % (len(ce), len(cl)), flush=True)

    def add(d):
        for k, v in (d or {}).items():
            total[k] = total.get(k, 0) + v

    only = os.environ.get("FUZZ_ONLY", "tap frags tun psock").split()
    if "tap" in only:
        e = TunTap("tapF", vsz=24)
        time.sleep(0.3)
        add(fuzz_entry(res, e, rnd, ce, SECS))
        e.close()
    if "frags" in only:
        e = TunTap("tapG", vsz=10, frags=True,
                   split=lambda f: sorted(rnd.sample(
                       range(1, max(2, len(f))), min(3, max(1, len(f) - 1)))))
        time.sleep(0.3)
        add(fuzz_entry(res, e, rnd, ce, SECS / 2))
        e.close()
    if "tun" in only:
        e = TunTap("tunF", tap=False, pi=True)
        time.sleep(0.3)
        add(fuzz_entry(res, e, rnd, cl + [
            dict(s, p=nsh(Pkt(s["f"], s["p"].th, s["p"].co, s["p"].proto)),
                 pi=0x894f) for s in cl[:40]], SECS / 2))
        e.close()
    if "psock" in only:
        sh("ip link add vA type veth peer name vB; ip link set vA mtu 9000 "
           "up; ip link set vB mtu 9000 up")
        time.sleep(0.5)
        cap = Cap("vB")
        e = Psock("vA", cap)
        e.statdev = None
        add(fuzz_entry(res, e, rnd, [s for s in ce if not s["gso"] & 0x60],
                       SECS / 2))
        e.close()
        cap.close()
        sh("ip link del vA")
    if total and len(only) == 4:
        # not branches of the validation: the opt-out, af_packet's "cannot
        # tell", and the two that count what must not happen or needs the
        # static key (see t_cnt.py)
        zero = [k for k, v in total.items() if v == 0 and k not in
                ("disabled", "cannot_validate", "encap_left",
                 "disabled_check",
                 # at an exit, and only when something wrote to the frame
                 # or reshaped it: t_redo.py, not this stage
                 "redo_written", "redo_forgot")]
        res.line(not zero, "fuzz/reach",
                 "branches of the validation reached (test-only counters): "
                 + ", ".join("%s %d" % kv for kv in total.items()),
                 "every branch at least once", "never reached: %s" %
                 (", ".join(zero) or "none"))
    else:
        res.skipped("fuzz/reach", "branch counters",
                    "no %s in this kernel (cnt-v14.diff not applied)" % CNT)
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
