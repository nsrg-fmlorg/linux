# 2026-12-11.  Common parts of the virtio-net header checksum regression
# suite: packet builders that keep track of where the headers are, the
# places a frame with a virtio net header can enter the stack, and the
# observers that say what the stack was handed.
#
# Outcomes of one frame:
#   DROP  the write or send failed (EINVAL unless said otherwise)
#   KEEP  accepted, still CHECKSUM_PARTIAL, csum_start/csum_offset as sent
#   FILL  accepted, the checksum was completed in software at the entry
#   PASS  accepted without NEEDS_CSUM, nothing touched
#   LOST  accepted but never seen by the observer
import errno, fcntl, os, re, select, socket, struct, subprocess, sys, time

TUNSETIFF, TUNSETOFFLOAD = 0x400454ca, 0x400454d0
TUNSETVNETHDRSZ, TUNSETLINK = 0x400454d8, 0x400454cd
TUNSETVNETLE, TUNSETVNETBE = 0x400454dc, 0x400454de
IFF_TUN, IFF_TAP, IFF_NAPI, IFF_NAPI_FRAGS = 0x0001, 0x0002, 0x0010, 0x0020
IFF_NO_PI, IFF_VNET_HDR, IFF_MULTI_QUEUE = 0x1000, 0x4000, 0x0100
TUN_F_CSUM, TUN_F_TSO4, TUN_F_TSO6, TUN_F_TSO_ECN = 1, 2, 4, 8
TUN_F_UFO, TUN_F_USO4, TUN_F_USO6 = 0x10, 0x20, 0x40
TUN_F_UDP_TUNNEL_GSO, TUN_F_UDP_TUNNEL_GSO_CSUM = 0x080, 0x100

F_NEEDS_CSUM, F_DATA_VALID, F_RSC_INFO, F_UDP_TUNNEL_CSUM = 1, 2, 4, 8
GSO_NONE, GSO_TCPV4, GSO_UDP, GSO_TCPV6, GSO_UDP_L4 = 0, 1, 3, 4, 5
GSO_TNL4, GSO_TNL6, GSO_ECN = 0x20, 0x40, 0x80

SOL_PACKET, PACKET_VNET_HDR, PACKET_AUXDATA = 263, 15, 8
PACKET_RX_RING, PACKET_TX_RING, PACKET_VERSION = 5, 13, 10
PACKET_QDISC_BYPASS, PACKET_VNET_HDR_SZ = 20, 24
ETH_P_ALL = 3

SRC_MAC = bytes.fromhex("020000000001")
DST_MAC = bytes.fromhex("020000000002")
A4 = [socket.inet_aton(a) for a in
      ("192.0.2.1", "192.0.2.2", "198.51.100.1", "198.51.100.2",
       "203.0.113.1", "203.0.113.2")]
A6 = [socket.inet_pton(socket.AF_INET6, a) for a in
      ("2001:db8::1", "2001:db8::2", "2001:db8:1::1", "2001:db8:1::2",
       "2001:db8:2::1", "2001:db8:2::2")]


def sh(cmd, check=False, timeout=120):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                       timeout=timeout)
    if check and r.returncode:
        raise RuntimeError("%s: %s" % (cmd, (r.stdout + r.stderr).strip()))
    return r.returncode, (r.stdout + r.stderr).strip()


# ---------------------------------------------------------------- sums

def csum_add(data, s=0):
    if len(data) % 2:
        data += b"\0"
    s += sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return s


def pseudo(src, dst, proto, length):
    if len(src) == 4:
        tail = struct.pack("!BBH", 0, proto, length)
    else:
        tail = struct.pack("!I3xB", length, proto)
    return csum_add(src + dst + tail)


def filled_value(orig, start, off):
    """What skb_checksum_help() stores: the folded complement of the sum
    from csum_start to the end of the frame, the sender's seed included."""
    return (~csum_add(orig[start:])) & 0xffff


# ------------------------------------------------------------- packets

class Pkt:
    """Bytes plus the offsets that matter.  th/co: the innermost transport
    header and the offset of its checksum field.  l4: list of
    (nh, th, proto, src, dst, seglen) for every transport header whose
    checksum can be verified, outermost first.  known: can the series
    tell that th/co is a TCP or UDP checksum (so CHECKSUM_PARTIAL is
    kept)?  outer_th/inner_nh: the tunnel offsets of the virtio header."""

    def __init__(self, data, th=None, co=None, proto=None, v6=False,
                 known=True, name=""):
        self.data, self.th, self.co, self.proto = data, th, co, proto
        self.v6, self.known, self.name = v6, known, name
        self.l4 = []
        self.outer_th = self.inner_nh = None
        self.inner_v6 = v6
        self.depth = 0
        self.l3proto = 0x86dd if v6 else 0x0800

    def shift(self, n):
        self.th += n
        self.l4 = [(a + n, b + n, c, d, e, f) for a, b, c, d, e, f in self.l4]
        if self.outer_th is not None:
            self.outer_th += n
        if self.inner_nh is not None:
            self.inner_nh += n
        return self

    def prepend(self, hdr, name=None):
        self.data = hdr + self.data
        self.shift(len(hdr))
        if name:
            self.name = name + "/" + self.name
        return self


def l4seg(proto, src, dst, payload, sport=1234, dport=80, tcpopt=b"",
          ulen=None, seed=True):
    """A transport segment whose checksum field holds the pseudo-header
    sum, as VIRTIO_NET_HDR_F_NEEDS_CSUM asks.  Returns (bytes, csum
    offset)."""
    if proto == 6:
        doff = 5 + len(tcpopt) // 4
        n = doff * 4 + len(payload)
        s = pseudo(src, dst, 6, n) if seed else 0
        return struct.pack("!HHIIBBHHH", sport, dport, 1, 0, doff << 4, 0x18,
                           65535, s, 0) + tcpopt + payload, 16
    if proto == 17:
        n = 8 + len(payload)
        s = pseudo(src, dst, 17, n) if seed else 0
        return struct.pack("!HHHH", sport, dport, n if ulen is None else ulen,
                           s) + payload, 6
    if proto == 136:                      # UDP-Lite, full coverage
        n = 8 + len(payload)
        s = pseudo(src, dst, 136, n) if seed else 0
        return struct.pack("!HHHH", sport, dport, 0, s) + payload, 6
    if proto == 132:                      # SCTP: CRC32c, not a sum
        return struct.pack("!HHII", sport, dport, 0, 0) + payload, 8
    if proto == 1:                        # ICMP echo: no pseudo-header
        return struct.pack("!BBHHH", 8, 0, 0, sport, 1) + payload, 2
    if proto == 58:                       # ICMPv6 echo
        n = 8 + len(payload)
        s = pseudo(src, dst, 58, n) if seed else 0
        return struct.pack("!BBHHH", 128, 0, s, sport, 1) + payload, 2
    if proto == 33:                       # DCCP-like: sum at 6
        n = 12 + len(payload)
        s = pseudo(src, dst, 33, n) if seed else 0
        return struct.pack("!HHBBHI", sport, dport, 3, 0, s, 0) + payload, 6
    raise ValueError(proto)


def ip4hdr(src, dst, proto, plen, ihl=5, frag=0, opts=None, tot=None, ttl=64):
    opts = opts if opts is not None else b"\x01" * ((ihl - 5) * 4)
    h = struct.pack("!BBHHHBBH4s4s", 0x40 | ihl, 0,
                    ihl * 4 + plen if tot is None else tot, 1, frag, ttl,
                    proto, 0, src, dst) + opts
    c = (~csum_add(h)) & 0xffff
    return h[:10] + struct.pack("!H", c) + h[12:]


def ip6hdr(src, dst, nh, plen, paylen=None):
    return struct.pack("!IHBB", 6 << 28, plen if paylen is None else paylen,
                       nh, 64) + src + dst


def ext6(kind, nh, final=None):
    """One IPv6 extension header followed by next header @nh."""
    if kind == "hbh" or kind == "dst":
        return struct.pack("!BB", nh, 0) + b"\x01\x04\0\0\0\0"
    if kind == "dst16":
        return struct.pack("!BB", nh, 1) + b"\x01\x0c" + bytes(12)
    if kind == "frag0":                   # atomic fragment
        return struct.pack("!BBHI", nh, 0, 0, 7)
    if kind == "fragm":                   # first fragment, more to come
        return struct.pack("!BBHI", nh, 0, 1, 7)
    if kind == "rt0left":                 # type 4, segments left 0
        return struct.pack("!BBBBBBH", nh, 2, 4, 0, 0, 0, 0) + final
    if kind == "srh":                     # type 4, one segment left
        return struct.pack("!BBBBBBH", nh, 2, 4, 1, 0, 0, 0) + final
    if kind == "rt2":                     # type 2, one segment left
        return struct.pack("!BBBBI", nh, 2, 2, 1, 0) + final
    if kind == "rt0":                     # deprecated type 0
        return struct.pack("!BBBBI", nh, 2, 0, 1, 0) + final
    if kind == "rt3":                     # RPL source route, not followed
        return struct.pack("!BBBBI", nh, 2, 3, 1, 0) + final
    if kind == "ah":
        return struct.pack("!BBHII", nh, 4, 0, 1, 1) + bytes(12)
    raise ValueError(kind)


EXT_NH = {"hbh": 0, "dst": 60, "dst16": 60, "frag0": 44, "fragm": 44,
          "rt0left": 43, "srh": 43, "rt2": 43, "rt3": 43, "rt0": 43, "ah": 51}


def ippkt(v6, proto, paylen=64, sport=1234, dport=80, ihl=5, frag=0, ext=(),
          src=None, dst=None, tag=b"", tcpopt=b"", ulen=None, tot=None,
          paylen6=None, payload=None):
    """An IPv4 or IPv6 packet with one transport segment."""
    src = src or (A6[2] if v6 else A4[2])
    dst = dst or (A6[3] if v6 else A4[3])
    # The tag sits 24 bytes into the payload: a checksum written a few
    # bytes off the real field must not land on it.
    body = payload if payload is not None else \
        (bytes(24) + tag + bytes(max(0, paylen - 24 - len(tag))) if tag
         else bytes(paylen))
    # With a Routing header that has segments left, the pseudo-header
    # carries the final destination (RFC 8200 8.1).
    final = A6[5]
    pdst = final if any(e in ("srh", "rt2", "rt3", "rt0") for e in ext) else dst
    seg, co = l4seg(proto, src, pdst, body, sport, dport, tcpopt, ulen)
    if v6:
        chain = b""
        nh = proto
        for e in reversed(ext):
            chain = ext6(e, nh, final) + chain
            nh = EXT_NH[e]
        hdr = ip6hdr(src, dst, nh, len(chain) + len(seg), paylen6) + chain
    else:
        hdr = ip4hdr(src, dst, proto, len(seg), ihl, frag, tot=tot)
    frag &= 0x3fff                        # DF alone is not a fragment
    known = proto in (6, 17) and not frag and "ah" not in ext and \
        "fragm" not in ext and "frag0" not in ext
    name = "%s%s%s/%s" % ("ip6" if v6 else "ip4",
                          "+opt" if ihl > 5 else "",
                          "".join("+" + e for e in ext) +
                          ("+frag%x" % frag if frag else ""),
                          {6: "tcp", 17: "udp", 136: "udplite", 132: "sctp",
                           1: "icmp", 58: "icmp6", 33: "dccp"}[proto])
    p = Pkt(hdr + seg, len(hdr), co, proto, v6, known, name)
    if proto in (6, 17, 136, 58, 1, 33) and not frag and "fragm" not in ext:
        p.l4 = [(0, len(hdr), proto, src, pdst, len(seg))]
    return p


def eth(p, proto=None, vlans=()):
    """Ethernet header, with VLAN tags (list of TPIDs) if asked."""
    proto = proto if proto is not None else p.l3proto
    h = DST_MAC + SRC_MAC
    for tpid in vlans:
        h += struct.pack("!HH", tpid, 5)
    h += struct.pack("!H", proto)
    nm = "eth" + "".join("+%04x" % t for t in vlans)
    p.prepend(h, nm)
    return p


VXLAN = struct.pack("!II", 0x08000000, 42 << 8)
GENEVE = struct.pack("!BBHI", 0, 0, 0x6558, 42 << 8)


def gpe(np):
    return struct.pack("!BBBBI", 0x0c, 0, 0, np, 42 << 8)


def gbp(policy=0x1234, dont_learn=False, applied=True):
    """VXLAN with the group policy extension (<net/vxlan.h>)."""
    return struct.pack("!BBHI", 0x88, (0x40 if dont_learn else 0) |
                       (0x08 if applied else 0), policy, 42 << 8)


def geneve(optlen=0, oam=False, ver=0, proto=0x6558, crit=False):
    return struct.pack("!BBHI", (ver << 6) | (optlen // 4),
                       (0x80 if oam else 0) | (0x40 if crit else 0), proto,
                       42 << 8) + bytes(optlen)


def udp_encap(inner, tnl, dport, outer6=False, teb=True, sport=40000,
              known=None, csum=True, ulen=None, name=None, ext=(), ihl=5):
    """Outer IP + UDP + tunnel header @tnl (+ inner Ethernet).  The outer
    UDP checksum field holds its pseudo-header sum if @csum, else 0."""
    if teb:
        inner.prepend(DST_MAC + SRC_MAC +
                      struct.pack("!H", inner.l3proto))
    inner_nh = 0
    body = tnl + inner.data
    src, dst = (A6[0], A6[1]) if outer6 else (A4[0], A4[1])
    final = A6[4]
    pdst = final if any(e in ("srh", "rt2", "rt3", "rt0") for e in ext) else dst
    n = 8 + len(body)
    seed = pseudo(src, pdst, 17, n) if csum else 0
    udp = struct.pack("!HHHH", sport, dport, n if ulen is None else ulen,
                      seed)
    if outer6:
        chain, nh = b"", 17
        for e in reversed(ext):
            chain = ext6(e, nh, final) + chain
            nh = EXT_NH[e]
        iph = ip6hdr(src, dst, nh, len(chain) + n) + chain
    else:
        iph = ip4hdr(src, dst, 17, n, ihl)
    hdr = iph + udp + tnl
    inner.prepend(hdr, name or ("udp%d" % dport))
    if inner.depth == 0:
        inner.inner_nh = len(hdr) + (14 if teb else 0)
    inner.outer_th = len(iph)
    inner.l4.insert(0, (0, len(iph), 17, src, pdst, n))
    inner.l3proto = 0x86dd if outer6 else 0x0800
    inner.inner_v6 = inner.v6
    inner.v6 = outer6
    inner.depth += 1
    if known is not None:
        inner.known = known
    if inner.depth > 2:
        inner.known = False
    return inner


def ip_encap(inner, how, outer6=False, key=False, gcsum=False, seq=False,
             teb=False, grever=0, routing=False, known=None):
    """IPIP, SIT, IPv6 tunnels, GRE: outer IP (+ GRE) in front."""
    if how == "gre":
        fl = (0x8000 if gcsum else 0) | (0x4000 if routing else 0) | \
            (0x2000 if key else 0) | (0x1000 if seq else 0) | grever
        if teb:
            inner.prepend(DST_MAC + SRC_MAC +
                          struct.pack("!H", inner.l3proto))
        g = struct.pack("!HH", fl, 0x6558 if teb else inner.l3proto)
        g += bytes(4) * (gcsum + key + seq)
        proto = 47
        nm = "gre" + ("+k" if key else "") + ("+c" if gcsum else "") + \
            ("+s" if seq else "") + ("+teb" if teb else "") + \
            ("+v1" if grever else "") + ("+rt" if routing else "")
    else:
        g = b""
        proto = 41 if inner.v6 else 4
        nm = "ipip" if proto == 4 else "ip6in"
    src, dst = (A6[0], A6[1]) if outer6 else (A4[0], A4[1])
    n = len(g) + len(inner.data)
    iph = ip6hdr(src, dst, proto, n) if outer6 else ip4hdr(src, dst, proto, n)
    inner.prepend(iph + g, nm + ("@6" if outer6 else "@4"))
    inner.l3proto = 0x86dd if outer6 else 0x0800
    inner.v6 = outer6
    inner.depth += 1
    if grever or routing:
        inner.known = False
    if known is not None:
        inner.known = known
    if inner.depth > 2:
        inner.known = False
    return inner


def nsh(p, np=None, mdlen=0, name="nsh"):
    """NSH (RFC 8300 2.2), MD type 2 with @mdlen bytes of metadata."""
    if np is None:
        np = {0x0800: 1, 0x86dd: 2, 0x894f: 4}.get(p.l3proto, 3)
    ln = 2 + mdlen // 4
    p.prepend(struct.pack("!BBBBI", 0, ln, 0x02, np, (1 << 8) | 255) +
              bytes(mdlen), name)
    p.l3proto = 0x894f
    return p


def mpls(p, labels=1):
    h = b""
    for i in range(labels):
        h += struct.pack("!I", (100 + i) << 12 | (0x100 if i == labels - 1
                                                  else 0) | 64)
    p.prepend(h, "mpls")
    p.l3proto = 0x8847
    p.known = False
    return p


# ------------------------------------------------------ virtio headers

def vh(flags=0, gso=0, gso_size=0, start=0, off=0, hdr_len=0, size=10,
       outer_th=0, inner_nh=0, be=False):
    e = ">" if be else "<"
    h = struct.pack(e + "BBHHHH", flags, gso, hdr_len, gso_size, start, off)
    if size == 10:
        return h
    if size == 12:
        return h + struct.pack(e + "H", 1)
    if size == 20:
        return h + struct.pack("<H", 1) + bytes(8)
    return h + struct.pack("<H", 1) + bytes(8) + \
        struct.pack("<HH", outer_th, inner_nh)


# ------------------------------------------------------------- devices

def tun_open(name, flags, vnet_sz=None, offload=None):
    fd = os.open("/dev/net/tun", os.O_RDWR)
    fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH", name.encode(), flags))
    if vnet_sz is not None:
        fcntl.ioctl(fd, TUNSETVNETHDRSZ, struct.pack("i", vnet_sz))
    if offload is not None:
        fcntl.ioctl(fd, TUNSETOFFLOAD, offload)
    return fd


def errname(e):
    return errno.errorcode.get(e.errno, str(e.errno))


class Cap:
    """A packet socket with PACKET_VNET_HDR on @dev: what the stack was
    handed there, and whether it is still CHECKSUM_PARTIAL."""

    def __init__(self, dev, outgoing=False):
        self.s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                               socket.htons(ETH_P_ALL))
        self.s.setsockopt(SOL_PACKET, PACKET_VNET_HDR, 1)
        self.s.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
        self.s.bind((dev, 0))
        self.s.setblocking(False)
        self.outgoing = outgoing

    def drain(self):
        try:
            while True:
                self.s.recv(70000)
        except BlockingIOError:
            pass
        except OSError:
            pass

    def get(self, timeout=0.5, pred=None, all_for=None):
        """The first record @pred accepts; with @all_for, every such
        record seen within that many seconds."""
        end = time.time() + (all_for if all_for is not None else timeout)
        got = []
        while True:
            r, _, _ = select.select([self.s], [], [],
                                    max(0, end - time.time()))
            if not r:
                return got if all_for is not None else None
            try:
                d, anc, mf, (ifn, proto, pkttype, ha, addr) = \
                    self.s.recvmsg(70000, 256)
            except BlockingIOError:
                continue
            except OSError as e:
                if e.errno == errno.ENETDOWN:
                    continue
                if e.errno == errno.EINVAL and all_for is None:
                    # virtio_net_hdr_from_skb() has no type for this skb
                    # (UFO): the frame is consumed, nothing is shown.
                    return dict(unrep=True, flags=F_NEEDS_CSUM, gso=255,
                                gso_size=0, start=-1, off=-1, frame=b"",
                                proto=0, pkttype=0)
                if e.errno == errno.EINVAL:
                    continue
                raise
            if (pkttype == 4) != self.outgoing:
                continue
            fl, gso, hl, gs, cs, co = struct.unpack("<BBHHHH", d[:10])
            f = d[10:]
            # The receive path takes the outermost VLAN tag out of the
            # frame before a packet socket sees it: put it back, so that
            # offsets are those of the frame as sent.
            for lvl, typ, data in anc:
                if lvl == SOL_PACKET and typ == PACKET_AUXDATA:
                    st, _, _, _, _, tci, tpid = struct.unpack("IIIHHHH",
                                                              data[:20])
                    if st & 0x10:
                        f = f[:12] + struct.pack(
                            "!HH", tpid if st & 0x40 else 0x8100, tci) + \
                            f[12:]
                        if fl & F_NEEDS_CSUM:
                            cs += 4
            rec = dict(flags=fl, gso=gso, gso_size=gs, start=cs, off=co,
                       frame=f, proto=proto, pkttype=pkttype)
            if pred is None or pred(rec):
                if all_for is None:
                    return rec
                got.append(rec)

    def close(self):
        self.s.close()


class FdObs:
    """Observer reading the far side of a tun/tap device (what its xmit
    was given).  The device must have TUN_F_CSUM set, or the stack
    completes every checksum before the device sees it."""

    def __init__(self, fd, vsz=10, pi=False):
        self.fd, self.vsz, self.pi = fd, vsz, pi

    def drain(self):
        while select.select([self.fd], [], [], 0)[0]:
            os.read(self.fd, 70000)

    def get(self, timeout=0.5, pred=None, all_for=None):
        end = time.time() + (all_for if all_for is not None else timeout)
        got = []
        while True:
            r, _, _ = select.select([self.fd], [], [],
                                    max(0, end - time.time()))
            if not r:
                return got if all_for is not None else None
            d = os.read(self.fd, 70000)
            if self.pi:
                d = d[4:]
            fl, gso, hl, gs, cs, co = struct.unpack("<BBHHHH", d[:10])
            rec = dict(flags=fl, gso=gso, gso_size=gs, start=cs, off=co,
                       frame=d[self.vsz:], proto=0, pkttype=0)
            if pred is None or pred(rec):
                if all_for is None:
                    return rec
                got.append(rec)

    def close(self):
        pass


def ethtool_stat(dev, name="rx_csum_sw"):
    rc, o = sh("ethtool -S %s 2>/dev/null" % dev)
    m = re.search(r"\b%s:\s*(\d+)" % name, o)
    return int(m.group(1)) if m else None


class FastStat:
    """One ethtool statistic of @dev by ioctl, for callers that read it
    once per frame.  .ok is False if the device has no such statistic."""

    def __init__(self, dev, name="rx_csum_sw"):
        import ctypes
        self.ct = ctypes
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.dev = dev.encode()
        self.ok = False
        try:
            b = ctypes.create_string_buffer(196)
            struct.pack_into("I", b, 0, 0x03)          # ETHTOOL_GDRVINFO
            self._io(b)
            n = struct.unpack_from("I", b, 180)[0]     # n_stats
            if not n:
                return
            b = ctypes.create_string_buffer(12 + 32 * n)
            struct.pack_into("III", b, 0, 0x1b, 1, n)  # GSTRINGS, ETH_SS_STATS
            self._io(b)
            names = [b.raw[12 + 32 * i:44 + 32 * i].split(b"\0")[0].decode()
                     for i in range(n)]
            if name not in names:
                return
            self.i, self.n = names.index(name), n
            self.b = ctypes.create_string_buffer(8 + 8 * n)
            self.ok = True
        except OSError:
            pass

    def _io(self, b):
        fcntl.ioctl(self.s, 0x8946, struct.pack(
            "16sP", self.dev, self.ct.addressof(b)))   # SIOCETHTOOL

    def get(self):
        struct.pack_into("II", self.b, 0, 0x1d, self.n)  # ETHTOOL_GSTATS
        self._io(self.b)
        return struct.unpack_from("Q", self.b, 8 + 8 * self.i)[0]


def dmesg_bad():
    rc, o = sh("dmesg | grep -E 'BUG|WARNING|Oops|RCU stall|refcount_t|"
               "UBSAN|KASAN|skb_under_panic|skb_over_panic|kernel panic|"
               "Call trace' | grep -vcE 'KCSAN|"
               "selftest|ubsan: |kasan: KernelAddressSanitizer'")
    try:
        return int(o.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return -1


# ------------------------------------------------------------- results

class Results:
    def __init__(self, stage):
        self.stage, self.n, self.bad, self.skip = stage, 0, 0, 0
        self.only = os.environ.get("ONLY")

    def line(self, ok, cid, desc, expect, got, xfail=None):
        """@xfail: why a failure here is a known open question and not a
        regression; such a case is printed as xfail and not counted."""
        self.n += 1
        if not ok and xfail:
            self.xf = getattr(self, "xf", 0) + 1
            print("xfail  %s:%s | %s | expect %s | got %s | open: %s" % (
                self.stage, cid, desc, expect, got, xfail), flush=True)
            return
        if not ok:
            self.bad += 1
        print("%s %s:%s | %s | expect %s | got %s" % (
            "ok    " if ok else "not ok", self.stage, cid, desc, expect, got),
            flush=True)

    def skipped(self, cid, desc, why):
        self.skip += 1
        print("skip   %s:%s | %s | %s" % (self.stage, cid, desc, why),
              flush=True)

    def done(self):
        w = dmesg_bad()
        self.line(w == 0, "dmesg", "kernel BUG/WARNING/sanitizer lines "
                  "after the stage", "0", str(w))
        print("# %s: %d run, %d failed, %d known open, %d skipped" % (
            self.stage, self.n, self.bad, getattr(self, "xf", 0), self.skip),
            flush=True)
        return self.bad


def verify_l4(frame, ent):
    """Is the transport checksum of @ent = (nh, th, proto, src, dst, seglen)
    right in @frame?  'zero' for a UDP checksum of 0."""
    nh, th, proto, src, dst, n = ent
    seg = frame[th:th + n]
    if len(seg) < n:
        return "short"
    if proto == 17 and seg[6:8] == b"\0\0":
        return "zero"
    if proto == 1:
        return "ok" if csum_add(seg) == 0xffff else "WRONG"
    return "ok" if csum_add(seg, pseudo(src, dst, proto, n)) == 0xffff \
        else "WRONG"
