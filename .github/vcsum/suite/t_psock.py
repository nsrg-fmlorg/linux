#!/usr/bin/env python3
# 2026-12-11.  Frames sent from a packet socket with PACKET_VNET_HDR
# (packet_snd() and the TX ring, tpacket_snd()) into every kind of device
# the series has to tell apart:
#
#   Ethernet devices            validated as Ethernet: honest -> KEEP
#     veth, tap, bridge, macvlan, vlan, vxlan, bond/team over veth, lo
#   devices without a link layer header, hard_header_len 0
#                               validated from the network header
#     tun (IFF_TUN), ipip, sit, point-to-point gre
#   devices where af_packet cannot tell how the frame will be read
#                               never KEEP: FILL, GSO is dropped
#     NBMA gre (builds its own header), teql and ppp (no header_ops but
#     a hard_header_len), bond/team whose ports do not build Ethernet
#     headers
#
# The observer is on the far side of each device: the veth peer, the tun
# fd, or the underlay of a tunnel.
from shapes import *
from entries import *

N = [100000]
FEW = ("true", "start+4", "start-8,off+8 (same field)", "other offset 6",
       "other offset 16", "offset 0", "start past the frame",
       "no NEEDS_CSUM")


def nid():
    N[0] += 1
    return N[0]


def shapes_sub(names):
    allsh = dict(l3_shapes() + encap_shapes())
    return [(n, allsh[n]) for n in names]


ETH_SUB = ("ip4/tcp", "ip4/udp", "ip6/tcp", "ip6/udp", "ip4/icmp",
           "ip6+hbh/tcp", "vxlan4789 ip4/tcp@4", "gre ip6/udp@4",
           "vxlan on 8472")


def run_dev(res, ent, pre, shapes, wrap, obs_off=0, never_keep=False,
            gso=True, metas=FEW, moved_ok=False, drop_ok=False,
            gso_follows=False):
    """@never_keep: a device af_packet cannot validate for.
    @gso_follows: but for a GSO frame it finds the L3 header."""
    for sname, f in shapes:
        proto = None
        for mname in metas:
            n = nid()
            tag = b"T%07d" % n
            p = f(tag=tag, sport=1024 + n % 60000, paylen=64)
            if wrap:
                p = wrap(p)
            proto = p.proto
            mv = [m for m in meta_variants(p, len(p.data))
                  if m[0] == mname]
            if not mv:
                continue
            _, fl, st, off, verdict = mv[0]
            exp = expect_for(p, verdict, False)
            if never_keep and verdict == "honest":
                exp = {"FILL"}
            if drop_ok and verdict != "none":
                exp = exp | {"DROP"}
            judge(res, ent, "%s/%s/%s" % (pre, sname, mname),
                  "%s, %s; csum_start %d offset %d" % (p.name, mname, st,
                                                       off),
                  p, p.data, fl, 0, 0, st, off, exp, False, tag=tag,
                  obs_off=obs_off, moved_ok=moved_ok)
        if not gso or proto not in (6, 17):
            continue
        for mname in ("true", "start+4"):
            n = nid()
            tag = b"T%07d" % n
            p = f(tag=tag, sport=1024 + n % 60000, paylen=3000)
            if wrap:
                p = wrap(p)
            inner6 = p.inner_v6 if p.depth else p.v6
            gt = GSO_UDP_L4 if p.proto == 17 else \
                GSO_TCPV6 if inner6 else GSO_TCPV4
            _, fl, st, off, verdict = [m for m in meta_variants(
                p, len(p.data)) if m[0] == mname][0]
            exp = expect_for(p, verdict, True, p.depth == 0 and p.known)
            if exp == {"KEEP"}:
                exp = {"KEEP", "SEG"}
            if never_keep and not gso_follows:
                exp = {"DROP"}
            judge(res, ent, "%s/%s/gso/%s" % (pre, sname, mname),
                  "%s, gso_size 1000, %s; csum_start %d offset %d" % (
                      p.name, mname, st, off),
                  p, p.data, fl, gt, 1000, st, off, exp, False, is_gso=True,
                  tag=tag, obs_off=obs_off, moved_ok=moved_ok)


class Ring(Entry):
    """PACKET_TX_RING (TPACKET_V2 or V1) with a virtio net header."""

    def __init__(self, dev, obs, version=1, kind="eth"):
        self.s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
        self.s.setsockopt(SOL_PACKET, PACKET_VERSION, version)
        self.s.setsockopt(SOL_PACKET, PACKET_VNET_HDR, 1)
        self.fsz, self.nr = 16384, 8
        self.s.setsockopt(SOL_PACKET, PACKET_TX_RING,
                          struct.pack("IIII", self.fsz * self.nr, 1,
                                      self.fsz, self.nr))
        import mmap
        self.m = mmap.mmap(self.s.fileno(), self.fsz * self.nr)
        self.s.bind((dev, 0))
        self.i, self.v = 0, version
        self.dev, self.obs, self.kind = dev, obs, kind
        self.name = "tx ring v%d on %s" % (version + 1, dev)
        # TPACKET_HDRLEN - sizeof(struct sockaddr_ll)
        self.doff = 32 if version == 1 else 32

    def send(self, vhb, frame, p):
        # The kernel moves on to the next slot only when it has sent
        # this one: after an error the same slot is used again.
        b = self.i * self.fsz
        data = vhb + frame
        if len(data) > self.fsz - 64:
            return "TOOBIG"
        if self.v == 1:      # struct tpacket2_hdr
            self.m[b + 4:b + 12] = struct.pack("II", len(data), len(data))
        else:                # struct tpacket_hdr (unsigned long status)
            self.m[b + 8:b + 16] = struct.pack("II", len(data), len(data))
        self.m[b + self.doff:b + self.doff + len(data)] = data
        if self.v == 1:
            self.m[b:b + 4] = struct.pack("I", 1)   # TP_STATUS_SEND_REQUEST
        else:
            self.m[b:b + 8] = struct.pack("Q", 1)
        err = None
        try:
            self.s.send(b"")
        except OSError as e:
            err = errname(e)
        st = struct.unpack("I", self.m[b:b + 4])[0]
        if st & 4 and not err:                      # TP_STATUS_WRONG_FORMAT
            err = "WRONG_FORMAT"
        self.m[b:b + 8] = bytes(8)
        if not err:
            self.i = (self.i + 1) % self.nr
        return err

    def close(self):
        self.m.close()
        self.s.close()


def ethernet_devices(res):
    sub = shapes_sub(ETH_SUB)
    sh("ip link add vA type veth peer name vB; ip link set vA mtu 9000 up; "
       "ip link set vB mtu 9000 up")
    time.sleep(0.5)
    cap = Cap("vB")
    for wname, wrap in l2_wraps()[:4]:
        e = Psock("vA", cap)
        run_dev(res, e, "veth/" + wname, sub, wrap)
        e.close()
    e = Psock("vA", cap, bypass=True)
    run_dev(res, e, "veth-bypass/eth", sub[:4], l2_wraps()[0][1])
    e.close()
    e = Psock("vA", cap, vsz=12)
    run_dev(res, e, "veth-vnet12/eth", sub[:4], l2_wraps()[0][1])
    e.close()
    for ver in (1, 0):
        e = Ring("vA", cap, ver)
        run_dev(res, e, "veth-ring-v%d/eth" % (ver + 1), sub,
                l2_wraps()[0][1])
        e.close()
    # PACKET_VNET_HDR is for SOCK_RAW only: with SOCK_DGRAM the kernel
    # would build the link layer header itself.
    s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, 0)
    try:
        s.setsockopt(SOL_PACKET, PACKET_VNET_HDR, 1)
        got = "accepted"
    except OSError as x:
        got = errname(x)
    s.close()
    res.line(got == "EINVAL", "psock/dgram-vnet-hdr",
             "setsockopt(PACKET_VNET_HDR) on a SOCK_DGRAM packet socket",
             "EINVAL", got)
    # devices stacked on the veth
    sh("ip link add link vA name vA.5 type vlan id 5; ip link set vA.5 up")
    sh("ip link add link vA name vA.6 type vlan id 6 reorder_hdr off; "
       "ip link set vA.6 up")
    sh("ip link add link vA name mv0 type macvlan mode bridge; "
       "ip link set mv0 up")
    time.sleep(0.3)
    for dev in ("vA.5", "vA.6"):
        e = Psock(dev, cap)
        run_dev(res, e, "vlan-dev(%s)/eth" % dev, sub[:6], l2_wraps()[0][1],
                obs_off=4)
        e.close()
    e = Psock("mv0", cap)
    run_dev(res, e, "macvlan/eth", sub[:4], l2_wraps()[0][1])
    e.close()
    sh("ip link del vA.5; ip link del vA.6; ip link del mv0")
    sh("ip link add br1 type bridge; ip link set vA master br1; "
       "ip link set br1 mtu 9000 up")
    time.sleep(0.5)
    e = Psock("br1", cap)
    run_dev(res, e, "bridge/eth", sub[:4], l2_wraps()[0][1])
    e.close()
    sh("ip link del br1")
    for kind in ("bond", "team"):
        sh("ip link set vA down")
        if kind == "bond":
            sh("ip link add m0 type bond mode active-backup miimon 0; "
               "ip link set vA master m0", check=True)
        else:
            sh("ip link add m0 type team; teamnl m0 setoption mode "
               "activebackup; ip link set vA master m0", check=True)
            sh("teamnl m0 setoption activeport %s" %
               open("/sys/class/net/vA/ifindex").read().strip())
        sh("ip link set vA up; ip link set m0 mtu 9000 up")
        time.sleep(1.5)
        e = Psock("m0", cap)
        run_dev(res, e, "%s-over-veth/eth" % kind, sub[:6], l2_wraps()[0][1])
        e.close()
        sh("ip link del m0")
        time.sleep(0.3)
    cap.close()
    sh("ip link del vA")
    # loopback: the frame comes back in
    cap = Cap("lo")
    e = Psock("lo", cap)
    run_dev(res, e, "lo/eth", sub[:4], l2_wraps()[0][1], gso=False)
    e.close()
    cap.close()
    # a tap, read from its file descriptor
    for tsl in (None, 0xfffe, 772):
        fd = tun_open("tapP", IFF_TAP | IFF_NO_PI | IFF_VNET_HDR, 10,
                      TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_USO4 |
                      TUN_F_USO6)
        if tsl is not None:
            fcntl.ioctl(fd, TUNSETLINK, tsl)
        sh("ip link set tapP mtu 9000 up")
        time.sleep(0.3)
        e = Psock("tapP", FdObs(fd))
        pre = "tap" + ("" if tsl is None else "-TUNSETLINK-%d" % tsl)
        e.name += "" if tsl is None else " (TUNSETLINK to type %d)" % tsl
        run_dev(res, e, pre + "/eth", sub[:6], l2_wraps()[0][1])
        run_dev(res, e, pre + "/eth+vlan", sub[:2], l2_wraps()[1][1])
        # a frame that is not IP by its EtherType, with IPv4/UDP behind
        n = nid()
        tag = b"T%07d" % n
        p = eth(ippkt(False, 17, tag=tag), proto=0x88cc)
        judge(res, e, pre + "/ethertype-88cc",
              "EtherType 0x88cc with ip4/udp behind it, csum_start at that "
              "udp header", p, p.data, F_NEEDS_CSUM, 0, 0, p.th, 6,
              {"FILL"}, False, tag=tag)
        e.close()
        os.close(fd)
        time.sleep(0.2)


def crafted_l3(tag):
    """An IPv4/UDP packet that also reads as Ethernet + IPv4 + UDP: bytes
    12..13 (in the source address) are 0x0800, byte 14 is 0x45, the "IP
    header" at 14 has protocol 17 and no fragment bits, and its "UDP
    header" is at 34, 6 bytes into the real UDP payload."""
    src = bytes([8, 0, 0x45, 0])
    p = ippkt(False, 17, src=src, sport=0x4000, dport=17,
              payload=bytes(24) + tag + bytes(16))
    return p, 20, 34


def l3_devices(res):
    sub = shapes_sub(("ip4/tcp", "ip4/udp", "ip6/tcp", "ip6/udp", "ip4/icmp",
                      "vxlan4789 ip4/tcp@4", "vxlan on 8472"))
    for tsl in (None, 1):
        fd = tun_open("tunP", IFF_TUN | IFF_NO_PI | IFF_VNET_HDR, 10,
                      TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_USO4 |
                      TUN_F_USO6)
        if tsl is not None:
            fcntl.ioctl(fd, TUNSETLINK, tsl)
        sh("ip link set tunP mtu 9000 up")
        time.sleep(0.3)
        e = Psock("tunP", FdObs(fd), kind="l3")
        pre = "tun" + ("" if tsl is None else "-TUNSETLINK-ether")
        e.name += "" if tsl is None else " (TUNSETLINK to ARPHRD_ETHER)"
        run_dev(res, e, pre + "/l3", sub, None)
        n = nid()
        tag = b"T%07d" % n
        p, real, fake = crafted_l3(tag)
        judge(res, e, pre + "/crafted",
              "ip4/udp that also reads as eth/ip4/udp; csum_start %d, the "
              "udp header of the Ethernet reading (real one at %d)" % (
                  fake, real), p, p.data, F_NEEDS_CSUM, 0, 0, fake, 6,
              {"FILL", "DROP"}, False, tag=tag)
        e.close()
        os.close(fd)
        time.sleep(0.2)
    # tunnels over a veth underlay
    sh("ip netns add pn; ip link add u0 type veth peer name u1 netns pn")
    sh("ip addr add 10.9.0.1/24 dev u0; ip link set u0 mtu 9000 up")
    sh("ip -n pn addr add 10.9.0.2/24 dev u1; ip -n pn link set u1 mtu 9000 "
       "up")
    sh("ip link add gp type gre local 10.9.0.1 remote 10.9.0.2; "
       "ip link set gp up")
    sh("ip link add ipt type ipip local 10.9.0.1 remote 10.9.0.2; "
       "ip link set ipt up")
    sh("ip link add st type sit local 10.9.0.1 remote 10.9.0.2; "
       "ip link set st up")
    sh("ip link add vx type vxlan id 7 local 10.9.0.1 remote 10.9.0.2 "
       "dstport 4789 noudpcsum; ip link set vx up")
    sh("ip link add gn type gre local 10.9.0.1; ip link set gn up")
    sh("ping -c1 -W1 10.9.0.2")
    time.sleep(1)
    cap = Cap("u0", outgoing=True)
    v4 = [s for s in sub if "ip6" not in s[0] or "@" in s[0]]
    v6 = [s for s in sub if s[0] in ("ip6/tcp", "ip6/udp")]
    e = Psock("gp", cap, kind="l3", proto=0x0800)
    run_dev(res, e, "gre-p2p/l3", v4, None, obs_off=38, moved_ok=False)
    e.close()
    e = Psock("ipt", cap, kind="l3", proto=0x0800)
    run_dev(res, e, "ipip/l3", v4, None, obs_off=34)
    e.close()
    e = Psock("st", cap, kind="l3", proto=0x86dd)
    run_dev(res, e, "sit/l3", v6, None, obs_off=34)
    e.close()
    e = Psock("vx", cap)
    run_dev(res, e, "vxlan-dev/eth", shapes_sub(ETH_SUB[:4]),
            l2_wraps()[0][1], obs_off=50)
    e.close()
    # NBMA GRE: the sender writes the 24 bytes ipgre_header() would
    # (outer IP header and GRE header) and the device uses them as a
    # template.  af_packet cannot validate what it does not parse, and
    # for a GSO frame goes by the network header behind the template.
    e = Psock("gn", cap, kind="l3", proto=0x0800)
    tmpl = ip4hdr(socket.inet_aton("10.9.0.1"), socket.inet_aton("10.9.0.2"),
                  47, 0) + struct.pack("!HH", 0, 0x0800)
    run_dev(res, e, "gre-nbma/template+l3", v4, lambda p: p.prepend(tmpl,
            "gre-template"), obs_off=14, never_keep=True, gso_follows=True)
    # the template's IP protocol set to UDP, offsets honest for the inner
    n = nid()
    tag = b"T%07d" % n
    p = ippkt(False, 17, tag=tag)
    t17 = ip4hdr(socket.inet_aton("10.9.0.1"), socket.inet_aton("10.9.0.2"),
                 17, 0) + struct.pack("!HH", 0, 0x0800)
    p.prepend(t17)
    judge(res, e, "gre-nbma/template-proto-udp",
          "template with ip protocol 17, csum_start at the inner udp "
          "header", p, p.data, F_NEEDS_CSUM, 0, 0, p.th, 6, {"FILL", "DROP"},
          False, tag=tag, obs_off=14)
    # shorter than 64 bytes, the template made to read as ip4 (ihl 6) +
    # udp: csum_start 24 is then "the udp header"
    n = nid()
    tag = b"T%07d" % n
    h = struct.pack("!BBHHHBBH4s4s", 0x46, 0, 24 + 16, 1, 0, 64, 17, 0,
                    socket.inet_aton("10.9.0.1"),
                    socket.inet_aton("10.9.0.2")) + b"\x01\x01\x01\x01"
    fc = h + struct.pack("!HHHH", 1000, 2000, 16, 0) + tag
    p = Pkt(fc, 24, 6, 17)
    judge(res, e, "gre-nbma/short-ihl6",
          "40-byte frame, the template reads as ip4 with ihl 6 + udp, "
          "csum_start 24", p, fc, F_NEEDS_CSUM, 0, 0, 24, 6,
          {"FILL", "DROP"}, False, tag=tag, obs_off=14)
    e.close()
    cap.close()
    # team: a point-to-point GRE port first, then an NBMA one.  The type
    # stays ARPHRD_IPGRE, header_ops stays NULL, hard_header_len is 24.
    for kind in ("team", "bond"):
        for first_p2p in (False, True):
            sh("ip link set gp down; ip link set gn down")
            if kind == "team":
                sh("ip link add t0 type team; teamnl t0 setoption mode "
                   "activebackup", check=True)
            else:
                sh("ip link add t0 type bond mode active-backup miimon 0",
                   check=True)
            ok = True
            if first_p2p:
                rc, m = sh("ip link set gp master t0")
                sh("ip link set gp nomaster")
                ok = rc == 0
            rc, m = sh("ip link set gn master t0")
            if rc or not ok:
                res.skipped("psock/%s-gre/%s" % (kind, "p2p-then-nbma" if
                            first_p2p else "nbma"), "setup", m[-80:])
                sh("ip link del t0")
                continue
            if kind == "team":
                sh("teamnl t0 setoption activeport %s" %
                   open("/sys/class/net/gn/ifindex").read().strip())
            sh("ip link set gn up; ip link set t0 up")
            time.sleep(1.5)
            cap = Cap("u0", outgoing=True)
            e = Psock("t0", cap, kind="l3", proto=0x0800)
            e.name = "packet socket on a %s over nbma gre%s" % (
                kind, " (a p2p gre port was there first)" if first_p2p
                else "")
            pre = "%s-gre/%s" % (kind, "p2p-then-nbma" if first_p2p else
                                 "nbma")
            n = nid()
            tag = b"T%07d" % n
            fc = h + struct.pack("!HHHH", 1000, 2000, 16, 0) + tag
            judge(res, e, pre + "/short-ihl6",
                  "40-byte frame that reads as ip4 (ihl 6) + udp, "
                  "csum_start 24", Pkt(fc, 24, 6, 17), fc, F_NEEDS_CSUM, 0,
                  0, 24, 6, {"FILL", "DROP"}, False, tag=tag, obs_off=14)
            n = nid()
            tag = b"T%07d" % n
            p = ippkt(False, 17, tag=tag)
            p.prepend(tmpl)
            judge(res, e, pre + "/template+udp",
                  "template + ip4/udp, csum_start at the udp header", p,
                  p.data, F_NEEDS_CSUM, 0, 0, p.th, 6, {"FILL", "DROP"},
                  False, tag=tag, obs_off=14)
            e.close()
            cap.close()
            sh("ip link del t0")
            time.sleep(0.3)
    sh("ip link del gp; ip link del gn; ip link del ipt; ip link del st; "
       "ip link del vx; ip link del u0; ip netns del pn")


def hook_case(res, sock, dev, cid, desc, d, st, off, exp, gso=0):
    """For a device without checksum offload, whose xmit completes
    whatever is still partial: judge the frame at the device's egress
    hook, where an nft rule counts the frames whose checksum field still
    holds what the sender left there (0xbeef)."""
    d = d[:st + off] + b"\xbe\xef" + d[st + off + 2:]
    sh("nft delete table netdev vt")
    sh("nft 'add table netdev vt; add chain netdev vt c { type filter hook "
       "egress device %s priority 0; }'" % dev, check=True)
    # the network header is at 0 or behind a link layer header: @ll does
    # not match when the two coincide
    sh("nft add rule netdev vt c @ll,%d,16 0xbeef counter" % (
        (st + off) * 8), check=True)
    sh("nft add rule netdev vt c @nh,%d,16 0xbeef counter" % (
        (st + off) * 8), check=True)
    try:
        sock.send(vh(F_NEEDS_CSUM, gso, 1000 if gso else 0, st, off) + d)
        time.sleep(0.05)
        rc, o = sh("nft list chain netdev vt c")
        n = sum(int(x) for x in re.findall(r"counter packets (\d+)", o))
        got = "KEEP" if n else "FILL"
    except OSError as x:
        got = "DROP (%s)" % errname(x)
    sh("nft delete table netdev vt")
    res.line(got.split()[0] in exp, cid, desc, "/".join(sorted(exp)), got)


def odd_devices(res):
    # bond / team over an IFF_TUN port
    seq = 0
    for kind in ("team", "bond"):
        for setlink in (True, False):
            seq += 1
            tn = "tunT%d" % seq
            fd = tun_open(tn, IFF_TUN | IFF_NO_PI | IFF_VNET_HDR, 10,
                          TUN_F_CSUM)
            if setlink:
                fcntl.ioctl(fd, TUNSETLINK, 1)
            time.sleep(0.3)
            if kind == "team":
                sh("ip link add m0 type team; teamnl m0 setoption mode "
                   "activebackup")
            else:
                sh("ip link add m0 type bond mode active-backup miimon 0")
            for _ in range(5):
                sh("ip link set %s down" % tn)
                rc, m = sh("ip link set %s master m0" % tn)
                if not rc:
                    break
                time.sleep(0.3)
            if not rc and kind == "team":
                sh("teamnl m0 setoption activeport %s" %
                   open("/sys/class/net/%s/ifindex" % tn).read().strip())
            pre = "%s-over-tun%s" % (kind, "-ether" if setlink else "")
            if rc:
                res.skipped("psock/" + pre, "setup", m[-80:])
                os.close(fd)
                sh("ip link del m0")
                continue
            sh("ip link set %s up; ip link set m0 up" % tn)
            time.sleep(1.5)
            cap = Cap(tn, outgoing=True)
            e = Psock("m0", cap, kind="l3")
            e.name = "packet socket on a %s over iff_tun%s" % (
                kind, " (TUNSETLINK ether)" if setlink else "")
            n = nid()
            tag = b"T%07d" % n
            p = ippkt(False, 17, tag=tag)
            # The port carries L3 packets; whether the master is taken
            # for Ethernet or not, an honest L3 header must not turn
            # into a wrong checksum: KEEP at 20 or FILL.
            judge(res, e, pre + "/valid-l3",
                  "ip4/udp from offset 0, csum_start 20", p, p.data,
                  F_NEEDS_CSUM, 0, 0, 20, 6, {"KEEP", "FILL"}, False,
                  tag=tag)
            n = nid()
            tag = b"T%07d" % n
            p, real, fake = crafted_l3(tag)
            judge(res, e, pre + "/crafted",
                  "ip4/udp that also reads as eth/ip4/udp, csum_start %d "
                  "(real udp at %d)" % (fake, real), p, p.data, F_NEEDS_CSUM,
                  0, 0, fake, 6, {"FILL", "DROP"}, False, tag=tag)
            e.close()
            cap.close()
            os.close(fd)
            sh("ip link del m0")
            time.sleep(0.3)
    # teql: no header_ops, hard_header_len LL_MAX_HEADER.  teql0 has no
    # checksum offload, so its xmit completes whatever is still partial:
    # the frame is judged at the egress hook of teql0, where an nft rule
    # counts the frames whose checksum field still holds what the sender
    # left there (0xbeef).
    if sh("ip link show teql0")[0]:
        res.skipped("psock/teql", "teql", "no teql0 (CONFIG_NET_SCH_TEQL)")
    else:
        sh("ip link add qa type veth peer name qb; tc qdisc add dev qa root "
           "teql0; ip link set qa up; ip link set qb up; "
           "ip link set teql0 up")
        time.sleep(1.5)
        s_ = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
        s_.setsockopt(SOL_PACKET, PACKET_VNET_HDR, 1)
        s_.bind(("teql0", 0))

        def teql_case(cid, desc, d, st, off, exp, gso=0):
            hook_case(res, s_, "teql0", "teql/" + cid,
                      "packet socket on teql0: " + desc, d, st, off, exp,
                      gso)

        for ln in (60, 92, 96, 100, 116, 132, 135, 136, 140, 400):
            p, real, fake = crafted_l3(b"TEQLTEQL")
            d = (p.data + bytes(max(0, ln - len(p.data))))[:ln]
            teql_case("crafted-%d" % ln,
                      "%d-byte frame that reads as ip4/udp from offset 0, "
                      "csum_start %d; the slave sends it as Ethernet" % (
                          ln, real), d, real, 6, {"FILL", "DROP"})
        for ln in (100, 400):
            p = eth(ippkt(False, 17, paylen=ln - 42))
            teql_case("eth-%d" % ln, "%d-byte eth/ip4/udp, csum_start 34"
                      % ln, p.data, 34, 6, {"FILL"})
        p = eth(ippkt(False, 6, paylen=3000))
        teql_case("eth-gso", "eth/ip4/tcp, gso_size 1000", p.data, 34, 16,
                  {"DROP"}, GSO_TCPV4)
        s_.close()
        sh("ip link set teql0 down; "
           "tc qdisc del dev qa root; ip link del qa")
    # ppp: no header_ops, hard_header_len 4.  A unit without a channel
    # drops what it is given, after the taps have seen it.
    try:
        pfd = os.open("/dev/ppp", os.O_RDWR)
        unit = struct.unpack("i", fcntl.ioctl(pfd, 0xc004743e,   # NEWUNIT
                                              struct.pack("i", -1)))[0]
        dev = "ppp%d" % unit
        sh("ip link set %s up" % dev, check=True)
    except (OSError, RuntimeError) as x:
        res.skipped("psock/ppp", "ppp", str(x)[:80])
        return
    time.sleep(0.3)
    s_ = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
    s_.setsockopt(SOL_PACKET, PACKET_VNET_HDR, 1)
    s_.bind((dev, 0))
    for nm, pre_, st in (("ppp header + ip4/udp, csum_start 24",
                          b"\xff\x03\x00\x21", 24),
                         ("ip4/udp from offset 0, csum_start 20", b"", 20)):
        p = ippkt(False, 17)
        hook_case(res, s_, dev, "ppp/%d" % st, "packet socket on a ppp "
                  "unit: " + nm, pre_ + p.data, st, 6, {"FILL", "DROP"})
    s_.close()
    os.close(pfd)

class MacvTap(Entry):
    """write() into the character device of a macvtap (drivers/net/tap.c,
    tap_get_user()); the frame leaves through the lower device."""

    def __init__(self, lower, obs, vsz=10):
        sh("ip link add link %s name mvt0 type macvtap mode bridge" % lower,
           check=True)
        sh("ip link set mvt0 mtu 9000 up", check=True)
        idx = open("/sys/class/net/mvt0/ifindex").read().strip()
        node = "/dev/tap" + idx
        if not os.path.exists(node):
            maj, mnr = open("/sys/class/net/mvt0/tap%s/dev" % idx).read() \
                .strip().split(":")
            os.mknod(node, 0o600 | 0o020000, os.makedev(int(maj), int(mnr)))
        self.fd = os.open(node, os.O_RDWR)
        fcntl.ioctl(self.fd, TUNSETIFF, struct.pack(
            "16sH", b"", IFF_TAP | IFF_NO_PI | IFF_VNET_HDR))
        fcntl.ioctl(self.fd, TUNSETVNETHDRSZ, struct.pack("i", vsz))
        self.obs, self.vsz = obs, vsz
        self.name = "macvtap on %s" % lower

    def send(self, vhb, frame, p):
        try:
            os.write(self.fd, vhb + frame)
            return None
        except OSError as e:
            return errname(e)

    def close(self):
        os.close(self.fd)
        sh("ip link del mvt0")


def macvtap(res):
    sh("ip link add vA type veth peer name vB; ip link set vA mtu 9000 up; "
       "ip link set vB mtu 9000 up")
    time.sleep(0.5)
    cap = Cap("vB")
    try:
        e = MacvTap("vA", cap)
    except (OSError, RuntimeError) as x:
        res.skipped("psock/macvtap", "macvtap", str(x)[:100])
        cap.close()
        sh("ip link del mvt0; ip link del vA")
        return
    time.sleep(0.5)
    sub = shapes_sub(ETH_SUB)
    for wname, wrap in l2_wraps()[:4]:
        run_dev(res, e, "macvtap/" + wname, sub, wrap)
    e.close()
    cap.close()
    sh("ip link del vA")


def main():
    res = Results("psock")
    print("# kernel", os.uname().release, flush=True)
    sh("sysctl -qw net.ipv6.conf.all.disable_ipv6=1 "
       "net.ipv6.conf.default.disable_ipv6=1")
    ethernet_devices(res)
    macvtap(res)
    l3_devices(res)
    odd_devices(res)
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
