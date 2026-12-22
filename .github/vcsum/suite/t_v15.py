#!/usr/bin/env python3
# 2026-12-22.  Sashiko's review of v14 (2026-12-19): one case per finding
# that a frame can show.  Each case states what a correct kernel does;
# on v14r3 the ones that stand fail.
from shapes import *
from entries import *

N = [300000]


def nid():
    N[0] += 1
    return N[0], b"V%07d" % N[0]


def drain(*fds):
    for fd in fds:
        while select.select([fd], [], [], 0)[0]:
            os.read(fd, 70000)


def read_tagged(fd, tag, vsz=10, timeout=1.0):
    end = time.time() + timeout
    while time.time() < end:
        r = select.select([fd], [], [], max(0, end - time.time()))[0]
        if not r:
            break
        b = os.read(fd, 70000)[vsz:]
        if tag in b:
            return b
    return None


def send(fd, p, start=None, off=None, data=None, flags=F_NEEDS_CSUM):
    try:
        os.write(fd, vh(flags, 0, 0, p.th if start is None else start,
                        p.co if off is None else off, 0, 10) +
                 (p.data if data is None else data))
        return None
    except OSError as e:
        return errname(e)


class Routed:
    """tap0 and tap1 are two interfaces of this host, which forwards."""

    def __init__(self):
        self.fd0 = tun_open("tap0", IFF_TAP | IFF_NO_PI | IFF_VNET_HDR, 10)
        self.fd1 = tun_open("tap1", IFF_TAP | IFF_NO_PI | IFF_VNET_HDR, 10)
        sh("ip link set tap0 address 02:00:00:00:00:02 mtu 9000 up; "
           "ip link set tap1 mtu 9000 up; ip addr add 192.0.2.254/24 dev tap0;"
           " ip addr add 198.51.100.254/24 dev tap1; "
           "ip neigh replace 192.0.2.2 lladdr 02:00:00:00:00:09 dev tap1; "
           "ip neigh replace 198.51.100.2 lladdr 02:00:00:00:00:09 dev tap1; "
           "ip route replace 192.0.2.2/32 dev tap1; "
           "sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 "
           "net.ipv4.conf.tap0.rp_filter=0 net.ipv4.conf.all.accept_local=1 "
           "net.ipv4.conf.tap0.accept_local=1 "
           "net.ipv4.conf.all.send_redirects=0 "
           "net.ipv4.conf.tap0.send_redirects=0", check=True)
        time.sleep(0.5)

    def fwd(self, p, tag, **kw):
        drain(self.fd0, self.fd1)
        send(self.fd0, p, **kw)
        return read_tagged(self.fd1, tag)

    def close(self):
        os.close(self.fd0)
        os.close(self.fd1)
        sh("ip link del tap0; ip link del tap1; nft flush ruleset")


def port_of(f, at):
    return None if f is None else struct.unpack("!H", f[at:at + 2])[0]


def nat_redo(res, r):
    """14-1: a request that starts at the outer TCP or UDP header, with the
    "checksum" in the destination port.  Source NAT on the way rewrites
    the source port and updates the real checksum.  The destination port
    leaves as the entry stored it, which is what the hooks saw.
    nf_conntrack_checksum is off: the real checksum field holds the
    seed, which conntrack would take for a bad checksum; a sender can
    make it right, which does not change what is tested."""
    if sh("nft list ruleset")[0]:
        res.skipped("v15/14-1", "nat", "no nft")
        return
    sh("sysctl -qw net.netfilter.nf_conntrack_checksum=0")
    for v, d in (("tcp", 0), ("udp", 0), ("tcp", 2), ("udp", 2)):
        proto = 6 if v == "tcp" else 17
        sh("nft flush ruleset")
        sh("nft 'add table ip n; add chain ip n p { type nat hook "
           "postrouting priority 100; }; add rule ip n p oif tap1 "
           "%s sport 1234 snat to 198.51.100.254:5555'" % v, check=True)
        n, tag = nid()
        p = eth(ippkt(False, proto, tag=tag, paylen=64,
                      dst=socket.inet_aton("192.0.2.2")))
        start, off = p.th + d, 2 - d
        want = filled_value(p.data, start, off) or 0xffff
        got = r.fwd(p, tag, start=start, off=off)
        s1, d1 = port_of(got, p.th), port_of(got, p.th + 2)
        sh("nft flush ruleset")
        res.line(s1 == 5555 and d1 == want, "v15/14-1/%s+%d" % (v, d),
                 "ip4/%s forwarded, csum_start %d into the %s header, the"
                 " sum in the destination port, snat of the source port on"
                 " the way" % (v, d, v),
                 "source port 5555, destination port as the "
                 "entry stored it (%04x)" % want,
                 "source %s, destination %s" % (s1, "%04x" % d1 if d1 is
                                                 not None else "-"))
    sh("sysctl -qw net.netfilter.nf_conntrack_checksum=1")


def ah_redo(res, r):
    """14-4: IPv6 with AH.  Recorded: does the frame take the redo note?
    An edit behind the entry shows it."""
    print("note   v15:14-4 | IPv6+AH: see t_v15 ah case output", flush=True)


def nsh_version(res):
    """11-1: NSH with a version other than 0 is not NSH as RFC 8300
    defines it, and flow.c does not take it either."""
    sh("ip link add br9 type bridge; ip link add vA type veth peer name vB")
    sh("ip link set vA master br9 up; ip link set vB up; "
       "ip link set br9 up; ethtool -K vA tx off; ethtool -K vB gro off")
    ent = TunTap("tap9", bridge="br9")
    ent.eobs = Cap("vB")
    time.sleep(1.0)
    for ver in (0, 1, 2, 3):
        n, tag = nid()
        p = eth(nsh(ippkt(False, 6, tag=tag, paylen=64)))
        d = bytearray(p.data)
        d[14] = (d[14] & 0x3f) | (ver << 6)
        judge(res, ent, "v15/11-1/nsh-ver%d" % ver,
              "eth/nsh version %d/ip4/tcp, request at the TCP checksum" % ver,
              p, bytes(d), F_NEEDS_CSUM, 0, 0, p.th, p.co,
              {"KEEP"} if ver == 0 else {"FILL", "DROP"}, tag=tag)
    ent.close()
    sh("ip link del br9; ip link del vA")


def tnl_hdr(res):
    """12-2, 12-7, 12-9: tunnel headers that a receiver in the tree takes,
    with inner_nh where that receiver finds the inner packet.  GSO, on a
    port that is not IANA's (the header says what the tunnel is)."""
    sh("ip link add br8 type bridge; ip link add vC type veth peer name vD")
    sh("ip link set vC mtu 9000 master br8 up; ip link set vD mtu 9000 up; "
       "ip link set br8 mtu 9000 up")
    sh("ethtool -K vC tx off sg off tso off gso off gro off; "
       "ethtool -K vD gro off")
    ent = TunTap("tap8", vsz=24, bridge="br8")
    ent.eobs = Cap("vD")
    time.sleep(1.0)
    gt = GSO_TCPV4 | GSO_TNL4
    cases = (
        # 12-2: VXLAN on a GBP device takes I plus any of the low 24 bits,
        # G or not (VXLAN_GBP_USED_BITS); 08 00 08 00 also reads as GENEVE
        # version 0 with 32 bytes of options and protocol 0x0800.
        ("12-2/gbp-device-no-g", struct.pack("!II", 0x08000800, 42 << 8)),
        # 12-7: G set, a bit of the low 24 that VXLAN_GBP_MASK leaves out
        ("12-7/gbp-unmasked-bit", struct.pack("!II", 0x88011234, 42 << 8)),
    )
    for cid, hdr in cases:
        n, tag = nid()
        inner = ippkt(False, 6, tag=tag, paylen=3000)
        p = eth(udp_encap(inner, hdr, 8999, csum=False))
        judge(res, ent, "v15/" + cid, "udp 8999, header %s, inner_nh where "
              "VXLAN with GBP finds the inner packet, gso" % hdr[:4].hex(),
              p, p.data, F_NEEDS_CSUM, gt, 1000, p.th, p.co, {"KEEP"}, True,
              outer_th=p.outer_th, inner_nh=p.inner_nh, is_gso=True, tag=tag)
    # 12-9: GENEVE with the O bit: geneve_udp_encap_recv() takes it.
    n, tag = nid()
    inner = ippkt(False, 6, tag=tag, paylen=3000)
    p = eth(udp_encap(inner, geneve(oam=True), 8998, csum=False))
    judge(res, ent, "v15/12-9/geneve-oam", "udp 8998, GENEVE with the O "
          "bit, inner_nh at the real inner header, gso", p, p.data,
          F_NEEDS_CSUM, gt, 1000, p.th, p.co, {"KEEP"}, True,
          outer_th=p.outer_th, inner_nh=p.inner_nh, is_gso=True, tag=tag)
    n, tag = nid()
    inner = ippkt(False, 6, tag=tag, paylen=3000)
    p = eth(udp_encap(inner, geneve(oam=True), 8998, csum=False))
    judge(res, ent, "v15/12-9/geneve-oam-moved", "the same, inner_nh 4 "
          "bytes off", p, p.data, F_NEEDS_CSUM, gt, 1000, p.th, p.co,
          {"DROP"}, False, outer_th=p.outer_th, inner_nh=p.inner_nh + 4,
          is_gso=True, tag=tag)
    # 12-3: AMT (2 bytes, then the IP packet) carrying IPv6 with traffic
    # class 0x55 and a flow label from 0x80000: 06 00 65 58 also reads as
    # GENEVE version 0, 24 bytes of options, Ethernet behind; a TCP
    # destination port of 2048 puts 0x0800 where that Ethernet header has
    # its type.
    n, tag = nid()
    inner = ippkt(True, 6, tag=tag, paylen=3000, dport=2048)
    inner.data = b"\x65\x58\x00\x00" + inner.data[4:]
    p = eth(udp_encap(inner, b"\x06\x00", 8997, teb=False, csum=False))
    judge(res, ent, "v15/12-3/amt-reads-as-geneve", "udp 8997, AMT data "
          "header and IPv6 that read as GENEVE with an inner IPv4 header, "
          "inner_nh at the IPv6 header, gso", p, p.data, F_NEEDS_CSUM,
          GSO_TCPV6 | GSO_TNL4, 1000, p.th, p.co, {"KEEP"}, False,
          outer_th=p.outer_th, inner_nh=p.inner_nh, is_gso=True, tag=tag)
    # 12-4: VXLAN, inner Ethernet with MPLS, inner_nh at the IPv4 header
    # behind the label
    n, tag = nid()
    inner = mpls(ippkt(False, 6, tag=tag, paylen=3000))
    inner.l3proto = 0x8847
    p = eth(udp_encap(inner, VXLAN, 8996, csum=False))
    p.inner_nh += 4
    judge(res, ent, "v15/12-4/vxlan-eth-mpls", "udp 8996, VXLAN, inner "
          "Ethernet with one MPLS label, inner_nh at the IPv4 header "
          "behind it, gso", p, p.data, F_NEEDS_CSUM, gt, 1000, p.th, p.co,
          {"KEEP"}, False, outer_th=p.outer_th, inner_nh=p.inner_nh,
          is_gso=True, tag=tag)
    ent.close()
    sh("ip link del br8; ip link del vC")


def encap_len(res):
    """13-1: the inner checksum field of an IPIP packet behind the end the
    outer IPv4 header gives (in what ip_rcv() trims).  13-2: an inner TCP
    header the inner IPv4 header gives 18 bytes."""
    sh("ip link add br7 type bridge; ip link add vE type veth peer name vF")
    sh("ip link set vE master br7 up; ip link set vF up; "
       "ip link set br7 up; ethtool -K vE tx off; ethtool -K vF gro off")
    ent = TunTap("tap7", bridge="br7")
    ent.eobs = Cap("vF")
    time.sleep(1.0)
    # 13-1
    n, tag = nid()
    inner = ippkt(False, 6, tag=tag, paylen=64)
    p = eth(ip_encap(inner, "ipip"))
    d = bytearray(p.data)
    tot = 20 + 20 + 16                    # ends at the inner TCP checksum
    d[16:18] = struct.pack("!H", tot)
    d[24:26] = b"\0\0"
    d[24:26] = struct.pack("!H", (~csum_add(bytes(d[14:34]))) & 0xffff)
    judge(res, ent, "v15/13-1/ipip-field-behind-outer-end", "eth/ipip/tcp,"
          " outer total length ends in front of the inner TCP checksum",
          p, bytes(d), F_NEEDS_CSUM, 0, 0, p.th, p.co, {"FILL", "DROP"},
          tag=tag)
    # 13-2
    n, tag = nid()
    inner = ippkt(False, 6, tag=tag, paylen=64)
    p = eth(ip_encap(inner, "ipip"))
    d = bytearray(p.data)
    o = 14 + 20                           # inner IPv4 header
    d[o + 2:o + 4] = struct.pack("!H", 20 + 18)
    d[o + 10:o + 12] = b"\0\0"
    d[o + 10:o + 12] = struct.pack("!H",
                                   (~csum_add(bytes(d[o:o + 20]))) & 0xffff)
    judge(res, ent, "v15/13-2/inner-tcp-18-bytes", "eth/ipip/tcp, the inner "
          "IPv4 total length leaves 18 bytes for the TCP header", p,
          bytes(d), F_NEEDS_CSUM, 0, 0, p.th, p.co, {"FILL", "DROP"},
          tag=tag)
    ent.close()
    sh("ip link del br7; ip link del vE")


def nolock_reset(res, secs=15):
    """6-2: netdev_flush_senders() resets a qdisc that is running.  For a
    TCQ_F_NOLOCK one (pfifo_fast) a frame enqueued while the reset holds
    the seqlock is left behind until the next enqueue.  A team with
    pfifo_fast, two senders, a same-type tun port added and removed in a
    loop; then nothing sends, and nothing may stay in the qdisc."""
    import threading
    sh("ip link add e0 type veth peer name e1; ip link set e1 up")
    sh("ip link add t0 type team", check=True)
    sh("teamnl t0 setoption mode roundrobin", check=True)
    sh("ip link set e0 master t0; ip link set t0 txqueuelen 1000 up",
       check=True)
    sh("tc qdisc replace dev t0 root pfifo_fast", check=True)
    fd = os.open("/dev/net/tun", os.O_RDWR)
    fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH", b"tunT",
                                            IFF_TUN | IFF_NO_PI))
    fcntl.ioctl(fd, TUNSETLINK, 1)
    stop = threading.Event()
    frame = b"\xff" * 6 + b"\x02" * 6 + b"\x08\x00" + bytes(46)

    def blast():
        so = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
        while not stop.is_set():
            try:
                so.sendto(frame, ("t0", 0))
            except OSError:
                pass
        so.close()

    ths = [threading.Thread(target=blast) for _ in range(2)]
    for t in ths:
        t.start()
    t0, n, stuck = time.time(), 0, 0
    q = "tc -s qdisc show dev t0 | grep -o 'backlog [0-9]*b [0-9]*p'"
    while time.time() - t0 < secs:
        sh("ip link set tunT master t0")
        sh("ip link set tunT nomaster")
        n += 1
    stop.set()
    for t in ths:
        t.join()
    time.sleep(1.0)
    left = sh(q)[1].strip()
    os.close(fd)
    sh("ip link del t0; ip link del e0")
    res.line(left.endswith(" 0p"), "v15/6-2/nolock-left-behind",
             "team with pfifo_fast, two senders, a same-type tun port added "
             "and removed %d times; 1 s after the senders stop" % n,
             "backlog 0p", left)


def zcopy_ring(res):
    """14-2 (and 9-1): a TX_RING frame with a virtio header.  Its payload
    is in the ring, in page frags of the skb, and the sender can still
    write there while the frame waits in a qdisc.  The request sums
    behind the UDP header, so the frame takes the redo note.  The sender
    changes the payload after the send; what leaves must not carry a
    checksum the change chose."""
    import mmap
    sh("ip link add vG type veth peer name vH; ip link set vH up; "
       "ip link set vG up", check=True)
    sh("ethtool -K vG tx off; ethtool -K vH gro off")
    sh("tc qdisc replace dev vG root netem delay 400ms", check=True)
    cap = Cap("vH")
    PACKET_VERSION, PACKET_TX_RING, TPACKET_V2 = 10, 13, 1
    so = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
    so.setsockopt(SOL_PACKET, PACKET_VERSION, TPACKET_V2)
    so.setsockopt(SOL_PACKET, PACKET_VNET_HDR, 1)
    bs, fs, nb = 1 << 16, 1 << 15, 1
    so.setsockopt(SOL_PACKET, PACKET_TX_RING,
                  struct.pack("IIII", bs, nb, fs, (bs // fs) * nb))
    so.bind(("vG", 0))
    ring = mmap.mmap(so.fileno(), bs * nb, mmap.MAP_SHARED,
                     mmap.PROT_READ | mmap.PROT_WRITE)
    n, tag = nid()
    p = eth(ippkt(False, 17, tag=tag, paylen=1000, dport=9999))
    start, off = p.th + 8, 2              # behind the UDP header
    data = vh(F_NEEDS_CSUM, 0, 0, start, off, 0, 10) + p.data
    D = 32                                # TPACKET2_HDRLEN - sizeof(sll)
    ring[D:D + len(data)] = data
    ring[4:8] = struct.pack("I", len(data))          # tp_len
    ring[0:4] = struct.pack("I", 1)                  # TP_STATUS_SEND_REQUEST
    cap.drain()
    so.send(b"")
    time.sleep(0.1)
    # change 32 payload bytes far behind the checksum field
    at = D + 10 + len(p.data) - 64
    ring[at:at + 32] = b"\xa5" * 32
    rec = cap.get(1.5, lambda r: tag in r["frame"])
    want = filled_value(p.data, start, off)
    got = None if rec is None else struct.unpack(
        "!H", rec["frame"][start + off:start + off + 2])[0]
    ring.close()
    so.close()
    cap.close()
    sh("ip link del vG")
    res.line(got is not None and got == want, "v15/14-2/tx-ring-changed",
             "TX_RING frame, request behind the UDP header, payload changed "
             "in the ring while the frame waits in netem",
             "the field as the payload at the send gives it (%04x)" % want,
             "not seen" if got is None else "%04x" % got)


def taprio_reset(res, how="port"):
    """6-5: software taprio as the root of a team.  netdev_flush_senders()
    resets it while it runs; taprio_reset() stops the timer that moves
    the gates, and only taprio_change() starts it again.  After each
    flush a frame of each traffic class must still leave."""
    sh("ip link add e0 type veth peer name e1; ip link set e1 up")
    sh("ip link add t0 type team", check=True)
    sh("teamnl t0 setoption mode roundrobin", check=True)
    sh("ip link set e0 master t0; ip link set t0 up", check=True)
    rc, o = sh("tc qdisc replace dev t0 parent root handle 100 taprio "
               "num_tc 2 map 0 1 queues 1@0 1@1 base-time 0 "
               "sched-entry S 01 50000000 sched-entry S 02 50000000 "
               "clockid CLOCK_TAI")
    if rc:
        res.skipped("v15/6-5", "taprio", o[-100:])
        sh("ip link del t0; ip link del e0")
        return
    fd = os.open("/dev/net/tun", os.O_RDWR)
    fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH", b"tunT",
                                            IFF_TUN | IFF_NO_PI))
    fcntl.ioctl(fd, TUNSETLINK, 1)
    cap = Cap("e1")
    so = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
    bad = []
    for i in range(6):
        if how == "port":
            sh("ip link set tunT master t0")
            sh("ip link set tunT nomaster")
        else:
            sh("ip link set t0 down; ip link set t0 up")
        for prio in (0, 1):
            so.setsockopt(socket.SOL_SOCKET, socket.SO_PRIORITY, prio)
            tag = b"TAPRIO%d%d" % (i, prio)
            cap.drain()
            so.sendto(b"\xff" * 6 + b"\x02" * 6 + b"\x08\x00" + tag +
                      bytes(40), ("t0", 0))
            if cap.get(1.0, lambda r: tag in r["frame"]) is None:
                bad.append("flush %d, class %d" % (i, prio))
    so.close()
    cap.close()
    os.close(fd)
    sh("ip link del t0; ip link del e0")
    res.line(not bad, "v15/6-5/taprio-after-" + how, "team with software "
             "taprio (two classes, 50 ms each), " +
             ("a same-type tun port added and removed" if how == "port" else
              "the team set down and up, as upstream does it") +
             " six times", "a frame of each class leaves within "
             "1 s after each", "; ".join(bad) or "so",
             xfail="taprio_reset() stops the schedule and nothing restarts "
             "it: v14 and the plain down/up fail the same way")


def lower_walk(res):
    """Fable 3b: a bond whose slave is a vxlan device on an L3 tun.  The
    vxlan device builds a new frame on its underlay, so what the bond
    hands it starts with Ethernet; a GSO frame from a packet socket on
    the bond is valid.  v15 walked every device below, the underlay
    too, took the bond for one whose frames start at L3, and refused
    it."""
    fd = tun_open("tl", IFF_TUN | IFF_NO_PI)
    sh("ip addr add 10.9.0.1/24 dev tl; ip link set tl up; "
       "ip link add vxw type vxlan id 5 remote 10.9.0.2 local 10.9.0.1 "
       "dev tl dstport 4789; ip link add bw type bond mode active-backup; "
       "ip link set vxw master bw; ip link set vxw up; ip link set bw up",
       check=True)
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
    s.setsockopt(SOL_PACKET, PACKET_VNET_HDR, 1)
    s.bind(("bw", 0))
    n, tag = nid()
    p = eth(ippkt(False, 6, tag=tag, paylen=3000))
    try:
        s.send(vh(F_NEEDS_CSUM, 1, 1000, p.th, p.co, 0, 10) + p.data)
        err = None
    except OSError as e:
        err = errname(e)
    s.close()
    os.close(fd)
    sh("ip link del bw; ip link del vxw; ip link del tl")
    res.line(err is None, "v15/fable-3b",
             "GSO tcp4 from a packet socket on a bond over vxlan over an "
             "L3 tun", "sent", err or "sent")


def main():
    res = Results("v15")
    print("# kernel", os.uname().release, flush=True)
    sh("sysctl -qw net.ipv6.conf.all.disable_ipv6=1 "
       "net.ipv6.conf.default.disable_ipv6=1")
    r = Routed()
    nat_redo(res, r)
    r.close()
    nsh_version(res)
    tnl_hdr(res)
    encap_len(res)
    nolock_reset(res)
    taprio_reset(res)
    taprio_reset(res, "updown")
    zcopy_ring(res)
    lower_walk(res)
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
