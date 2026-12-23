#!/usr/bin/env python3
# 2026-12-24.  The findings of the review of v15-r9 of 2026-12-24 and of
# the Fable review of r9, one case or one measurement each.  A case that
# fails on r9 is the reproduction; a measurement prints its numbers and
# passes when it ran.
#
#   m1   patch 13: a VXLAN header in front of an inner IPv6 packet, the
#        outer UDP length 8, inner_nh on a TCP/IP header in the payload
#   m2   patch 15: a TCP header with a data offset below 5 and a request
#        that sums from inside it (Fable 4)
#   m3   patch 7: a team that holds an L3 tun joins a balance-rr bond
#        while frames that read as IGMP are sent on the bond (Fable 2)
#   m4   patch 9: send rate on a bridge with many ports, with and
#        without NEEDS_CSUM (Fable 3)
#   f1   patch 15: a request noted on an L3 tun and edited on the way
#        out of a tap, and the other way round (Fable 1)
#   f6   patch 10: outer IPv6 Routing headers that are not followed,
#        not GSO, UDP_TUNNEL_CSUM (Fable 6)
#   f8   patch 7: the bond's type changes under a packet socket sender,
#        on a KCSAN kernel (Fable 8)
import threading
from shapes import *
from entries import *
import t_redo as R
import t_rest as T
import t_tnl as TN

N = [600000]


def nid():
    N[0] += 1
    return N[0], b"M%07d" % N[0]


def tnl_bridge():
    sh("ip link add br0 type bridge; ip link add vA type veth peer name vB")
    sh("ip link set vA mtu 9000 master br0; ip link set vB mtu 9000 up; "
       "ip link set vA up; ip link set br0 mtu 9000 up")
    sh("ethtool -K vA tx off sg off tso off gso off gro off; "
       "ethtool -K vB gro off", check=True)
    tap0 = TunTap("tap0", vsz=24, bridge="br0")
    tap0.eobs = Cap("vB")
    time.sleep(0.5)
    return tap0


def tnl_bridge_del(tap0):
    tap0.eobs.close()
    tap0.close()
    sh("ip link del br0; ip link del vA")


def m1(res):
    tap0 = tnl_bridge()
    fl, gt = F_NEEDS_CSUM, GSO_TCPV4 | GSO_TNL4
    for ulen, what in ((None, "that of the datagram"), (8, "8")):
        n, tag = nid()
        fake = ippkt(False, 6, tag=tag, paylen=3000)
        real = ippkt(True, 17, payload=bytes(64) + fake.data)
        p = eth(udp_encap(real, VXLAN, 4789, teb=True, csum=False,
                          ulen=ulen))
        fake_nh = p.th + 8 + 64
        judge(res, tap0, "myth/m1/uh->len %s" % what,
              "vxlan on 4789, inner eth/ip6/udp, outer uh->len %s, inner_nh "
              "on a tcp/ip header in the inner udp payload, gso" % what, p,
              p.data, fl, gt, 1000, fake_nh + 20, 16, {"DROP"}, False,
              outer_th=p.outer_th, inner_nh=fake_nh, is_gso=True, tag=tag)
    # the same lie cannot be told with an inner IPv4 header: recorded
    n, tag = nid()
    fake = ippkt(False, 6, tag=tag, paylen=3000)
    real = ippkt(False, 17, payload=bytes(64) + fake.data)
    p = eth(udp_encap(real, VXLAN, 4789, teb=True, csum=False, ulen=8))
    fake_nh = p.th + 8 + 64
    judge(res, tap0, "myth/m1/inner ip4, uh->len 8",
          "the same with an inner ip4 header", p, p.data, fl, gt, 1000,
          fake_nh + 20, 16, {"DROP"}, False, outer_th=p.outer_th,
          inner_nh=fake_nh, is_gso=True, tag=tag)
    # honest packets with a true header still pass
    for i6 in (False, True):
        n = TN.nid()
        p, tag = TN.mk(False, i6, 6, VXLAN, 4789, True, 3000, False, n)
        TN.tnl_judge(res, tap0, "myth/m1/true/i%d" % (6 if i6 else 4),
                     "vxlan on 4789, inner ip%d/tcp, gso, true offsets" %
                     (6 if i6 else 4), p, tag, fl,
                     (GSO_TCPV6 if i6 else GSO_TCPV4) | GSO_TNL4, 1000,
                     {"KEEP"}, True, True)
    f6(res, tap0)
    tnl_bridge_del(tap0)


def f6(res, tap0):
    """Recorded, not judged: compared between kernels by hand."""
    fl = F_NEEDS_CSUM | F_UDP_TUNNEL_CSUM
    gt = GSO_TCPV4 | GSO_TNL6
    for ext in (("rt0",), ("rt3",), ("srh",), ()):
        n = TN.nid()
        p, tag = TN.mk(True, False, 6, VXLAN, 4789, True, 100, True, n,
                       ext=ext)
        tap0.obs.drain()
        tap0.eobs.drain()
        err = tap0.send(vh(fl, gt, 1400, p.th, p.co, 0, 24, p.outer_th,
                           p.inner_nh), p.data, p)
        o = None if err else tap0.eobs.get(0.5, lambda r: tag in r["frame"])
        if err:
            got = "refused (%s)" % err
        elif o is None:
            got = "accepted, not seen on egress"
        else:
            nh, th, proto, src, dst, ln = p.l4[0]
            f = o["frame"]
            got = "accepted; on egress the outer checksum is %s for the " \
                "final destination, %s for the destination of the ip6 " \
                "header, the inner one %s" % (
                    verify_l4(f, p.l4[0]),
                    verify_l4(f, (nh, th, proto, src, A6[1], ln)),
                    verify_l4(f, p.l4[-1]))
        res.line(True, "myth/f6/%s" % ("+".join(ext) or "none"),
                 "outer ip6 %s, vxlan on 4789, not gso, UDP_TUNNEL_CSUM" %
                 ("with " + "+".join(ext) if ext else "without a Routing "
                  "header"), "recorded", got)


def m2(res):
    b = R.Bridge(2)
    for doff in (0, 4, 5):
        n, tag = nid()
        p = eth(ippkt(False, 6, tag=tag, paylen=64))
        d = bytearray(p.data)
        d[p.th + 12] = doff << 4
        d = bytes(d)
        start, off = p.th, 2
        R.edit_rule("tap1", "egress", p, R.tag_pos(p, tag))
        R.drain(*b.fd)
        R.send(b.fd[0], p, start=start, off=off, data=d)
        got = R.read_tagged(b.fd[1], tag)
        R.unedit("tap1")
        want = filled_value(d, start, off) or 0xffff
        fld = None if got is None else struct.unpack(
            "!H", got[start + off:start + off + 2])[0]
        res.line(fld == want, "myth/m2/doff%d" % doff,
                 "ip4/tcp with data offset %d over a bridge, a request that "
                 "sums from the TCP header on and stores into the "
                 "destination port, tc pedit on the egress" % doff,
                 "the port leaves as the entry stored it (%04x)" % want,
                 "not seen" if fld is None else "%04x" % fld)
    b.close()


def igmp_like(tag):
    """Ethernet + one VLAN tag + IPv4/UDP whose checksum request is
    true.  Read 14 bytes into the frame, as a device does that takes
    the socket's word for the protocol, the low byte of the IP ID is
    the protocol field: 2, IGMP."""
    p = eth(ippkt(False, 17, tag=tag, paylen=64, dport=2000),
            vlans=(0x8100,))
    d = bytearray(p.data)
    d[18 + 4:18 + 6] = b"\x00\x02"
    d[18 + 10:18 + 12] = b"\0\0"
    d[18 + 10:18 + 12] = struct.pack("!H", (~csum_add(bytes(d[18:38]))) &
                                     0xffff)
    return p, vh(F_NEEDS_CSUM, 0, 0, p.th, p.co, 0, 10) + bytes(d)


def m3(res, secs=20):
    fd = T.l3tun("tunT")
    T.team("t0")
    T.port("t0", "tunT")
    T.active("t0", "tunT")
    sh("ip link set t0 up", check=True)
    sh("ip link add b0 type bond mode balance-rr miimon 0", check=True)
    sh("ip link set b0 up", check=True)
    rc, o = sh("ip link set t0 down; ip link set t0 master b0")
    if rc:
        res.skipped("myth/m3", "bond", "a team holding an L3 tun into a "
                    "balance-rr bond: " + o[-100:])
        os.close(fd)
        sh("ip link del b0; ip link del t0")
        return
    act = open("/sys/class/net/b0/bonding/active_slave").read().strip()
    tag = b"IGMPWIN0"
    p, d = igmp_like(tag)
    # steady state: what the tun gets when nothing changes
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
    s.setsockopt(SOL_PACKET, PACKET_VNET_HDR, 1)
    s.bind(("b0", 0x0800))
    T.partial_on(fd, tag, 0.1)
    err = T.ssend(s, d)
    steady = T.partial_on(fd, tag, 0.5)
    s.close()
    sh("ip link set t0 nomaster")
    stop = threading.Event()
    sent = [0]

    def blast():
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                          socket.htons(0x0800))
        s.setsockopt(SOL_PACKET, PACKET_VNET_HDR, 1)
        s.bind(("b0", 0x0800))
        while not stop.is_set():
            if T.ssend(s, d) is None:
                sent[0] += 1
        s.close()

    th = [threading.Thread(target=blast, daemon=True) for _ in range(3)]
    for t in th:
        t.start()
    bad, good, rounds = 0, 0, 0
    t0 = time.time()
    while time.time() - t0 < secs:
        sh("ip link set t0 down; ip link set t0 master b0; "
           "ip link set t0 nomaster")
        rounds += 1
        g = T.partial_on(fd, tag, 0.01)
        bad += g.count("PARTIAL")
        good += g.count("complete")
    stop.set()
    for t in th:
        t.join()
    g = T.partial_on(fd, tag, 0.3)
    bad += g.count("PARTIAL")
    good += g.count("complete")
    os.close(fd)
    sh("ip link del b0; ip link del t0")
    res.line(bad == 0, "myth/m3/rr-igmp",
             "a team holding an L3 tun joins a balance-rr bond and leaves, "
             "%d times in %d s, three senders on the bond with frames the "
             "bond reads as IGMP (active slave after the first join: %s; "
             "steady state: send %s, on the tun %s)" % (
                 rounds, secs, act or "none", err or "ok",
                 steady or "nothing"),
             "nothing PARTIAL on the tun",
             "%d PARTIAL, %d complete, %d sent" % (bad, good, sent[0]))


def m4_rate(nports, secs):
    sh("ip link add br0 type bridge; ip link set br0 type bridge "
       "ageing_time 0", check=True)
    with open("/run/m4.batch", "w") as f:
        for i in range(nports):
            f.write("link add d%d type dummy\n" % i)
            f.write("link set d%d master br0 up\n" % i)
    sh("ip -batch /run/m4.batch", check=True, timeout=600)
    sh("ip link set br0 up; bridge fdb add 02:00:00:00:00:02 dev d0 master "
       "static", check=True)
    time.sleep(1)
    s = T.psock("br0")
    out = []
    for rnd in range(2):
        for csum in (True, False):
            n, tag = nid()
            p, d = T.frame(tag)
            if not csum:
                d = vh(0, 0, 0, 0, 0, 0, 10) + p.data
            k, t0 = 0, time.time()
            while time.time() - t0 < secs:
                if T.ssend(s, d) is None:
                    k += 1
            out.append("%s: %d/s" % ("NEEDS_CSUM" if csum else "plain",
                                     k // secs))
    s.close()
    sh("ip link del br0")
    with open("/run/m4.batch", "w") as f:
        for i in range(nports):
            f.write("link del d%d\n" % i)
    sh("ip -batch /run/m4.batch", timeout=600)
    return "; ".join(out)


def m4(res, secs=3):
    # One port is the reference: runners differ, the ratio does not.
    for nports in (1, 1000, 1):
        res.line(True, "myth/m4/rate/%d ports" % nports, "packet socket "
                 "on a bridge with %d ports, the destination a static "
                 "entry, frames per second, two rounds" % nports,
                 "measured", m4_rate(nports, secs))


def f1(res):
    fd0 = tun_open("tun0", IFF_TUN | IFF_NO_PI | IFF_VNET_HDR, 10)
    fd1 = tun_open("tap1", IFF_TAP | IFF_NO_PI | IFF_VNET_HDR, 10)
    sh("ip link set tun0 mtu 9000 up; ip link set tap1 address "
       "02:00:00:00:00:02 mtu 9000 up; ip addr add 192.0.2.254/24 dev tun0; "
       "ip addr add 198.51.100.254/24 dev tap1; "
       "sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 "
       "net.ipv4.conf.tun0.rp_filter=0 net.ipv4.conf.tap1.rp_filter=0 "
       "net.ipv4.conf.all.accept_local=1 net.ipv4.conf.tun0.accept_local=1 "
       "net.ipv4.conf.tap1.accept_local=1 "
       "net.ipv4.conf.all.send_redirects=0", check=True)

    def to_tap():
        sh("ip route replace 192.0.2.2/32 dev tap1; ip neigh replace "
           "192.0.2.2 lladdr 02:00:00:00:00:09 dev tap1 nud permanent",
           check=True)

    def to_tun():
        sh("ip neigh del 192.0.2.2 dev tap1; ip route replace 192.0.2.2/32 "
           "dev tun0", check=True)

    def l3send(p, data=None):
        try:
            os.write(fd0, vh(F_NEEDS_CSUM, 0, 0, p.th, p.co, 0, 10) +
                     (p.data if data is None else data))
            return None
        except OSError as e:
            return errname(e)

    time.sleep(0.5)
    for sname, f, is_open in R.SHAPES[3:5]:
        # L3 in, Ethernet out
        to_tap()
        for edit in (False, True):
            n, tag = nid()
            p = f(tag)
            if edit:
                R.edit_rule("tap1", "egress", p, R.tag_pos(p, tag) + 14)
            R.drain(fd0, fd1)
            err = l3send(p)
            got = R.read_tagged(fd1, tag, timeout=2)
            R.unedit("tap1")
            R.verdict(res, "myth/f1/tun-to-tap/%s/%s" % (
                "edit" if edit else "unedited", sname),
                "%s into an L3 tun, forwarded out of a tap%s (write: %s)" % (
                    p.name, ", tc pedit on the egress of the tap" if edit
                    else "", err or "ok"), p, tag,
                None if got is None else got[14:], edit, True)
        # Ethernet in, L3 out
        to_tun()
        for edit in (False, True):
            n, tag = nid()
            p = eth(f(tag))
            if edit:
                R.edit_rule("tun0", "egress", p, R.tag_pos(p, tag))
            R.drain(fd0, fd1)
            err = R.send(fd1, p)
            got = R.read_tagged(fd0, tag, timeout=2)
            R.unedit("tun0")
            R.verdict(res, "myth/f1/tap-to-tun/%s/%s" % (
                "edit" if edit else "unedited", sname),
                "%s into a tap, forwarded out of an L3 tun%s (write: %s)" % (
                    p.name, ", tc pedit on the egress of the tun" if edit
                    else "", err or "ok"), p, tag,
                None if got is None else bytes(14) + got, edit, True)
    # L3 in, Ethernet out, fragmented on the way: the first fragment is
    # shorter by what was cut and longer by the Ethernet header.  The
    # checksum is not one of the fragment and must not be summed again.
    to_tap()
    sh("ip link set tap1 mtu 1500")
    n, tag = nid()
    p = R.SHAPES[3][1](tag)
    body = p.data + bytes(range(256)) * 8
    d = bytearray(body)
    d[2:4] = struct.pack("!H", len(d))
    d[10:12] = b"\0\0"
    d[10:12] = struct.pack("!H", (~csum_add(bytes(d[:20]))) & 0xffff)
    d = bytes(d)
    R.edit_rule("tap1", "egress", p, R.tag_pos(p, tag) + 14)
    R.drain(fd0, fd1)
    err = l3send(p, d)
    got = R.read_tagged(fd1, tag, timeout=2)
    R.unedit("tap1")
    want = filled_value(d, p.th, p.co) or 0xffff
    fld = None if got is None else struct.unpack(
        "!H", got[14 + p.th + p.co:14 + p.th + p.co + 2])[0]
    res.line(fld == want, "myth/f1/tun-to-tap/fragmented",
             "gue of %d bytes into an L3 tun, forwarded out of a tap with "
             "an MTU of 1500, tc pedit on the egress (write: %s)" % (
                 len(d), err or "ok"),
             "the first fragment carries the checksum as the entry stored "
             "it (%04x)" % want,
             "not seen" if fld is None else "%04x, %d bytes" % (fld,
                                                                len(got)))
    os.close(fd0)
    os.close(fd1)
    sh("ip link del tun0; ip link del tap1")


def f8(res, secs=15):
    import t_kcsan as K
    sh("mount -t debugfs none /sys/kernel/debug 2>/dev/null")
    if not os.path.exists("/sys/kernel/debug/kcsan"):
        res.skipped("myth/f8", "KCSAN", "this kernel has no CONFIG_KCSAN")
        return
    before = K.reports()
    sh("ip link add g0 type gre remote 10.9.9.9 local 10.9.9.8; "
       "ip link add dm0 type dummy", check=True)
    sh("ip link add b0 type bond mode active-backup miimon 0", check=True)
    sh("ip link set b0 up")
    stop = threading.Event()
    sent = [0]

    def blast():
        s = T.psock("b0")
        p, d = T.frame(b"KCSANBND")
        while not stop.is_set():
            if T.ssend(s, d) is None:
                sent[0] += 1
        s.close()

    th = [threading.Thread(target=blast, daemon=True) for _ in range(2)]
    for t in th:
        t.start()
    rounds, types = 0, set()
    t0 = time.time()
    while time.time() - t0 < secs:
        for dev in ("g0", "dm0"):
            sh("ip link set %s master b0; ip link set b0 up" % dev)
            types.add(open("/sys/class/net/b0/type").read().strip())
            sh("ip link set %s nomaster" % dev)
        rounds += 1
    stop.set()
    for t in th:
        t.join()
    sh("ip link del b0; ip link del g0; ip link del dm0")
    res.line(len(types) > 1, "myth/f8/ran", "a gre device and a dummy join an "
             "empty bond in turn, two senders on the bond", "the type changed",
             "%d rounds, types %s, %d sent" % (rounds, sorted(types),
                                               sent[0]))
    # netdev_compute_master_upper_features() writes hard_header_len and
    # needed_headroom of the bond without the series as well: listed,
    # judged are the writes of the type change.
    new = K.reports()[len(before):]
    ours = sorted(set(l for l in new if re.search(
        r"bond_setup_by_slave|bond_ether_setup|ether_setup|"
        r"packet_vnet_hdr|dev_has_eth_header|netdev_lowers_start_eth", l)))
    res.line(not ours, "myth/f8/race", "Fable 8: the bond's type and "
             "header_ops read by af_packet while bond_setup_by_slave() "
             "writes them", "no KCSAN report that names the type change",
             "%d reports, %d of them: %s (all: %s)" % (
                 len(new), len(ours), "; ".join(ours)[:300] or "-",
                 "; ".join(sorted(set(new)))[:400] or "-"))


def u1(res, secs=10):
    # The first slave changes the type of the bond and then fails to
    # attach: its MTU cannot be the bond's.  bond_enslave() sets the
    # bond back to Ethernet at err_undo_flags.  ether_setup() there
    # leaves the bond with a max_mtu of 1500, so that the join fails
    # only once for a bond: a new bond each round.
    sh("ip link add g0 type gre remote 10.9.9.9 local 10.9.9.8; "
       "ip link add dm0 type dummy", check=True)
    stop = threading.Event()
    sent = [0]

    def blast():
        p, d = T.frame(b"UNDOBOND")
        while not stop.is_set():
            try:
                s = T.psock("b0")
            except Exception:
                continue
            for _ in range(5000):
                if T.ssend(s, d) is None:
                    sent[0] += 1
            s.close()

    th = [threading.Thread(target=blast, daemon=True) for _ in range(2)]
    for t in th:
        t.start()
    rounds, failed, types, joined = 0, 0, set(), 0
    t0 = time.time()
    while time.time() - t0 < secs:
        sh("ip link add b0 type bond mode active-backup miimon 0; "
           "ip link set b0 mtu 65535 up", check=True)
        time.sleep(0.05)
        rc, o = sh("ip link set g0 master b0")
        failed += 1 if rc else 0
        types.add(open("/sys/class/net/b0/type").read().strip())
        if not rc:
            sh("ip link set g0 nomaster")
        sh("ip link set b0 up")
        if not sh("ip link set dm0 master b0")[0]:
            joined += 1
        sh("ip link set b0 up")
        time.sleep(0.05)
        sh("ip link del b0")
        rounds += 1
    stop.set()
    for t in th:
        t.join()
    sh("ip link del g0; ip link del dm0")
    res.line(failed == rounds and types == {"1"} and joined == rounds and
             sent[0] > 0,
             "myth/u1/undo", "a gre device fails to join an empty bond after "
             "it changed the type of the bond, two senders on the bond, a "
             "dummy joins after it", "every join of the gre device fails, "
             "the bond is Ethernet again and the dummy joins",
             "%d rounds, %d failed, types %s, the dummy joined %d times, "
             "%d sent" % (rounds, failed, sorted(types), joined, sent[0]))


def main():
    res = Results("myth")
    print("# kernel", os.uname().release, flush=True)
    sh("sysctl -qw net.ipv6.conf.all.disable_ipv6=1 "
       "net.ipv6.conf.default.disable_ipv6=1")
    only = os.environ.get("MYTH", "").split()
    for f in (m1, m2, f1, m3, m4, u1, f8):
        if only and f.__name__ not in only:
            continue
        try:
            f(res)
        except Exception as e:
            res.line(False, "myth/%s/error" % f.__name__, f.__name__,
                     "runs", "%s: %s" % (type(e).__name__, str(e)[:300]))
            sh("ip -all netns del; nft flush ruleset")
            for d in ("br0", "t0", "b0", "g0", "dm0", "tap0", "tap1", "tun0",
                      "tunT", "vA"):
                sh("ip link del %s" % d)
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
