#!/usr/bin/env python3
# 2026-12-11.  Sashiko v13, patches 4 and 5: a frame validated under one
# device type and transmitted under another.
#
# Two ways to make a sender wait at a chosen point, both from user space:
#
#  - "parked": packet_snd() reads hard_header_len and IFF_UP, then
#    allocates the skb, which sleeps while the socket's send buffer is
#    full.  The buffer is filled with frames a plug qdisc on a dummy
#    device holds until release() (netem would not do: it orphans the
#    skbs it delays, which gives the send buffer back).
#  - a plug qdisc on the team itself holds validated frames.
#
# A third needs a kernel with dbg-delay.diff (test only): a frame with
# mark 0xdead0001 waits 400 ms between validation and packet_xmit(), a
# team named tdly* or a bond named bdly* sleeps in the middle of its type
# change.  On a kernel without the patch those tests show the natural
# outcome.
import threading
from lib13 import *

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from u_tnl import crafted_l3

SO_MARK = 36
MARK_DELAY = 0xdead0001


class CapAux:
    """Packet socket with PACKET_VNET_HDR and PACKET_AUXDATA on @dev."""

    def __init__(self, dev):
        self.s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                               socket.htons(ETH_P_ALL))
        self.s.setsockopt(SOL_PACKET, PACKET_VNET_HDR, 1)
        self.s.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)
        self.s.bind((dev, 0))
        self.s.setblocking(False)

    def all(self, marker, wait=0.3):
        time.sleep(wait)
        res = []
        while True:
            try:
                d, anc, _, _ = self.s.recvmsg(70000, socket.CMSG_LEN(64))
            except BlockingIOError:
                return res
            except OSError as e:
                # bound while the device was down, or it went down since:
                # the error is reported once, the socket goes on
                if e.errno == errno.ENETDOWN:
                    continue
                raise
            if marker not in d:
                continue
            fl, gso, hl, gs, cs, co = struct.unpack("<BBHHHH", d[:10])
            net = None
            for lvl, typ, data in anc:
                if lvl == SOL_PACKET and typ == PACKET_AUXDATA:
                    st, ln, snap, mac, net = struct.unpack("IIIHH", data[:16])
            res.append(("PARTIAL csum_start=%d" % cs if fl & F_NEEDS_CSUM
                        else "complete") + ", network header at %s" % net)

    def close(self):
        self.s.close()


def tally(lst):
    d = {}
    for x in lst:
        d[x] = d.get(x, 0) + 1
    return "; ".join("%d x %s" % (v, k) for k, v in sorted(d.items())) or \
        "none seen"


class Parked:
    def __init__(self, hold="hold0"):
        self.hold = hold
        self.s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
        self.s.setsockopt(SOL_PACKET, PACKET_VNET_HDR, 1)
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1)
        self.res = None
        self.blocked = None

    def fill(self):
        f = bytes(10) + eth(bytes(1400))
        n = 0
        while n < 64:
            try:
                self.s.sendto(f, socket.MSG_DONTWAIT, (self.hold, 0))
                n += 1
            except BlockingIOError:
                break
        if n == 64:
            raise RuntimeError("the send buffer does not fill")
        return n

    def go(self, data, addr, mark=None):
        def run():
            if mark:
                self.s.setsockopt(socket.SOL_SOCKET, SO_MARK,
                                  struct.pack("I", mark))
            t = time.time()
            try:
                self.s.sendto(data, addr)
                self.res = "sent"
            except OSError as e:
                self.res = "send " + errno.errorcode[e.errno]
            self.blocked = time.time() - t
        self.th = threading.Thread(target=run)
        self.th.start()

    def join(self):
        self.th.join(10)
        self.s.close()
        return "%s after %.2fs" % (self.res, self.blocked or -1)


def release():
    """Let every parked sender go, then plug hold0 again."""
    sh("tc qdisc change dev hold0 root plug release_indefinite", check=True)
    time.sleep(0.05)


def replug():
    sh("tc qdisc change dev hold0 root plug block", check=True)


def base_setup():
    sh("sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1")
    sh("ip link add hold0 type dummy; ip link set hold0 up")
    sh("tc qdisc add dev hold0 root plug limit 4000000", check=True)


def ports():
    sh("ip link add e0 type veth peer name e1; ip link set e1 up")
    return tun("tunT", IFF_TUN | IFF_NO_PI | IFF_VNET_HDR, offload=1)


def unports(fd):
    os.close(fd)
    sh("ip link del e0")
    time.sleep(0.3)


def typ(dev):
    return open("/sys/class/net/%s/type" % dev).read().strip()


def f_eth(tag):
    return vh10(F_NEEDS_CSUM, 0, 0, 34, 6) + \
        eth(udp4(I4S, I4D, 1000, 2000, tag + bytes(40)))


def m_l3(tag):
    return vh10(F_NEEDS_CSUM, 0, 0, 20, 6) + \
        udp4(I4S, I4D, 1000, 2000, tag + bytes(40))


# -- a plug qdisc on the team holds a validated frame across the change --
def qdisc_held():
    for carrier in (False, True):
        fd = ports()
        try:
            team_new("t0")
            team_port("t0", "e0")
            sh("ip link set t0 up", check=True)
            if carrier:
                sh("ip link set t0 carrier on", check=True)
            sh("tc qdisc add dev t0 root plug limit 1000000", check=True)
            time.sleep(1)
            cap = CapAux("tunT")
            tag = b"QHELD%d!!" % carrier
            s = pkt_sock("t0")
            s.send(f_eth(tag))
            t_old = typ("t0")
            q = "tc -s qdisc show dev t0 | grep -o 'backlog [0-9]*b [0-9]*p'"
            held = sh(q)[1]
            sh("ip link set e0 nomaster", check=True)
            rc, msg = team_port("t0", "tunT", check=False)
            still = sh(q)[1]
            sh("tc qdisc change dev t0 root plug release_indefinite")
            got = cap.all(tag, 0.5)
            out("team plug qdisc, eth->tun, carrier %s" %
                ("forced on" if carrier else "default"),
                "type %s -> %s; held before the change: %s, after: %s; on tunT after release: %s"
                % (t_old, typ("t0"), held, still, tally(got)))
            s.close()
            cap.close()
        finally:
            sh("ip link del t0")
            unports(fd)


# -- IFF_UP is checked before the sender sleeps (bond_setup_by_slave) --
def parked_bond():
    fd = ports()
    try:
        sh("ip link add b0 type bond mode active-backup miimon 0; ip link set b0 up")
        cap = CapAux("tunT")
        p = Parked()
        n = p.fill()
        p.go(f_eth(b"PARKBOND"), ("b0", 0))
        time.sleep(0.3)
        t_old = typ("b0")
        rc, msg = sh("ip link set tunT master b0")
        t_new = typ("b0")
        release()
        r = p.join()
        got = cap.all(b"PARKBOND", 0.5)
        out("bond, sender parked across eth->tun",
            "%d frames filled the buffer; %s; type %s -> %s%s; on tunT: %s" %
            (n, r, t_old, t_new, " (%s)" % msg if rc else "", tally(got)))
        cap.close()
    finally:
        replug()
        sh("ip link del b0")
        unports(fd)


# -- TUNSETLINK while a sender is parked --
def parked_tunsetlink():
    for kind, flags, newtype in (("iff_tun", IFF_TUN, 1), ("iff_tap", IFF_TAP,
                                                         0xfffe)):
        fd = tun("tunL", flags | IFF_NO_PI | IFF_VNET_HDR, offload=1)
        sh("ip link set tunL up")
        time.sleep(0.5)
        if kind == "iff_tun":
            p3, real, fake = crafted_l3()
            frames = (("valid l3, csum 20", m_l3(b"TSLVALID")[:10] +
                       m_l3(b"TSLVALID")[10:], b"TSLVALID"),
                      ("crafted, csum %d" % fake,
                       vh10(F_NEEDS_CSUM, 0, 0, fake, 6) + p3, p3[:20]))
        else:
            frames = (("eth frame, csum 34", f_eth(b"TSLETHER"), b"TSLETHER"),)
        ps = []
        for nm, f, tag in frames:
            p = Parked()
            p.fill()
            p.go(f, ("tunL", 0))
            ps.append(p)
        time.sleep(0.3)
        fd_drain(fd)
        t_old = typ("tunL")
        sh("ip link set tunL down")
        fcntl.ioctl(fd, TUNSETLINK, newtype)
        sh("ip link set tunL up")
        t_new = typ("tunL")
        release()
        rs = [p.join() for p in ps]
        replug()
        seen = {}
        while True:
            r = fd_read(fd, 0.5)
            if r is None:
                break
            for nm, f, tag in frames:
                if tag in r[5]:
                    seen[nm] = "PARTIAL csum_start=%d" % r[3] if r[0] & \
                        F_NEEDS_CSUM else "complete"
        for (nm, f, tag), r in zip(frames, rs):
            out("%s, parked across TUNSETLINK %s->%s: %s" % (kind, t_old, t_new, nm),
                "%s; read from the fd: %s" % (r, seen.get(nm, "not seen")))
        # the same frames with nothing racing, on the retyped device
        s = pkt_sock("tunL")
        for nm, f, tag in frames:
            fd_drain(fd)
            s.send(f)
            r = fd_read(fd, 1.0)
            out("%s, type %s, no race: %s" % (kind, t_new, nm),
                "not seen" if r is None else "PARTIAL csum_start=%d" % r[3]
                if r[0] & F_NEEDS_CSUM else "complete")
        s.close()
        os.close(fd)
        time.sleep(0.3)


# -- hard_header_len read while the master's is 0, validated after it
#    became an Ethernet device --
def transient(kind, name):
    fd = ports()
    if kind == "team":
        team_new(name)
    else:
        sh("ip link add %s type bond mode active-backup miimon 0" % name,
           check=True)
    sh("ip link set %s up" % name)
    time.sleep(0.5)
    cap_e, cap_t = CapAux("e0"), CapAux("tunT")
    N = 40
    ps = [Parked() for _ in range(N)]
    for p in ps:
        p.fill()
    adder = subprocess.Popen("ip link set tunT master %s" % name, shell=True)
    t0 = time.time()
    if name.startswith("bdly"):
        # closed for 300 ms (the other test-only sleep), then reopened
        # with hard_header_len 0 for 150 ms
        time.sleep(0.34)
    for i, p in enumerate(ps):
        p.go(f_eth(b"TRANS%03d" % i), (name, 0))
        time.sleep(0.004 if name.startswith("bdly") else 0.006)
    adder.wait()
    t_add = time.time() - t0
    t_mid = typ(name)
    sh("ip link set tunT nomaster", check=True)
    if kind == "team":
        rc, msg = team_port(name, "e0", check=False)
    else:
        rc, msg = sh("ip link set e0 master %s" % name)
    t_new = typ(name)
    release()
    rs = {}
    for p in ps:
        r = p.join().split(" after")[0]
        rs[r] = rs.get(r, 0) + 1
    got_e, got_t = cap_e.all(b"TRANS", 0.5), cap_t.all(b"TRANS", 0.1)
    out("%s %s, %d senders entered during the tun add (%.0f ms)" %
        (kind, name, N, t_add * 1000),
        "type %s then %s; sends: %s; on e0: %s; on tunT: %s"
        % (t_mid, t_new, rs, tally(got_e), tally(got_t)))
    cap_e.close()
    cap_t.close()
    replug()
    sh("ip link del %s" % name)
    unports(fd)


# -- the same, with TCP GSO frames, and the Ethernet port left to segment
#    them in software --
def transient_gso(name, kind):
    fd = ports()
    team_new(name)
    sh("ip link set %s up" % name)
    time.sleep(0.5)
    cap = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    cap.setsockopt(socket.SOL_SOCKET, 33, 8 << 20)      # SO_RCVBUFFORCE
    cap.bind(("e1", 0))
    cap.setblocking(False)
    tag = b"TRGSO" + name.encode()[:3]
    payload = (tag + bytes(56)) * 47                    # 3008 bytes
    if kind == "tcp":
        fr = vh10(F_NEEDS_CSUM, GSO_TCPV4, 1000, 34, 16, 54) + \
            eth(ip4(I4S, I4D, 6, tcp_seeded(I4S, I4D, payload)))
    else:                                               # UFO
        fr = vh10(F_NEEDS_CSUM, 3, 1000, 34, 6, 42) + \
            eth(udp4(I4S, I4D, 1000, 2000, payload))
    N = 40
    ps = [Parked() for _ in range(N)]
    for p in ps:
        p.fill()
    adder = subprocess.Popen("ip link set tunT master %s" % name, shell=True)
    for p in ps:
        p.go(fr, (name, 0))
        time.sleep(0.006)
    adder.wait()
    sh("ip link set tunT nomaster", check=True)
    team_port(name, "e0")
    sh("ethtool -K e0 tso off gso on; ethtool -K %s tso off" % name)
    def drops():
        return " ".join(sh("cat /sys/class/net/%s/statistics/tx_dropped" % d)[1]
                        for d in (name, "e0"))
    d0 = drops()
    release()
    rs = {}
    for p in ps:
        r = p.join().split(" after")[0]
        rs[r] = rs.get(r, 0) + 1
    time.sleep(0.5)
    good = bad = 0
    while True:
        try:
            d = cap.recv(70000)
        except BlockingIOError:
            break
        if tag not in d:
            continue
        ok = d[12:14] == b"\x08\x00" and d[14] == 0x45 and \
            struct.unpack("!H", d[16:18])[0] == len(d) - 14 and \
            d[23] == (6 if kind == "tcp" else 17)
        good += ok
        bad += not ok
    out("team %s, %d %s frames (3 or 4 pieces each) across the change" %
        (name, N, "TCP GSO" if kind == "tcp" else "UFO"),
        "sends: %s; on e1: %d well-formed pieces, %d other frames; "
        "tx_dropped of %s and e0: %s -> %s" % (rs, good, bad, name, d0, drops()))
    cap.close()
    replug()
    sh("ip link del %s" % name)
    unports(fd)


# -- a marked frame waits 400 ms between validation and transmit --
def straddle_team():
    fd = ports()
    team_new("t0")
    team_port("t0", "e0")
    sh("ip link set t0 up")
    time.sleep(1)
    cap_e, cap_t = CapAux("e0"), CapAux("tunT")
    p = Parked()
    t0 = time.time()
    p.go(f_eth(b"STRTEAM!"), ("t0", 0), MARK_DELAY)
    time.sleep(0.1)
    sh("ip link set e0 nomaster")
    t1 = time.time() - t0
    team_port("t0", "tunT")
    t2 = time.time() - t0
    r = p.join()
    out("team eth->tun, frame held 400 ms after validation",
        "%s; e0 removed at %.2fs, tunT added at %.2fs; on e0: %s; on tunT: %s"
        % (r, t1, t2, tally(cap_e.all(b"STRTEAM!", 0.5)),
           tally(cap_t.all(b"STRTEAM!", 0.1))))
    cap_e.close()
    cap_t.close()
    sh("ip link del t0")
    unports(fd)


def straddle_bond_to_eth(name):
    """A bond takes header_ops from its slave: over a tun device, which
    has ip_tunnel_header_ops, it gets bond_header_ops and is never
    validated.  Over a point-to-point GRE device, which has none, it has
    none either.  Senders enter while that GRE slave is being added
    (hard_header_len 0 on a bdly* bond for 150 ms), sleep in the
    allocation, and wake on a bond without slaves that still has the GRE
    type: the frame is L3 from offset 0 and is validated so.  A marked
    frame then waits 400 ms, during which an Ethernet slave is added
    (bond_ether_setup())."""
    fd = ports()
    sh("ip link add g0 type gre local 10.9.0.1 remote 10.9.0.2", check=True)
    sh("ip link add %s type bond mode active-backup miimon 0; ip link set %s up"
       % (name, name), check=True)
    time.sleep(0.5)
    cap = CapAux("e0")
    N = 30
    ps = [Parked() for _ in range(N)]
    for p in ps:
        p.fill()
    adder = subprocess.Popen("ip link set g0 master %s" % name, shell=True)
    if name.startswith("bdly"):
        time.sleep(0.34)
    for i, p in enumerate(ps):
        p.go(m_l3(b"STRB2E%02d" % i), (name, 0), MARK_DELAY)
        time.sleep(0.004 if name.startswith("bdly") else 0.008)
    adder.wait()
    sh("ip link set g0 nomaster", check=True)
    t_old = typ(name)
    release()
    t0 = time.time()
    rc, msg = sh("ip link set e0 master %s" % name)
    t1 = time.time() - t0
    rs = {}
    for p in ps:
        r = p.join().split(" after")[0]
        rs[r] = rs.get(r, 0) + 1
    out("bond %s (no slaves, type %s) -> eth while frames wait" % (name, t_old),
        "e0 added in %.0f ms, type now %s; sends: %s; on e0: %s" %
        (t1 * 1000, typ(name), rs, tally(cap.all(b"STRB2E", 1.0))))
    cap.close()
    replug()
    sh("ip link del %s; ip link del g0" % name)
    unports(fd)


def straddle_bond_to_tun(name):
    """An Ethernet bond without slaves gets a tun slave: bond_setup_by_slave()
    closes it, changes its type (a bdly* bond sleeps 300 ms in between) and
    opens it again.  Senders checked IFF_UP before that and wake while it is
    closed; a marked frame then waits 400 ms.  The enslave holds RTNL
    throughout, and so would tc changing a plug qdisc: here each sender's
    buffer drains through a tbf qdisc instead, about 0.25 s after it was
    filled."""
    fd = ports()
    sh("ip link add %s type bond mode active-backup miimon 0; ip link set %s up"
       % (name, name), check=True)
    N = 10
    for i in range(N):
        sh("ip link add hold%d type dummy; ip link set hold%d up" % (i + 1, i + 1))
        sh("tc qdisc add dev hold%d root tbf rate 40kbit burst 1600 limit 100000"
           % (i + 1), check=True)
    time.sleep(0.5)
    cap = CapAux("tunT")
    ps = []
    t0 = time.time()
    for i in range(N):
        p = Parked("hold%d" % (i + 1))
        p.fill()
        p.go(f_eth(b"STRB2T%02d" % i), (name, 0), MARK_DELAY)
        ps.append(p)
        time.sleep(0.03)
    # Measured: a sender wakes about 0.9 s after it was started behind
    # this tbf, and they were started 30 ms apart.  dev_close() waits for
    # every sender that is already validating or holding a frame, so
    # none may wake before it has returned: start the enslave early
    # enough that the first ones wake in the 300 ms a bdly* bond then
    # stays closed with its old type.
    t_old = typ(name)
    time.sleep(max(0, t0 + float(os.environ.get("T_ENSLAVE", "0.70")) - time.time()))
    t_en = time.time() - t0
    adder = subprocess.Popen("ip link set tunT master %s" % name, shell=True)
    adder.wait()
    rs = {}
    waits = []
    for p in ps:
        r = p.join()
        k = r.split(" after")[0]
        rs[k] = rs.get(k, 0) + 1
        waits.append(r.split("after ")[1])
    got = cap.all(b"STRB2T", 1.0)
    st = sh("for d in %s tunT; do echo $d tx $(cat /sys/class/net/$d/statistics/tx_packets) "
            "dropped $(cat /sys/class/net/$d/statistics/tx_dropped); done; "
            "grep -E 'Currently Active|MII Status' /proc/net/bonding/%s | head -3" %
            (name, name))[1].replace("\n", "; ")
    out("bond %s eth->tun, senders wake while it is closed" % name,
        "type %s -> %s; enslave started at %.2fs; sends: %s (slept %s); on tunT: %s [%s]" %
        (t_old, typ(name), t_en, rs, " ".join(waits), tally(got), st))
    cap.close()
    sh("ip link del %s" % name)
    for i in range(N):
        sh("ip link del hold%d" % (i + 1))
    unports(fd)


# -- nothing injected: senders in a loop while the type flips --
def natural(kind, secs, l3="tunT"):
    """@l3: the port that is not Ethernet.  Over the tun device the master
    has header_ops and is never validated as L3; over a point-to-point GRE
    device ("g0") it has none."""
    fd = ports()
    if l3 == "g0":
        sh("ip link add g0 type gre local 10.9.0.1 remote 10.9.0.2", check=True)
    if kind == "team":
        team_new("n0")
    else:
        sh("ip link add n0 type bond mode active-backup miimon 0")
    sh("ip link set n0 up")
    cap_e, cap_t = CapAux("e0"), CapAux("tunT")
    stop = threading.Event()
    cnt = {}

    def blast(sock_type, data, addr):
        s = socket.socket(socket.AF_PACKET, sock_type, 0)
        s.setsockopt(SOL_PACKET, PACKET_VNET_HDR, 1)
        while not stop.is_set():
            try:
                s.sendto(data, addr)
                k = "sent"
            except OSError as e:
                k = errno.errorcode[e.errno]
            cnt[k] = cnt.get(k, 0) + 1

    ths = [threading.Thread(target=blast, args=(socket.SOCK_RAW,
                                                 f_eth(b"NAT-ETH!"), ("n0", 0))),
           threading.Thread(target=blast, args=(socket.SOCK_RAW,
                                                 m_l3(b"NAT-L3!!"), ("n0", 0)))]
    for t in ths:
        t.start()
    res_e, res_t, n, t0 = {}, {}, 0, time.time()
    while time.time() - t0 < secs:
        for port in (l3, "e0"):
            if kind == "team":
                team_port("n0", port, check=False)
            else:
                sh("ip link set %s master n0" % port)
            time.sleep(0.02)
            sh("ip link set %s nomaster" % port)
            n += 1
        for x in cap_e.all(b"NAT-", 0):
            if "PARTIAL csum_start=20" in x or "header at 0" in x:
                res_e[x] = res_e.get(x, 0) + 1
        for x in cap_t.all(b"NAT-ETH!", 0):
            if "PARTIAL" in x:
                res_t[x] = res_t.get(x, 0) + 1
    stop.set()
    for t in ths:
        t.join()
    out("%s over %s and veth, %d type changes in %ds, nothing injected" %
        (kind, l3, n, secs),
        "sends %s; on e0, partial at 20 or network header at 0: %s; on tunT, still partial: %s"
        % (cnt, res_e or "none", res_t or "none"))
    cap_e.close()
    cap_t.close()
    sh("ip link del n0; ip link del g0")
    unports(fd)


def main():
    print(os.uname().release, flush=True)
    base_setup()
    which = os.environ.get("ONLY", "").split()
    tests = [("qdisc", qdisc_held), ("parkbond", parked_bond),
             ("tunsetlink", parked_tunsetlink),
             ("trans-team", lambda: [transient("team", "t0") for _ in range(int(os.environ.get("REPS", "1")))]),
             ("trans-team-dly", lambda: transient("team", "tdly0")),
             ("trans-bond", lambda: [transient("bond", "b0") for _ in range(int(os.environ.get("REPS", "1")))]),
             ("trans-bond-dly", lambda: transient("bond", "bdly0")),
             ("trans-gso", lambda: [transient_gso("t0", k) for k in ("tcp", "ufo")]),
             ("trans-gso-dly", lambda: [transient_gso("tdly0", k) for k in ("tcp", "ufo")]),
             ("str-team", straddle_team),
             ("str-bond-eth", lambda: straddle_bond_to_eth("b0")),
             ("str-bond-eth-dly", lambda: straddle_bond_to_eth("bdly0")),
             ("str-bond-tun", lambda: straddle_bond_to_tun("b0")),
             ("str-bond-tun-dly", lambda: straddle_bond_to_tun("bdly0")),
             ("nat-team", lambda: natural("team", int(os.environ.get("SECS", "40")))),
             ("nat-bond", lambda: natural("bond", int(os.environ.get("SECS", "40")))),
             ("nat-team-gre", lambda: natural("team", int(os.environ.get("SECS", "40")), "g0")),
             ("nat-bond-gre", lambda: natural("bond", int(os.environ.get("SECS", "40")), "g0"))]
    for name, fn in tests:
        if which and name not in which:
            continue
        try:
            fn()
        except Exception as e:
            out(name, "TEST ERROR: %r" % e)
            import gc
            gc.collect()
            sh("ip link del t0; ip link del b0; ip link del n0; ip link del "
               "tdly0; ip link del bdly0; ip link del e0; ip link del tunL; "
               "ip link del tunT")
            sh("tc qdisc change dev hold0 root plug block")
    print("kernel BUG/WARNING lines:", dmesg_bad(), flush=True)


if __name__ == "__main__":
    sys.exit(main())
