#!/usr/bin/env python3
# 2026-12-23.  The findings of Sashiko's review of v14 and of the Fable
# review of v15 that t_v15 does not try, one case or one measurement
# each.  A measurement prints its numbers and passes when it ran; the
# numbers are compared between kernels by hand.
import threading
from shapes import *
from entries import *
import t_redo as R

N = [400000]
TUNSETLINK = 0x400454cd
ETH_P_ALL = 3


def nid():
    N[0] += 1
    return N[0], b"R%07d" % N[0]


def frame(tag, v6=False):
    p = eth(ippkt(v6, 17, tag=tag, paylen=64, dport=2000))
    return p, vh(F_NEEDS_CSUM, 0, 0, p.th, p.co, 0, 10) + p.data


def l3tun(name):
    """IFF_TUN that TUNSETLINK made ARPHRD_ETHER: frames start at L3."""
    fd = tun_open(name, IFF_TUN | IFF_NO_PI | IFF_VNET_HDR, 10, 1)
    fcntl.ioctl(fd, TUNSETLINK, 1)
    return fd


def partial_on(fd, tag, wait=0.3):
    """What reached the reader of @fd with @tag: PARTIAL or complete."""
    got = []
    end = time.time() + wait
    while True:
        r = select.select([fd], [], [], max(0, end - time.time()))[0]
        if not r:
            return got
        b = os.read(fd, 70000)
        if tag in b:
            got.append("PARTIAL" if b[0] & F_NEEDS_CSUM else "complete")


def psock(dev):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
    s.setsockopt(SOL_PACKET, PACKET_VNET_HDR, 1)
    s.bind((dev, 0))
    return s


def ssend(s, data):
    try:
        s.send(data)
        return None
    except OSError as e:
        return errname(e)


def team(name, mode="activebackup"):
    sh("ip link add %s type team" % name, check=True)
    sh("teamnl %s setoption mode %s" % (name, mode), check=True)


def port(master, dev):
    sh("ip link set %s down" % dev)
    rc, o = sh("ip link set %s master %s" % (dev, master))
    sh("ip link set %s up" % dev)
    return rc, o


def active(master, dev):
    idx = open("/sys/class/net/%s/ifindex" % dev).read().strip()
    sh("teamnl %s setoption activeport %s" % (master, idx))


T = "/sys/kernel/tracing"


def kprobe_count(fn, action):
    """How many times @fn ran while @action() ran."""
    sh("mount -t tracefs none %s 2>/dev/null" % T)
    sh("echo > %s/trace; echo 'p:kc_%s %s' >> %s/kprobe_events" %
       (T, fn, fn, T))
    sh("echo 1 > %s/events/kprobes/kc_%s/enable" % (T, fn))
    action()
    sh("echo 0 > %s/events/kprobes/kc_%s/enable" % (T, fn))
    n = sh("grep -c 'kc_%s:' %s/trace" % (fn, T))[1]
    sh("echo '-:kc_%s' >> %s/kprobe_events" % (fn, T))
    return int(n) if n.isdigit() else -1


# ------------------------------------------------------------ 6-3

NFNL_SUBSYS_QUEUE = 3


class Nfq:
    """A minimal NFQUEUE reader on queue 0: takes packet ids, gives
    verdicts.  Netlink by hand, no library."""

    def __init__(self, pf):
        self.s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12)
        self.s.bind((0, 0))
        self.seq = 0
        self.pf = pf
        # NFQNL_MSG_CONFIG: bind queue 0, copy the metadata only
        self.msg(2, struct.pack("=HH", 8, 1) +
                 struct.pack("!BBH", 1, 0, pf), qnum=0)
        self.msg(2, struct.pack("<HH", 9, 2) +
                 struct.pack("!IB", 0, 1) + b"\0\0\0", qnum=0)

    def msg(self, typ, attrs, qnum=0):
        self.seq += 1
        body = struct.pack("!BBH", 0, 0, qnum) + attrs
        h = struct.pack("=IHHII", 16 + len(body),
                        (NFNL_SUBSYS_QUEUE << 8) | typ, 1 | 4, self.seq, 0)
        self.s.send(h + body)

    def ids(self, timeout):
        out = []
        end = time.time() + timeout
        while time.time() < end:
            r = select.select([self.s], [], [], max(0, end - time.time()))[0]
            if not r:
                break
            b = self.s.recv(65536)
            o = 0
            while o + 16 <= len(b):
                ln, typ = struct.unpack("=IH", b[o:o + 6])
                if ln < 16:
                    break
                if typ == (NFNL_SUBSYS_QUEUE << 8):
                    a = o + 20
                    while a + 4 <= o + ln:
                        al, at = struct.unpack("=HH", b[a:a + 4])
                        if al < 4:
                            break
                        if at & 0x7fff == 1:
                            out.append(struct.unpack("!I", b[a + 4:a + 8])[0])
                        a += (al + 3) & ~3
                o += (ln + 3) & ~3
            if out:
                break
        return out

    def accept(self, pid):
        self.msg(1, struct.pack("=HH", 12, 2) + struct.pack("!II", 1, pid))

    def close(self):
        self.s.close()


def nfqueue_held(res):
    """6-3: a frame from a packet socket on a bridge whose port is a team
    waits in NFQUEUE (bridge output hook) while a same-type tun that
    starts at L3 joins the team and becomes its active port."""
    fd = l3tun("tunT")
    sh("ip link add e0 type veth peer name e1; ip link set e1 up")
    team("t0")
    port("t0", "e0")
    sh("ip link set t0 up; ip link add br0 type bridge; "
       "ip link set t0 master br0; ip link set br0 up", check=True)
    time.sleep(0.5)
    rc, o = sh("nft 'add table bridge q; add chain bridge q o { type filter "
               "hook output priority 0; }; add rule bridge q o udp dport 2000 "
               "queue num 0'")
    if rc:
        res.skipped("rest/6-3", "nfqueue", o[-100:])
    else:
        q = Nfq(7)                      # NFPROTO_BRIDGE
        s = psock("br0")
        n, tag = nid()
        p, d = frame(tag)
        err = ssend(s, d)
        ids = q.ids(2.0)
        port("t0", "tunT")
        active("t0", "tunT")
        sh("ip link set e0 nomaster")
        for i in ids:
            q.accept(i)
        got = partial_on(fd, tag, 1.0)
        q.close()
        s.close()
        res.line(bool(ids) and "PARTIAL" not in got, "rest/6-3/nfqueue",
                 "frame queued in the bridge output hook while a same-type "
                 "L3 tun joins the team below and becomes active, then "
                 "accepted", "queued, and nothing PARTIAL on the tun",
                 "send %s, queued %d, on the tun %s" %
                 (err or "ok", len(ids), got or "nothing"),
                 xfail=None if not ids else "a frame held in NFQUEUE "
                 "outlives netdev_flush_senders(); reproduced on v14 too")
    sh("nft flush ruleset")
    os.close(fd)
    sh("ip link del br0; ip link del t0; ip link del e0")


# ------------------------------------------------------------ 8-4, 3a/b

def stacked(res):
    """8-4 and Fable 3a: a packet socket on a device stacked on a team
    whose only port is an IFF_TUN that starts at L3.  What the tun reader
    gets must not be PARTIAL at offsets read as Ethernet."""
    for top in ("team", "vlan", "macvlan", "bridge"):
        fd = l3tun("tunT")
        team("t0")
        port("t0", "tunT")
        active("t0", "tunT")
        sh("ip link set t0 up", check=True)
        dev = "t0"
        if top == "vlan":
            sh("ip link add link t0 name t0.5 type vlan id 5", check=True)
            dev = "t0.5"
        elif top == "macvlan":
            sh("ip link add link t0 name mv0 type macvlan mode passthru",
               check=True)
            dev = "mv0"
        elif top == "bridge":
            sh("ip link add br0 type bridge; ip link set br0 type bridge "
               "ageing_time 0; ip link set t0 master br0", check=True)
            dev = "br0"
        sh("ip link set %s up" % dev, check=True)
        time.sleep(0.5)
        s = psock(dev)
        n, tag = nid()
        p, d = frame(tag)
        err = ssend(s, d)
        got = partial_on(fd, tag, 0.5)
        s.close()
        res.line("PARTIAL" not in got, "rest/8-4/" + top,
                 "packet socket on %s, a %s over a team whose port is an L3 "
                 "tun of type Ethernet" % (dev, top),
                 "nothing PARTIAL on the tun",
                 "send %s, on the tun %s" % (err or "ok", got or "nothing"))
        for d2 in ("br0", "mv0", "t0.5", "t0"):
            sh("ip link del %s" % d2)
        os.close(fd)


# ------------------------------------------------------------ Fable 3c

def release_window(res, secs=10):
    """Fable 3c: a bond's slave that starts at L3 is released while two
    senders on the bond send frames validated as Ethernet."""
    sh("ip link add e0 type veth peer name e1; ip link set e1 up")
    sh("ip link add b0 type bond mode active-backup fail_over_mac active "
       "miimon 0", check=True)
    sh("ip link set e0 master b0; ip link set b0 up", check=True)
    fd = l3tun("tunT")
    stop = threading.Event()
    sent = [0]

    def blast():
        s = psock("b0")
        n, tag = nid()
        p, d = frame(b"RELWIN00")
        while not stop.is_set():
            if ssend(s, d) is None:
                sent[0] += 1
        s.close()

    th = [threading.Thread(target=blast, daemon=True) for _ in range(2)]
    for t in th:
        t.start()
    bad, rounds = 0, 0
    t0 = time.time()
    while time.time() - t0 < secs:
        sh("ip link set tunT master b0; ip link set b0 type bond "
           "active_slave tunT; ip link set tunT nomaster")
        rounds += 1
        bad += partial_on(fd, b"RELWIN00", 0.01).count("PARTIAL")
    stop.set()
    for t in th:
        t.join()
    bad += partial_on(fd, b"RELWIN00", 0.3).count("PARTIAL")
    os.close(fd)
    sh("ip link del b0; ip link del e0")
    res.line(bad == 0, "rest/fable-3c/release",
             "an L3 tun made the active slave of a bond and released, %d "
             "times in %d s, two senders on the bond" % (rounds, secs),
             "nothing PARTIAL on the tun",
             "%d PARTIAL, %d sent" % (bad, sent[0]))


def bridge_window(res, secs=10):
    """Fable review of r7, 1: a bond whose active slave is an L3 tun is
    added to a bridge and taken out again while two senders on the
    bridge send frames validated as Ethernet."""
    fd = l3tun("tunT")
    sh("ip link add b0 type bond mode active-backup fail_over_mac active "
       "miimon 0", check=True)
    sh("ip link set tunT master b0; ip link set b0 up", check=True)
    sh("ip link add br0 type bridge; ip link set br0 type bridge "
       "ageing_time 0; ip link set br0 up", check=True)
    stop = threading.Event()
    sent = [0]

    def blast():
        s = psock("br0")
        p, d = frame(b"BRWIN000")
        while not stop.is_set():
            if ssend(s, d) is None:
                sent[0] += 1
        s.close()

    th = [threading.Thread(target=blast, daemon=True) for _ in range(2)]
    for t in th:
        t.start()
    bad, rounds = 0, 0
    t0 = time.time()
    while time.time() - t0 < secs:
        sh("ip link set b0 master br0; ip link set b0 nomaster")
        rounds += 1
        bad += partial_on(fd, b"BRWIN000", 0.01).count("PARTIAL")
    stop.set()
    for t in th:
        t.join()
    bad += partial_on(fd, b"BRWIN000", 0.3).count("PARTIAL")
    os.close(fd)
    sh("ip link del br0; ip link del b0")
    res.line(bad == 0, "rest/fable-r7-1/bridge-add",
             "a bond holding an L3 tun added to a bridge and removed, %d "
             "times in %d s, two senders on the bridge" % (rounds, secs),
             "nothing PARTIAL on the tun",
             "%d PARTIAL, %d sent" % (bad, sent[0]))


def redo_rate(res, secs=3):
    """14-7: an UDP tunnel the entry does not follow gets the redo note,
    and the exit sums the whole frame again.  Frames per second through
    a bridge, 1400 bytes, a followed tunnel against one that is not."""
    out = []
    for name, mk in (
            ("vxlan 4789 (followed)", lambda t: udp_encap(
                ippkt(False, 6, tag=t, paylen=1400), VXLAN, 4789,
                csum=False)),
            ("gue 6080 (noted)", lambda t: udp_encap(
                ippkt(False, 6, tag=t, paylen=1400), R.GUE, 6080, teb=False,
                csum=False))):
        b = R.Bridge()
        n, tag = nid()
        p = eth(mk(tag))
        d = vh(F_NEEDS_CSUM, 0, 0, p.th, p.co, 0, 10) + p.data
        cnt = 0
        end = time.time() + secs
        while time.time() < end:
            for _ in range(200):
                try:
                    os.write(b.fd[0], d)
                    cnt += 1
                except OSError:
                    pass
            R.drain(b.fd[1])
        b.close()
        out.append("%s %d/s" % (name, cnt // secs))
    res.line(True, "rest/14-7/rate", "frames per second tap0 -> bridge -> "
             "tap1", "measured", "; ".join(out))


def gre_nbma(res):
    """6-4: a team whose first port is a point-to-point ipgre (no
    header_ops) gets an NBMA ipgre (header_ops) of the same type while a
    packet socket on the team sends."""
    sh("ip link add g0 type gre local 10.9.9.8 remote 10.9.9.9; "
       "ip link add g1 type gre local 10.9.9.8", check=True)
    team("t0")
    rc0, o0 = port("t0", "g0")
    sh("ip link set t0 up")
    stop = threading.Event()
    errs = {}

    def blast():
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
        s.setsockopt(SOL_PACKET, PACKET_VNET_HDR, 1)
        s.bind(("t0", 0))
        p = ippkt(False, 17, tag=b"GRE00000", paylen=64, dport=2000)
        d = vh(F_NEEDS_CSUM, 0, 0, p.th, p.co, 0, 10) + p.data
        while not stop.is_set():
            e = ssend(s, d)
            errs[e] = errs.get(e, 0) + 1
        s.close()

    th = threading.Thread(target=blast, daemon=True)
    th.start()
    time.sleep(0.3)
    rc1, o1 = port("t0", "g1")
    active("t0", "g1")
    time.sleep(0.5)
    stop.set()
    th.join()
    bad = dmesg_bad()
    sh("ip link del t0; ip link del g0; ip link del g1")
    res.line(bad == 0, "rest/6-4/gre-nbma", "a p2p ipgre port, then an NBMA "
             "ipgre port of the same type, a packet socket on the team "
             "sending", "no warning; outcomes recorded",
             "ports %s/%s, sends %s, warnings %d" %
             ("ok" if rc0 == 0 else o0[-50:], "ok" if rc1 == 0 else o1[-50:],
              errs, bad))


# ------------------------------------------------------------ 6-6

def requeues(res, secs=10):
    """6-6: does anything a team sends through come back as a requeue?
    pfifo_fast on the team, two senders, a port added and removed."""
    sh("ip link add e0 type veth peer name e1; ip link set e1 up")
    team("t0")
    port("t0", "e0")
    sh("ip link set t0 up; tc qdisc replace dev t0 root pfifo_fast",
       check=True)
    fd = l3tun("tunT")
    stop = threading.Event()

    def blast():
        s = psock("t0")
        n, tag = nid()
        p, d = frame(tag)
        while not stop.is_set():
            ssend(s, d)
        s.close()

    th = [threading.Thread(target=blast, daemon=True) for _ in range(2)]
    for t in th:
        t.start()
    t0 = time.time()
    while time.time() - t0 < secs:
        port("t0", "tunT")
        sh("ip link set tunT nomaster")
    stop.set()
    for t in th:
        t.join()
    o = sh("tc -s qdisc show dev t0")[1]
    m = re.search(r"requeues (\d+)", o)
    rq = int(m.group(1)) if m else -1
    os.close(fd)
    sh("ip link del t0; ip link del e0")
    res.line(rq == 0, "rest/6-6/requeues", "pfifo_fast on a team, two "
             "senders, an L3 tun added and removed for %d s" % secs,
             "requeues 0 (no frame comes back from the team's xmit)",
             "requeues %d" % rq)


# ------------------------------------------------------------ 6-7..9, 7-5

def timing(res):
    """6-7, 6-8, 6-9 and 7-5: how long a port change takes and how often
    it waits or resets, with IFF_NO_QUEUE masters and with qdiscs."""
    sh("ip link add e0 type veth peer name e1; ip link set e1 up")
    for kind in ("team", "bond"):
        if kind == "team":
            team("m0")
            port("m0", "e0")
        else:
            sh("ip link add m0 type bond mode active-backup fail_over_mac "
               "active miimon 0; ip link set e0 master m0", check=True)
        sh("ip link set m0 up; ip link add link m0 name m0.5 type vlan id 5;"
           " ip link set m0.5 up", check=True)
        fd1 = l3tun("tunA")
        fd2 = l3tun("tunB")

        def add(dev):
            return lambda: sh("ip link set %s master m0" % dev)

        # 6-7: noqueue everywhere; one wait each
        n1 = kprobe_count("synchronize_net", add("tunA"))
        # 6-9 and 7-5: a second port that builds no Ethernet header
        n2 = kprobe_count("synchronize_net", add("tunB"))
        sh("ip link set tunA nomaster; ip link set tunB nomaster")
        # 6-8: qdiscs on m0 and on a bridge reached twice from it
        sh("ip link add link m0 name m0.6 type vlan id 6; ip link set m0.6 "
           "up; ip link add br0 type bridge; ip link set m0.5 master br0; "
           "ip link set m0.6 master br0; ip link set br0 up; tc qdisc "
           "replace dev br0 root pfifo; tc qdisc replace dev m0 root pfifo")
        n3 = kprobe_count("qdisc_reset", add("tunA"))
        n4 = kprobe_count("synchronize_net", add("tunB"))
        t0 = time.time()
        for i in range(20):
            sh("ip link set tunA nomaster; ip link set tunA master m0")
        ms = (time.time() - t0) * 1000 / 20
        print("#   %s: synchronize_net %d (first L3 port, noqueue), %d "
              "(second); with qdiscs and a bridge reached twice: "
              "qdisc_reset %d, synchronize_net %d (second), %.1f ms per "
              "remove and add" % (kind, n1, n2, n3, n4, ms), flush=True)
        res.line(min(n1, n2, n3, n4) >= 0, "rest/6-7..9/" + kind,
                 "%s: waits and resets per port change" % kind, "measured",
                 "synchronize_net %d/%d, qdisc_reset %d, synchronize_net "
                 "%d, %.1f ms" % (n1, n2, n3, n4, ms))
        os.close(fd1)
        os.close(fd2)
        sh("ip link del br0; ip link del m0.6; ip link del m0.5; "
           "ip link del m0")
    sh("ip link del e0")


def send_rate(res):
    """8-5: packet socket send rate on a team, 1 and 8 ports, with and
    without NEEDS_CSUM."""
    out = []
    for nports in (1, 8):
        team("t0", "roundrobin")
        for i in range(nports):
            sh("ip link add p%d type veth peer name q%d; ip link set q%d up"
               % (i, i, i))
            port("t0", "p%d" % i)
        sh("ip link set t0 up")
        s = psock("t0")
        for csum in (True, False):
            n, tag = nid()
            p, d = frame(tag)
            if not csum:
                d = vh(0, 0, 0, 0, 0, 0, 10) + p.data
            k, t0 = 0, time.time()
            while time.time() - t0 < 2:
                if ssend(s, d) is None:
                    k += 1
            out.append("%d ports %s: %d/s" % (nports, "csum" if csum else
                                              "plain", k // 2))
        s.close()
        sh("ip link del t0")
        for i in range(nports):
            sh("ip link del p%d" % i)
    print("#   8-5: " + "; ".join(out), flush=True)
    res.line(True, "rest/8-5/rate", "packet socket on a team, frames per "
             "second", "measured", "; ".join(out))


# ------------------------------------------------------------ 7-2, 7-3, 8-1

def bond_rr_tun(res):
    """7-2: can an L3 tun be a slave of a round-robin bond at all?"""
    fd = l3tun("tunT")
    sh("ip link add b0 type bond mode balance-rr", check=True)
    rc, o = sh("ip link set tunT master b0")
    os.close(fd)
    sh("ip link del b0")
    res.line(True, "rest/7-2/rr", "an L3 tun of type Ethernet into a "
             "balance-rr bond", "recorded",
             "enslaved" if rc == 0 else "refused: " + o[-80:])


def bond_undo(res):
    """7-3: an enslave of a device of another type that fails after the
    bond took the type (the bond runs XDP, the device has no ndo_bpf)
    puts the bond back as it was, and a sender on it is fine."""
    import t_exit
    open("/run/xdptx.c", "w").write(t_exit.XDP_TX_C)
    rc, o = sh("clang -O2 -target bpf -I/usr/include/x86_64-linux-gnu "
               "-c /run/xdptx.c -o /run/xdptx.o")
    if rc:
        res.skipped("rest/7-3", "bond undo", "build: " + o[-80:])
        return
    sh("ip link add b0 type bond mode active-backup", check=True)
    sh("ip link set b0 up")
    rc, o = sh("ip link set b0 xdpdrv obj /run/xdptx.o sec xdp")
    if rc:
        sh("ip link del b0")
        res.skipped("rest/7-3", "bond undo", "attach: " + o[-80:])
        return
    sh("ip link add ipt type ipip remote 10.9.9.9 local 10.9.9.8")
    t1 = open("/sys/class/net/b0/type").read().strip()
    rc, o = sh("ip link set ipt master b0")
    t2 = open("/sys/class/net/b0/type").read().strip()
    sh("ip link set b0 up")
    s = psock("b0")
    n, tag = nid()
    p, d = frame(tag)
    err = ssend(s, d)
    s.close()
    bad = dmesg_bad()
    sh("ip link del ipt; ip link del b0")
    res.line(rc != 0 and t1 == t2 and bad == 0, "rest/7-3/undo",
             "enslave of an ipip device into an empty bond running XDP",
             "refused, the bond's type as before, no warning",
             "%s, type %s -> %s, send %s, warnings %d" %
             ("refused" if rc else "enslaved", t1, t2, err or "ok", bad))


def team_ppp(res):
    """8-1: a ppp unit joins a team while a sender on the team sends."""
    try:
        pf = os.open("/dev/ppp", os.O_RDWR)
        import array
        a = array.array("i", [-1])
        fcntl.ioctl(pf, 0xc004743e, a, True)       # PPPIOCNEWUNIT
        name = "ppp%d" % a[0]
    except OSError as e:
        res.skipped("rest/8-1", "ppp", errname(e))
        return
    sh("ip link add e0 type veth peer name e1; ip link set e1 up")
    team("t0")
    port("t0", "e0")
    sh("ip link set t0 up")
    stop = threading.Event()
    errs = {}

    def blast():
        s = psock("t0")
        n, tag = nid()
        p, d = frame(tag)
        while not stop.is_set():
            e = ssend(s, d)
            errs[e] = errs.get(e, 0) + 1
        s.close()

    th = threading.Thread(target=blast, daemon=True)
    th.start()
    time.sleep(0.3)
    sh("ip link set e0 nomaster")
    rc, o = port("t0", name)
    time.sleep(0.5)
    stop.set()
    th.join()
    typ = open("/sys/class/net/t0/type").read().strip()
    bad = str(dmesg_bad())
    os.close(pf)
    sh("ip link del t0; ip link del e0")
    res.line(bad == "0", "rest/8-1/ppp", "a ppp unit replaces the veth "
             "port of a team while a packet socket on it sends",
             "no warning", "port %s, team type %s, sends %s" %
             ("added" if rc == 0 else "refused: " + o[-60:], typ, errs))


# ------------------------------------------------------------ 8-6

def hsr(res):
    """8-6: an Ethernet device with a hard_header_len above ETH_HLEN (HSR
    adds its tag).  The frame leaves a slave with its UDP checksum."""
    sh("ip link add e0 type veth peer name e1; ip link add e2 type veth "
       "peer name e3; ip link set e1 up; ip link set e3 up")
    rc, o = sh("ip link add hsr0 type hsr slave1 e0 slave2 e2")
    if rc:
        res.skipped("rest/8-6", "hsr", o[-80:])
        sh("ip link del e0; ip link del e2")
        return
    sh("ip link set e0 up; ip link set e2 up; ip link set hsr0 up")
    hl = sh("ip -d link show hsr0")[1]
    cap = Cap("e1")
    time.sleep(0.5)
    s = psock("hsr0")
    n, tag = nid()
    p, d = frame(tag)
    err = ssend(s, d)
    rec = cap.get(1.0, lambda r: tag in r["frame"])
    s.close()
    cap.close()
    ok = None
    if rec:
        f = rec["frame"]
        at = f.index(tag) - 24 - 8          # UDP header
        seg = f[at:]
        ul = struct.unpack("!H", seg[4:6])[0]
        ip = f[at - 20:at]
        s0 = pseudo(ip[12:16], ip[16:20], 17, ul)
        ok = csum_add(seg[:ul], s0) == 0xffff
    sh("ip link del hsr0; ip link del e0; ip link del e2")
    res.line(ok is True, "rest/8-6/hsr", "packet socket on an HSR device, "
             "request at the UDP checksum", "the UDP checksum right on the "
             "slave", "send %s, %s" % (err or "ok", "not seen" if ok is None
                                        else "right" if ok else "wrong"))


# ------------------------------------------------------------ 14-x

def redo_cases(res):
    """14-3, 14-4, 14-5, 14-9 and 14-11 through tap0 - bridge - tap1."""
    b = R.Bridge(2)
    # 14-4: IPv6 with AH; v15 takes no note behind AH
    n, tag = nid()
    p = eth(ippkt(True, 17, tag=tag, paylen=64, ext=("ah",)))
    R.edit_rule("tap1", "egress", p, R.tag_pos(p, tag))
    R.drain(*b.fd)
    R.send(b.fd[0], p, start=p.th + 8, off=0)
    got = R.read_tagged(b.fd[1], tag)
    R.unedit("tap1")
    res.line(got is not None, "rest/14-4/ah", "ip6+ah+udp over a bridge, "
             "request behind the UDP header, tc pedit on the egress",
             "seen (recorded: redone or not)",
             "not seen" if got is None else "checksums " + R.sums(got, p))
    # 14-5: a VLAN tag on the frame
    n, tag = nid()
    p = eth(R.SHAPES[3][1](tag), vlans=(0x8100,))
    R.edit_rule("tap1", "egress", p, R.tag_pos(p, tag))
    R.drain(*b.fd)
    R.send(b.fd[0], p)
    got = R.read_tagged(b.fd[1], tag)
    R.unedit("tap1")
    res.line(got is not None, "rest/14-5/vlan", "gue with a VLAN tag over a "
             "bridge, tc pedit on the egress", "seen (recorded)",
             "not seen" if got is None else "checksums " + R.sums(got, p))
    # 14-3: a BPF program moves the data by 4 bytes, length unchanged
    n, tag = nid()
    p = eth(R.SHAPES[3][1](tag))
    src = """#include <linux/bpf.h>
#define SEC(n) __attribute__((section(n), used))
static long (*change_tail)(void *, __u32, __u64) = (void *)38;
static long (*change_head)(void *, __u32, __u64) = (void *)43;
SEC("tc") int sh(struct __sk_buff *s)
{
	__u32 l = s->len;
	if (change_head(s, 4, 0))
		return 0;
	change_tail(s, l, 0);
	return 0;
}
char _l[] SEC("license") = "GPL";
"""
    open("/run/shift.c", "w").write(src)
    rc, o = sh("clang -O2 -target bpf -I/usr/include/x86_64-linux-gnu -c "
               "/run/shift.c -o /run/shift.o")
    if rc:
        res.skipped("rest/14-3", "bpf", o[-80:])
    else:
        sh("tc qdisc add dev tap1 clsact")
        rc, o = sh("tc filter add dev tap1 egress bpf da obj /run/shift.o "
                   "sec tc")
        R.drain(*b.fd)
        R.send(b.fd[0], p)
        got = R.read_tagged(b.fd[1], tag)
        R.unedit("tap1")
        want = R.completed(p.data, p.th, p.co)
        same = got is not None and got[4:] == want[:len(want) - 4]
        res.line(same, "rest/14-3/shift", "gue over a bridge, a tc BPF "
                 "program on the egress adds 4 bytes in front and cuts 4 at "
                 "the end", "the moved bytes untouched",
                 "not seen" if got is None else "untouched" if same else
                 "changed at %d" % next(i for i in range(len(want) - 4)
                                        if got[4 + i] != want[i]))
    # 14-11: allocations fail now and then while frames take the note
    fi = "/sys/kernel/debug/failslab"
    sh("mount -t debugfs none /sys/kernel/debug 2>/dev/null")
    if not os.path.exists(fi):
        res.skipped("rest/14-11", "failslab", "no " + fi)
    else:
        R.edit_rule("tap1", "egress", p, R.tag_pos(p, tag))
        sh("echo 0 > %s/task-filter; echo 5 > %s/probability; echo 0 > "
           "%s/interval; echo 200 > %s/times; echo 0 > %s/verbose; "
           "echo 1 > %s/ignore-gfp-wait" % ((fi,) * 6))
        seen = {}
        for i in range(200):
            n, tag = nid()
            p = eth(R.SHAPES[3][1](tag))
            R.send(b.fd[0], p)
            g = R.read_tagged(b.fd[1], tag, timeout=0.05)
            k = "not seen" if g is None else R.sums(g, p)
            seen[k] = seen.get(k, 0) + 1
        sh("echo 0 > %s/probability" % fi)
        R.unedit("tap1")
        bad = str(dmesg_bad())
        res.line(bad == "0", "rest/14-11/failslab", "200 gue frames over a "
                 "bridge with tc pedit, 5% of slab allocations failing",
                 "no oops; outcomes recorded", "%s, oops lines %s" %
                 (seen, bad))
    b.close()


def redirect_peer(res):
    """14-9: tc BPF on tap0's ingress redirects into a netns with
    bpf_redirect_peer(); there a bridge to tap1 with tc pedit."""
    n, tag = nid()
    p = eth(R.SHAPES[3][1](tag))
    sh("ip netns add pn; ip link add vA type veth peer name vB netns pn",
       check=True)
    fd0 = tun_open("tap0", IFF_TAP | IFF_NO_PI | IFF_VNET_HDR, 10)
    fd1 = tun_open("tap1", IFF_TAP | IFF_NO_PI | IFF_VNET_HDR, 10)
    sh("ip link set tap1 netns pn; ip link set tap0 up; ip link set vA up; "
       "ip -n pn link add br0 type bridge; ip -n pn link set vB master br0;"
       " ip -n pn link set tap1 master br0; ip -n pn link set vB up; "
       "ip -n pn link set tap1 up; ip -n pn link set br0 type bridge "
       "ageing_time 0; ip -n pn link set br0 up")
    idx = open("/sys/class/net/vA/ifindex").read().strip()
    src = """#include <linux/bpf.h>
#define SEC(n) __attribute__((section(n), used))
static long (*redirect_peer)(__u32, __u64) = (void *)155;
SEC("tc") int rp(struct __sk_buff *s) { return redirect_peer(%s, 0); }
char _l[] SEC("license") = "GPL";
""" % idx
    open("/run/rp.c", "w").write(src)
    rc, o = sh("clang -O2 -target bpf -I/usr/include/x86_64-linux-gnu -c "
               "/run/rp.c -o /run/rp.o")
    if not rc:
        sh("tc qdisc add dev tap0 clsact")
        rc, o = sh("tc filter add dev tap0 ingress bpf da obj /run/rp.o sec "
                   "tc")
    if rc:
        res.skipped("rest/14-9", "bpf", o[-80:])
    else:
        time.sleep(1.5)
        sh("ip netns exec pn tc qdisc add dev tap1 clsact")
        sh("ip netns exec pn tc filter add dev tap1 egress protocol ip prio "
           "1 u32 match u32 0 0 action pedit ex munge offset %d u8 set 0x55"
           % (R.tag_pos(p, tag) + 1 - 14))
        R.drain(fd0, fd1)
        R.send(fd0, p)
        got = R.read_tagged(fd1, tag)
        res.line(got is not None, "rest/14-9/redirect-peer", "gue into tap0, "
                 "bpf_redirect_peer() into a netns, bridge, tc pedit on the "
                 "egress of tap1", "seen (recorded: the scrub drops the "
                 "note)", "not seen" if got is None else "checksums " +
                 R.sums(got, p))
    os.close(fd0)
    os.close(fd1)
    sh("ip link del tap0; ip link del vA; ip netns del pn")


def bond_flip(res, secs=8):
    """7-4 and 8-3: a bond takes the type of a tun without TUNSETLINK and
    gives it back, again and again, while a packet socket on it sends.
    Judged under KCSAN by t_kcsan's report filter; here it has to run."""
    sh("ip link add b0 type bond mode active-backup fail_over_mac active "
       "miimon 0; ip link set b0 up", check=True)
    fd = tun_open("tunN", IFF_TUN | IFF_NO_PI, None)
    stop = threading.Event()

    def blast():
        s = psock("b0")
        n, tag = nid()
        p, d = frame(tag)
        while not stop.is_set():
            ssend(s, d)
        s.close()

    th = threading.Thread(target=blast, daemon=True)
    th.start()
    k, t0 = 0, time.time()
    while time.time() - t0 < secs:
        sh("ip link set tunN master b0; ip link set tunN nomaster")
        k += 1
    stop.set()
    th.join()
    os.close(fd)
    sh("ip link del b0")
    kc = sh("dmesg | grep -A6 'BUG: KCSAN' | grep -oE "
            "'bond_setup_by_slave|bond_ether_setup|packet_[a-z_]+|"
            "virtio_net_[a-z_]+' | sort | uniq -c")[1]
    res.line(True, "rest/7-4/flip", "a bond takes a tun's type and gives "
             "it back %d times while a packet socket sends" % k,
             "ran (KCSAN reports recorded)", kc.replace("\n", "; ") or
             "no KCSAN report naming these")


def main():
    res = Results("rest")
    print("# kernel", os.uname().release, flush=True)
    sh("sysctl -qw net.ipv6.conf.all.disable_ipv6=1 "
       "net.ipv6.conf.default.disable_ipv6=1")
    for f in (stacked, nfqueue_held, release_window, bridge_window, requeues, timing,
              send_rate, bond_flip, bond_rr_tun, bond_undo, team_ppp, hsr, redo_cases,
              redirect_peer, redo_rate, gre_nbma):
        try:
            f(res)
        except Exception as e:
            res.line(False, "rest/%s/error" % f.__name__, f.__name__,
                     "runs", "%s: %s" % (type(e).__name__, str(e)[:200]))
            sh("ip -all netns del; nft flush ruleset")
            for d in ("br0", "t0", "b0", "m0", "tx", "e0", "e2", "hsr0",
                      "tap0", "tap1", "vA", "mv0", "g0", "g1"):
                sh("ip link del %s" % d)
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
