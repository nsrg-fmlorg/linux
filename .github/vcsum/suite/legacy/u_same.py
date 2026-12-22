#!/usr/bin/env python3
# 2026-12-17.  Review of v14r2, finding 1: a port of the same type that
# builds no Ethernet header joins a bond or team.
#
# af_packet reads a bond or team of an Ethernet type as Ethernet only
# while every port builds an Ethernet header (packet_vnet_hdr_to_skb()).
# An IFF_TUN device that TUNSETLINK made ARPHRD_ETHER has the type and
# builds none.  Adding it changes no type, so the wait that the type
# change has is not reached, and a frame validated as Ethernet before the
# port was there can leave through it.
#
# The scenarios, each judged by t_race.py (a frame still PARTIAL on tunT
# is the failure):
#
#   *-dly    needs dbg-delay.diff: a frame with mark 0xdead0001 waits
#            400 ms between validation and packet_xmit(); the port is
#            added and made the active one in that time
#   *-qdisc  a plug qdisc on the master holds validated frames across the
#            add (no kernel change needed)
#   nat-*    nothing injected: two senders in a loop while the port comes
#            and goes
import threading
from u_race import *


def ports_same():
    """e0: veth.  tunT: IFF_TUN that TUNSETLINK made ARPHRD_ETHER."""
    sh("ip link add e0 type veth peer name e1; ip link set e1 up")
    fd = tun("tunT", IFF_TUN | IFF_NO_PI | IFF_VNET_HDR, offload=1)
    fcntl.ioctl(fd, TUNSETLINK, 1)
    return fd


def fd_all(fd, tag, wait=0.5):
    time.sleep(wait)
    res = []
    while True:
        r = fd_read(fd, 0.05)
        if r is None:
            return res
        if tag in r[5]:
            res.append("PARTIAL csum_start=%d" % r[3] if r[0] & F_NEEDS_CSUM
                       else "complete")


def master(kind, name, first):
    """A team (activebackup) or bond (active-backup, fail_over_mac active:
    tun has no ndo_set_mac_address) named @name, up, with e0 as its active
    port unless @first."""
    if kind == "team":
        team_new(name)
        if not first:
            team_port(name, "e0")
    else:
        sh("ip link add %s type bond mode active-backup fail_over_mac active "
           "miimon 0" % name, check=True)
        if not first:
            sh("ip link set e0 down; ip link set e0 master %s" % name,
               check=True)
    sh("ip link set %s up" % name, check=True)
    time.sleep(1)
    # Something in the test VM brings a new tun device up a moment after
    # it appears.  Taking it down again waits for senders
    # (dev_deactivate_many()): do that here, not in the timed part.
    sh("ip link set tunT down", check=True)
    time.sleep(0.2)
    if ",UP" in sh("ip -o link show tunT")[1]:
        raise RuntimeError("tunT is up before the add")


def add_tun(kind, name):
    """Add tunT and make it the port that transmits.  Returns seconds."""
    t = time.time()
    sh("ip link set tunT master %s" % name, check=True)
    if kind == "team":
        sh("teamnl %s setoption activeport %s" % (
            name, open("/sys/class/net/tunT/ifindex").read().strip()),
           check=True)
    else:
        sh("ip link set %s type bond active_slave tunT" % name, check=True)
    return time.time() - t


def held(kind, first):
    name = "t0" if kind == "team" else "b0"
    fd = ports_same()
    try:
        master(kind, name, first)
        t_old = typ(name)
        cap_e = CapAux("e0")
        p = Parked()
        t0 = time.time()
        p.go(f_eth(b"SAMEDLY!"), (name, 0), MARK_DELAY)
        time.sleep(0.1)
        t1 = time.time() - t0
        dt = add_tun(kind, name)
        r = p.join()
        got_t = fd_all(fd, b"SAMEDLY!")
        got_e = cap_e.all(b"SAMEDLY!", 0.1)
        # the same frame with nothing racing
        s = pkt_sock(name)
        s.send(f_eth(b"SAMECTL!"))
        ctl = fd_all(fd, b"SAMECTL!")
        s.close()
        out("%s %s, type %s -> %s, frame held 400 ms after validation" %
            (kind, "without ports" if first else "over veth", t_old,
             typ(name)),
            "%s; the tun port (ARPHRD_ETHER by TUNSETLINK) added at %.2fs "
            "in %.0f ms; on e0: %s; on tunT: %s [sent after the add, read "
            "from tunT: %s]" % (r, t1, dt * 1000, tally(got_e), tally(got_t),
                              tally(ctl)))
        cap_e.close()
    finally:
        sh("ip link del %s" % name)
        unports(fd)


def held_tlb():
    """balance-tlb picks a slave for a new flow by walking the bond's
    lower devices (tlb_get_least_loaded_slave()), the list af_packet
    walks, so a slave can transmit from the moment it is linked.  tun has
    no ndo_set_mac_address, which tlb needs: the slave is a macvlan on
    the tun device, which takes hard_header_len 0 from it and so builds
    no Ethernet header either.  The tun device is given the higher speed,
    which makes its macvlan the least loaded slave."""
    fd = ports_same()
    try:
        sh("ip link set tunT up; ethtool -s tunT speed 40000 duplex full",
           check=True)
        sh("ip link add mv0 link tunT type macvlan mode bridge", check=True)
        sh("ip link add b0 type bond mode balance-tlb miimon 0", check=True)
        sh("ip link set e0 down; ip link set e0 master b0", check=True)
        sh("ip link set b0 up", check=True)
        time.sleep(1)
        sh("ip link set mv0 down", check=True)
        time.sleep(0.2)
        hhl = sh("ip -d link show mv0 | head -1")[1]
        p = Parked()
        t0 = time.time()
        p.go(f_eth(b"SAMETLB!"), ("b0", 0), MARK_DELAY)
        time.sleep(0.1)
        t1 = time.time() - t0
        t = time.time()
        rc, msg = sh("ip link set mv0 master b0")
        dt = time.time() - t
        r = p.join()
        got = fd_all(fd, b"SAMETLB!")
        s = pkt_sock("b0")
        s.send(f_eth(b"SAMECT2!"))
        ctl = fd_all(fd, b"SAMECT2!")
        s.close()
        out("bond balance-tlb over veth, a macvlan on the tun device added "
            "as a slave, frame held 400 ms after validation",
            "%s; the slave added at %.2fs in %.0f ms%s; on tunT: %s [sent "
            "after the add, read from tunT: %s]" %
            (r, t1, dt * 1000, " (%s)" % msg if rc else "", tally(got),
             tally(ctl)))
    finally:
        sh("ip link del b0; ip link del mv0")
        unports(fd)


def held_tlb_bypass():
    """As held_tlb(), for a sender with PACKET_QDISC_BYPASS, which hands
    the frame to the bond's ndo_start_xmit without its qdisc.  Sender A
    is held when the add starts, so the add waits before it links; sender
    B validates during that wait, before the link, and transmits after
    it."""
    fd = ports_same()
    try:
        sh("ip link set tunT up; ethtool -s tunT speed 40000 duplex full",
           check=True)
        sh("ip link add mv0 link tunT type macvlan mode bridge", check=True)
        sh("ip link add b0 type bond mode balance-tlb miimon 0", check=True)
        sh("ip link set e0 down; ip link set e0 master b0", check=True)
        sh("ip link set b0 up", check=True)
        time.sleep(1)
        sh("ip link set mv0 down", check=True)
        time.sleep(0.2)
        cap_e = CapAux("e0")
        a, b = Parked(), Parked()
        b.s.setsockopt(SOL_PACKET, 20, 1)       # PACKET_QDISC_BYPASS
        res = {}

        def add():
            t = time.time()
            res["rc"], res["msg"] = sh("ip link set mv0 master b0")
            res["dt"] = time.time() - t

        t0 = time.time()
        a.go(f_eth(b"SAMEBYA!"), ("b0", 0), MARK_DELAY)
        time.sleep(0.1)
        th = threading.Thread(target=add)
        th.start()
        time.sleep(0.15)
        tb = time.time() - t0
        b.go(f_eth(b"SAMEBYB!"), ("b0", 0), MARK_DELAY)
        th.join()
        ra, rb = a.join(), b.join()
        # one pass over each: fd_all() and CapAux.all() drop what they
        # do not look for
        got_b = fd_all(fd, b"SAMEBY")
        e_b = cap_e.all(b"SAMEBY", 0.1)
        cap_e.close()
        out("bond balance-tlb over veth, a macvlan on the tun device added "
            "as a slave while sender A is held; sender B (PACKET_QDISC_BYPASS)"
            " validates %.2fs in, during the add" % tb,
            "A %s, B %s; the add took %.0f ms%s; of the two, on tunT: %s; on "
            "e0: %s" %
            (ra, rb, res["dt"] * 1000,
             " (%s)" % res["msg"] if res["rc"] else "", tally(got_b),
             tally(e_b)))
    finally:
        sh("ip link del b0; ip link del mv0")
        unports(fd)


def qdisc_stacked():
    """A team over a bond.  The team's qdisc holds a frame that af_packet
    validated when the bond had no slave without an Ethernet header; the
    tun slave is added to the bond below."""
    fd = ports_same()
    try:
        master("bond", "b0", False)
        team_new("t0")
        team_port("t0", "b0")
        sh("ip link set t0 up", check=True)
        time.sleep(0.5)
        sh("tc qdisc add dev t0 root plug limit 1000000", check=True)
        s = pkt_sock("t0")
        s.send(f_eth(b"SAMESTK!"))
        q = "tc -s qdisc show dev t0 | grep -o 'backlog [0-9]*b [0-9]*p'"
        before = sh(q)[1]
        dt = add_tun("bond", "b0")
        after = sh(q)[1]
        sh("tc qdisc change dev t0 root plug release_indefinite")
        got = fd_all(fd, b"SAMESTK!")
        out("team over bond over veth, plug qdisc on the team, a tun slave "
            "of the same type added to the bond",
            "held on the team before the add: %s, after: %s (%.0f ms); on "
            "tunT after release: %s" % (before, after, dt * 1000, tally(got)))
        s.close()
    finally:
        sh("ip link del t0; ip link del b0")
        unports(fd)


def dequeued():
    """A frame that leaves the team's qdisc after the add has waited for
    senders and before it resets the qdisc.  Needs dbg-delay2.diff: the
    add sleeps 300 ms between the two for a team named tdly*, and a frame
    with mark 0xdead0002 takes 600 ms from the qdisc to the port.  netem
    lets the frame go by a timer, which needs no RTNL."""
    name = "tdly0"
    fd = ports_same()
    try:
        team_new(name)
        team_port(name, "e0")
        sh("ip link set %s up" % name, check=True)
        time.sleep(1)
        sh("ip link set tunT down", check=True)
        time.sleep(0.2)
        sh("tc qdisc add dev %s root netem delay 250ms" % name, check=True)
        cap_e = CapAux("e0")
        s = pkt_sock(name)
        s.setsockopt(socket.SOL_SOCKET, SO_MARK, struct.pack("I", 0xdead0002))
        s.send(f_eth(b"SAMEDEQ!"))
        time.sleep(0.1)
        dt = add_tun("team", name)
        time.sleep(0.6)
        got_t = fd_all(fd, b"SAMEDEQ!", 0.1)
        got_e = cap_e.all(b"SAMEDEQ!", 0.1)
        out("team over veth, netem holds a frame 250 ms; a tun port of the "
            "same type is added 100 ms in, and the frame leaves the qdisc "
            "while the add is between its wait and its reset",
            "the add took %.0f ms; on e0: %s; on tunT: %s" %
            (dt * 1000, tally(got_e), tally(got_t)))
        cap_e.close()
        s.close()
    finally:
        sh("ip link del %s" % name)
        unports(fd)


def qdisc(kind):
    name = "t0" if kind == "team" else "b0"
    fd = ports_same()
    try:
        master(kind, name, False)
        sh("tc qdisc add dev %s root plug limit 1000000" % name, check=True)
        s = pkt_sock(name)
        s.send(f_eth(b"SAMEQD!!"))
        q = "tc -s qdisc show dev %s | grep -o 'backlog [0-9]*b [0-9]*p'" % name
        before = sh(q)[1]
        dt = add_tun(kind, name)
        after = sh(q)[1]
        sh("tc qdisc change dev %s root plug release_indefinite" % name)
        got = fd_all(fd, b"SAMEQD!!")
        out("%s over veth, plug qdisc, a tun port of the same type added" %
            kind,
            "type %s; held before the add: %s, after: %s (%.0f ms); on tunT "
            "after release: %s" % (typ(name), before, after, dt * 1000,
                                   tally(got)))
        s.close()
    finally:
        sh("ip link del %s" % name)
        unports(fd)


def natural_same(kind, secs):
    name = "n0"
    fd = ports_same()
    master(kind, name, False)
    stop = threading.Event()
    cnt = {}

    def blast():
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
        s.setsockopt(SOL_PACKET, PACKET_VNET_HDR, 1)
        f = f_eth(b"NATSAME!")
        while not stop.is_set():
            try:
                s.sendto(f, (name, 0))
                k = "sent"
            except OSError as e:
                k = errno.errorcode[e.errno]
            cnt[k] = cnt.get(k, 0) + 1

    ths = [threading.Thread(target=blast) for _ in range(2)]
    for t in ths:
        t.start()
    res, n, seen, t0 = {}, 0, 0, time.time()
    while time.time() - t0 < secs:
        add_tun(kind, name)
        time.sleep(0.02)
        sh("ip link set tunT nomaster; ip link set tunT down")
        n += 1
        while True:
            r = fd_read(fd, 0)
            if r is None:
                break
            seen += 1
            if r[0] & F_NEEDS_CSUM and b"NATSAME!" in r[5]:
                k = "PARTIAL csum_start=%d" % r[3]
                res[k] = res.get(k, 0) + 1
    stop.set()
    for t in ths:
        t.join()
    out("%s over veth, a tun port of the same type added and removed %d "
        "times in %ds, nothing injected" % (kind, n, secs),
        "sends %s; %d frames read from tunT, still partial: %s" %
        (cnt, seen, res or "none"))
    sh("ip link del %s" % name)
    unports(fd)


def qdisc_nested(outer, inner):
    """2026-12-22, Sashiko on v14 6-1/7-1/8-2: a bond or team @inner that
    already holds the IFF_TUN port (ARPHRD_ETHER by TUNSETLINK) is added
    to an up bond or team @outer, whose plug qdisc holds a frame that
    af_packet validated as Ethernet.  @inner itself has Ethernet
    header_ops, so only a walk of its lower devices sees the tun port."""
    on = "t0" if outer == "team" else "b0"
    inn = "t1" if inner == "team" else "b1"
    fd = ports_same()
    try:
        master(outer, on, False)
        if inner == "team":
            team_new(inn)
        else:
            sh("ip link add %s type bond mode active-backup fail_over_mac "
               "active miimon 0" % inn, check=True)
        sh("ip link set tunT master %s" % inn, check=True)
        if inner == "team":
            sh("teamnl %s setoption activeport %s" % (
                inn, open("/sys/class/net/tunT/ifindex").read().strip()),
               check=True)
        sh("ip link set tunT up; ip link set %s down" % inn, check=True)
        sh("tc qdisc add dev %s root plug limit 1000000" % on, check=True)
        s = pkt_sock(on)
        s.send(f_eth(b"SAMENST!"))
        q = "tc -s qdisc show dev %s | grep -o 'backlog [0-9]*b [0-9]*p'" % on
        before = sh(q)[1]
        t = time.time()
        sh("ip link set %s master %s" % (inn, on), check=True)
        sh("ip link set %s up" % inn)
        if outer == "team":
            sh("teamnl %s setoption activeport %s" % (
                on, open("/sys/class/net/%s/ifindex" % inn).read().strip()),
               check=True)
        else:
            sh("ip link set %s type bond active_slave %s" % (on, inn),
               check=True)
        dt = time.time() - t
        after = sh(q)[1]
        sh("tc qdisc change dev %s root plug release_indefinite" % on)
        got = fd_all(fd, b"SAMENST!")
        out("%s over veth, plug qdisc; a %s holding a same-type tun port "
            "added to it and made active" % (outer, inner),
            "held before the add: %s, after: %s (%.0f ms); on tunT after "
            "release: %s" % (before, after, dt * 1000, tally(got)))
        s.close()
    finally:
        sh("ip link del %s; ip link del %s" % (on, inn))
        unports(fd)


def main():
    print(os.uname().release, flush=True)
    base_setup()
    which = os.environ.get("ONLY", "").split()
    secs = int(os.environ.get("SECS", "15"))
    tests = [("same-team-dly", lambda: held("team", False)),
             ("same-team-first-dly", lambda: held("team", True)),
             ("same-bond-dly", lambda: held("bond", False)),
             ("same-bond-first-dly", lambda: held("bond", True)),
             ("same-bond-tlb-dly", held_tlb),
             ("same-bond-tlb-bypass-dly", held_tlb_bypass),
             ("same-stack-qdisc", qdisc_stacked),
             ("same-team-dequeued-dly", dequeued),
             ("same-team-qdisc", lambda: qdisc("team")),
             ("same-bond-qdisc", lambda: qdisc("bond")),
             ("nest-team-team-qdisc", lambda: qdisc_nested("team", "team")),
             ("nest-team-bond-qdisc", lambda: qdisc_nested("team", "bond")),
             ("nest-bond-team-qdisc", lambda: qdisc_nested("bond", "team")),
             ("nest-bond-bond-qdisc", lambda: qdisc_nested("bond", "bond")),
             ("nat-team-same", lambda: natural_same("team", secs)),
             ("nat-bond-same", lambda: natural_same("bond", secs))]
    for name, fn in tests:
        if which and name not in which:
            continue
        try:
            fn()
        except Exception as e:
            out(name, "TEST ERROR: %r" % e)
            import gc
            gc.collect()
            sh("ip link del t0; ip link del b0; ip link del n0; ip link del tdly0; ip link del "
               "mv0; ip link del e0; ip link del tunT")
            sh("tc qdisc change dev hold0 root plug block")
    print("kernel BUG/WARNING lines:", dmesg_bad(), flush=True)


if __name__ == "__main__":
    sys.exit(main())
