#!/usr/bin/env python3
# 2026-12-29.  Frames that a packet socket had validated as Ethernet and
# that are not with a sender or in a qdisc when a port that starts at L3
# becomes what the master transmits through: below an ipvlan, in the work
# ipvlan leaves multicast frames to, and in NFQUEUE.
from t_rest import *

MCAST = b"\x01\x00\x5e\x00\x00\x01"
BCAST = b"\xff" * 6


def partial_for(fd, tag, wait):
    """partial_on() that ends at its time.  With senders that do not stop,
    the tun stays readable, and on a slow kernel partial_on() never
    returned."""
    got = []
    end = time.time() + wait
    while True:
        left = end - time.time()
        if left <= 0 or not select.select([fd], [], [], left)[0]:
            return got
        b = os.read(fd, 70000)
        if tag in b:
            got.append("PARTIAL" if b[0] & F_NEEDS_CSUM else "complete")


def ipvlan_stacked(res):
    """An ipvlan over a team whose only port is an L3 tun."""
    for mode in ("l2", "l3"):
        fd = l3tun("tunT")
        team("t0")
        port("t0", "tunT")
        active("t0", "tunT")
        sh("ip link set t0 up", check=True)
        sh("ip link add link t0 name iv0 type ipvlan mode %s; "
           "ip link set iv0 up" % mode, check=True)
        time.sleep(0.5)
        s = psock("iv0")
        n, tag = nid()
        p, d = frame(tag)
        err = ssend(s, d)
        got = partial_on(fd, tag, 0.5)
        s.close()
        res.line("PARTIAL" not in got, "flush2/ipvlan/" + mode,
                 "packet socket on an ipvlan (%s) over a team whose port is "
                 "an L3 tun of type Ethernet" % mode,
                 "nothing PARTIAL on the tun",
                 "send %s, on the tun %s" % (err or "ok", got or "nothing"))
        sh("ip link del iv0; ip link del t0")
        os.close(fd)


def ipvlan_window(res, cid, mcast, secs=10, more=0):
    """Senders on an ipvlan over a team; an L3 tun joins the team, is made
    its active port and leaves, again and again.  With more, that many
    further ipvlans share the port and the frames are broadcast: the work
    copies each frame to every one of them before it sends it on, so the
    frames wait in it for long."""
    sh("ip link add e0 type veth peer name e1; ip link set e1 up")
    team("t0")
    port("t0", "e0")
    sh("ip link set t0 up", check=True)
    sh("ip link add link t0 name iv0 type ipvlan mode l2; ip link set iv0 up",
       check=True)
    for i in range(more):
        sh("ip link add link t0 name ivm%d type ipvlan mode l2; "
           "ip link set ivm%d up" % (i, i), check=True)
    fd = l3tun("tunT")
    tag = b"IVWIN%03d" % (more + (1 if mcast else 0))
    stop = threading.Event()
    sent = [0]

    def blast():
        s = psock("iv0")
        p, d = frame(tag)
        if mcast:
            d = d[:10] + (BCAST if more else MCAST) + d[16:]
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
        port("t0", "tunT")
        active("t0", "tunT")
        bad += partial_for(fd, tag, 0.01).count("PARTIAL")
        active("t0", "e0")
        sh("ip link set tunT nomaster")
        rounds += 1
        bad += partial_for(fd, tag, 0.01).count("PARTIAL")
    stop.set()
    for t in th:
        t.join()
    bad += partial_for(fd, tag, 0.3).count("PARTIAL")
    os.close(fd)
    sh("ip link del iv0; ip link del t0; ip link del e0")
    res.line(bad == 0, "flush2/ipvlan/" + cid,
             "an L3 tun made the active port of a team below an ipvlan and "
             "released, %d times in %d s, two senders of %s frames on the "
             "ipvlan" % (rounds, secs, "broadcast (%d more ipvlans)" % more
                         if more else "multicast" if mcast else "unicast"),
             "nothing PARTIAL on the tun",
             "%d PARTIAL, %d sent" % (bad, sent[0]))


def nfqueue(res):
    """t_rest's 6-3, which must hold now."""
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
        res.skipped("flush2/nfqueue", "nfqueue", o[-100:])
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
        # A frame sent now is queued and accepted as before.
        n2, tag2 = nid()
        p2, d2 = frame(tag2)
        err2 = ssend(s, d2)
        ids2 = q.ids(2.0)
        for i in ids2:
            q.accept(i)
        got2 = partial_on(fd, tag2, 1.0)
        q.close()
        s.close()
        res.line(bool(ids) and "PARTIAL" not in got, "flush2/nfqueue/held",
                 "frame queued in the bridge output hook while a same-type "
                 "L3 tun joins the team below and becomes active, then "
                 "accepted", "queued, and nothing PARTIAL on the tun",
                 "send %s, queued %d, on the tun %s" %
                 (err or "ok", len(ids), got or "nothing"))
        res.line(bool(ids2) and got2 == ["complete"], "flush2/nfqueue/after",
                 "a frame sent after that, queued and accepted",
                 "queued, and complete on the tun",
                 "send %s, queued %d, on the tun %s" %
                 (err2 or "ok", len(ids2), got2 or "nothing"))
    sh("nft flush ruleset")
    os.close(fd)
    sh("ip link del br0; ip link del t0; ip link del e0")


def main():
    res = Results("flush2")
    print("# kernel", os.uname().release, flush=True)
    sh("sysctl -qw net.ipv6.conf.all.disable_ipv6=1 "
       "net.ipv6.conf.default.disable_ipv6=1")
    for f in (ipvlan_stacked,
              lambda r: ipvlan_window(r, "window-unicast", False),
              lambda r: ipvlan_window(r, "window-multicast", True),
              lambda r: ipvlan_window(r, "window-broadcast-many", True,
                                      more=64),
              nfqueue):
        try:
            f(res)
        except Exception as e:
            res.line(False, "flush2/error", "a case", "runs",
                     "%s: %s" % (type(e).__name__, str(e)[:200]))
            sh("nft flush ruleset")
            for d in ("br0", "iv0", "t0", "e0"):
                sh("ip link del %s" % d)
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
