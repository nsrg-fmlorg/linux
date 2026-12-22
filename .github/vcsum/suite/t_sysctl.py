#!/usr/bin/env python3
# 2026-12-11.  net.core.virtio_net_hdr_validate (0 off, 1 on, 2 only while
# something that can look at packets is attached), the hooks, and the
# rx_csum_sw counter.
#
# Three frames tell the modes apart, written into a tap:
#   honest       eth/ip4/tcp, true csum_start      KEEP in every mode
#   mismatch     the same, csum_start 4 late       FILL when validating,
#                                                  KEEP when not
#   mismatch gso the same with TSO                 DROP when validating,
#                                                  KEEP when not
import array, threading
from shapes import *
from entries import *

P = "/proc/sys/net/core/virtio_net_hdr_validate"
N = [300000]
HERE = os.path.dirname(os.path.abspath(__file__))


def nid():
    N[0] += 1
    return N[0]


def setv(v, ns=None):
    rc, m = sh("%ssysctl -qw net.core.virtio_net_hdr_validate=%s" % (
        "ip netns exec %s " % ns if ns else "", v))
    return rc == 0


def three(res, ent, pre, validating, what):
    for nm, big, d in (("honest", False, 0), ("mismatch", False, 4),
                       ("mismatch-gso", True, 4), ("honest-gso", True, 0)):
        n = nid()
        tag = b"T%07d" % n
        p = eth(ippkt(False, 6, tag=tag, paylen=3000 if big else 64))
        if d == 0:
            exp = {"KEEP"}
        elif validating:
            exp = {"DROP"} if big else {"FILL"}
        else:
            exp = {"KEEP"}
        judge(res, ent, "%s/%s" % (pre, nm), "%s; %s" % (what, nm), p,
              p.data, F_NEEDS_CSUM, GSO_TCPV4 if big else 0,
              1000 if big else 0, p.th + d, 16, exp, False, is_gso=big,
              tag=tag)


def tunnel_pair(res, ent, pre, validating, what):
    """The tunnel header path has its own check of the knob."""
    for big in (False, True):
        n = nid()
        tag = b"T%07d" % n
        p = eth(udp_encap(ippkt(False, 6, tag=tag, paylen=3000 if big else
                                64), VXLAN, 4789, csum=False))
        exp = ({"DROP"} if big else {"FILL"}) if validating else {"KEEP"}
        judge(res, ent, "%s/tunnel-mismatch%s" % (pre, "-gso" if big else ""),
              "%s; vxlan, tunnel gso type, csum_start 4 late%s" % (
                  what, ", gso" if big else ""), p, p.data, F_NEEDS_CSUM,
              GSO_TCPV4 | GSO_TNL4, 1000 if big else 1400, p.th + 4, 16, exp,
              False, outer_th=p.outer_th, inner_nh=p.inner_nh, is_gso=big,
              tag=tag)


def modes(res):
    try:
        cur = open(P).read().strip()
    except OSError:
        res.line(False, "sysctl/exists", P, "present, 1", "absent")
        return False
    res.line(cur == "1", "sysctl/default", "default value", "1", cur)
    e = TunTap("tapY", vsz=24)
    time.sleep(0.3)
    three(res, e, "sysctl/1", True, "validate=1")
    tunnel_pair(res, e, "sysctl/1", True, "validate=1")
    ok = setv(0)
    res.line(ok, "sysctl/write-0", "writing 0", "accepted",
             "accepted" if ok else "refused")
    three(res, e, "sysctl/0", False, "validate=0")
    tunnel_pair(res, e, "sysctl/0", False, "validate=0")
    setv(1)
    three(res, e, "sysctl/back-to-1", True, "validate back to 1")
    for bad in ("3", "-1", "256"):
        ok = setv(bad)
        cur = open(P).read().strip()
        res.line(not ok and cur == "1", "sysctl/write-" + bad,
                 "writing %s" % bad, "refused, value stays 1",
                 "%s, value %s" % ("accepted" if ok else "refused", cur))
    setv(1)
    # per network namespace
    sh("ip netns add nsA; ip netns add nsB")
    setv(0, "nsA")
    three(res, e, "sysctl/netns/init-while-nsA-0", True,
          "init netns at 1 while another netns is at 0")
    eA = TunTap("tapA", vsz=24)
    sh("ip link set tapA netns nsA; ip -n nsA link set tapA mtu 9000 up")
    eA.obs.close()
    eA.statdev = None
    # a capture socket inside the namespace
    eA.obs = cap_in_ns("nsA", "tapA")
    eA.name = "tapA in a netns with validate=0"
    three(res, eA, "sysctl/netns/nsA-0", False, "device in the netns at 0")
    setv(0, "nsB")
    sh("ip netns del nsB")
    time.sleep(0.5)
    three(res, e, "sysctl/netns/after-nsB-deleted", True,
          "init netns after a netns at 0 was deleted")
    three(res, eA, "sysctl/netns/nsA-still-0", False,
          "the other netns at 0 after that")
    setv(1, "nsA")
    three(res, eA, "sysctl/netns/nsA-back-to-1", True,
          "that netns set back to 1")
    eA.obs.close()
    os.close(eA.fd)
    sh("ip netns del nsA")
    e.close()
    return True


def cap_in_ns(ns, dev):
    """A Cap whose socket lives in @ns."""
    fd = os.open("/var/run/netns/" + ns, os.O_RDONLY)
    me = os.open("/proc/self/ns/net", os.O_RDONLY)
    os.setns(fd, os.CLONE_NEWNET)
    try:
        c = Cap(dev)
    finally:
        os.setns(me, os.CLONE_NEWNET)
        os.close(fd)
        os.close(me)
    return c


def userns(res):
    """v12 p6: root in a user namespace must not be able to get the knob
    of its network namespace written, not even through a helper with
    real privileges."""
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    pid = os.fork()
    if pid == 0:
        try:
            try:
                os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNET)
            except OSError as e:
                a.sendall(b"unshare: " + errname(e).encode())
                os._exit(0)
            try:
                fd = os.open(P, os.O_WRONLY)
                a.sendmsg([b"fd"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                     array.array("i", [fd]))])
            except OSError as e:
                a.sendall(b"open: " + errname(e).encode())
            a.recv(16)
            try:
                v = open(P).read().strip()
            except OSError as e:
                v = "read: " + errname(e)
            a.sendall(v.encode())
        finally:
            os._exit(0)
    b.settimeout(20)
    msg, anc, _, _ = b.recvmsg(256, socket.CMSG_LEN(4))
    if not anc:
        how = msg.decode()
    else:
        fd = array.array("i", anc[0][2])[0]
        try:
            os.write(fd, b"0\n")
            how = "opened; init root wrote 0 through the fd"
        except OSError as e:
            how = "opened; write through the fd: " + errname(e)
    if msg.startswith(b"unshare: "):
        os.waitpid(pid, 0)
        res.skipped("v12-p6/userns-deputy", "userns root and the knob",
                    msg.decode())
        return
    b.sendall(b"go")
    val = b.recv(64).decode()
    os.waitpid(pid, 0)
    res.line(val == "1", "v12-p6/userns-deputy",
             "userns root opens the knob for writing and hands the fd to "
             "init root, which writes 0: value in that netns afterwards",
             "1", "%s (%s)" % (val, how))
    cur = open(P).read().strip()
    res.line(cur == "1", "v12-p6/userns-deputy/init", "init netns value "
             "afterwards", "1", cur)


def hooks(res):
    """With validate=1 a hook changes nothing.  With validate=2 the
    validation follows the hooks."""
    have2 = setv(2)
    setv(1)
    rc, m = sh("clang -O2 -target bpf -I/usr/include/aarch64-linux-gnu "
               "-I/usr/include/x86_64-linux-gnu -c %s/xdp.c -o /run/xdp.o"
               % HERE)
    have_bpf = rc == 0
    sh("ip link add hd0 type dummy; ip link set hd0 up; ip netns add nsH")
    hk = [
        ("nft inet forward chain",
         "nft 'add table inet vt; add chain inet vt c { type filter hook "
         "forward priority 0; }'", "nft delete table inet vt", True),
        ("nft netdev ingress chain on the tap",
         "nft 'add table netdev vt; add chain netdev vt c { type filter "
         "hook ingress device tapY priority 0; }'",
         "nft delete table netdev vt", True),
        ("nft netdev egress chain on another device",
         "nft 'add table netdev vt; add chain netdev vt c { type filter "
         "hook egress device hd0 priority 0; }'",
         "nft delete table netdev vt", True),
        ("nft chain in another netns",
         "ip netns exec nsH nft 'add table inet vt; add chain inet vt c { "
         "type filter hook input priority 0; }'",
         "ip netns exec nsH nft delete table inet vt", True),
        ("clsact qdisc on the tap", "tc qdisc add dev tapY clsact",
         "tc qdisc del dev tapY clsact", True),
        ("clsact qdisc on another device", "tc qdisc add dev hd0 clsact",
         "tc qdisc del dev hd0 clsact", True),
        ("tc filter on a prio qdisc of another device",
         "tc qdisc add dev hd0 root handle 1: prio && tc filter add dev hd0 "
         "parent 1: matchall action ok", "tc qdisc del dev hd0 root", True),
    ]
    if have_bpf:
        hk += [
            ("generic XDP on another device",
             "ip link set hd0 xdpgeneric obj /run/xdp.o sec xdp",
             "ip link set hd0 xdpgeneric off", True),
            ("XDP on the tap (tun's own hook)",
             "ip link set tapY xdpdrv obj /run/xdp.o sec xdp",
             "ip link set tapY xdpdrv off", None),
            ("tc bpf on clsact of the tap",
             "tc qdisc add dev tapY clsact && tc filter add dev tapY "
             "ingress bpf da obj /run/xdp.o sec tc",
             "tc qdisc del dev tapY clsact", True),
        ]
    else:
        res.skipped("hooks/bpf", "XDP and tc bpf hooks", "clang could not "
                    "build xdp.c: " + m[-80:])
    for mode in (1, 2):
        if mode == 2 and not have2:
            res.skipped("hooks/validate-2", "validate=2",
                        "this kernel refuses the value 2")
            break
        e = TunTap("tapY", vsz=24)
        time.sleep(0.3)
        setv(mode)
        pre = "hooks/validate-%d" % mode
        rc, rules = sh("nft list ruleset")
        clean = not rules.strip()
        if mode == 2 and not clean:
            res.skipped(pre + "/none", "nothing attached",
                        "the host has nft rules")
        else:
            three(res, e, pre + "/none", mode == 1,
                  "validate=%d, nothing attached" % mode)
            tunnel_pair(res, e, pre + "/none", mode == 1,
                        "validate=%d, nothing attached" % mode)
        # a capture socket alone does not count as an observer (it only
        # looks); e.obs is one already.
        for nm, on, off, counts in hk:
            rc, m = sh(on)
            if rc:
                res.skipped("%s/%s" % (pre, nm), nm, m[-100:])
                sh(off)
                continue
            val = True if mode == 1 else counts
            if val is None:
                # tun's own XDP hook has no key: not seen by validate=2
                val = False
            three(res, e, "%s/%s" % (pre, nm), val,
                  "validate=%d, %s" % (mode, nm))
            sh(off)
            if mode == 2:
                three(res, e, "%s/%s/removed" % (pre, nm), False,
                      "validate=2, %s removed again" % nm)
        setv(1)
        e.close()
    sh("ip link del hd0; ip netns del nsH")


def counter(res):
    """rx_csum_sw: exact under concurrent writers on a multi-queue tap,
    never going back while it is read."""
    name = "tapQ"
    fl = IFF_TAP | IFF_NO_PI | IFF_VNET_HDR | IFF_MULTI_QUEUE
    fds = [tun_open(name, fl, 10) for _ in range(4)]
    sh("ip link set %s up" % name)
    if ethtool_stat(name) is None:
        res.line(False, "stat/present", "ethtool -S lists rx_csum_sw",
                 "listed", "not listed")
        for fd in fds:
            os.close(fd)
        return
    res.line(True, "stat/present", "ethtool -S lists rx_csum_sw", "listed",
             "listed")
    per = 5000
    p = eth(ippkt(False, 6))
    bad = vh(F_NEEDS_CSUM, 0, 0, p.th + 4, 16) + p.data
    good = vh(F_NEEDS_CSUM, 0, 0, p.th, 16) + p.data
    drop = vh(F_NEEDS_CSUM, GSO_TCPV4, 10, p.th + 4, 16) + p.data
    stop = []
    back = [0]

    def writer(fd):
        for i in range(per):
            os.write(fd, bad)
            os.write(fd, good)
            try:
                os.write(fd, drop)
            except OSError:
                pass

    def reader():
        last = 0
        while not stop:
            v = ethtool_stat(name)
            if v < last:
                back[0] += 1
            last = v

    before = ethtool_stat(name)
    ts = [threading.Thread(target=writer, args=(fd,)) for fd in fds]
    r = threading.Thread(target=reader)
    r.start()
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    stop.append(1)
    r.join()
    got = ethtool_stat(name) - before
    res.line(got == 4 * per, "stat/exact",
             "4 queues, each %d mismatched + %d honest + %d dropped frames"
             % (per, per, per), "rx_csum_sw +%d" % (4 * per),
             "rx_csum_sw +%d" % got)
    res.line(back[0] == 0, "stat/monotonic",
             "the counter read while the writers run", "never goes back",
             "went back %d times" % back[0])
    for fd in fds:
        os.close(fd)


def netns_stress(res):
    """v11 p6: the knob is read through the device's netns while the
    device can change netns or go away.  With the static key on."""
    sh("ip netns add nsK; ip netns exec nsK sysctl -qw "
       "net.core.virtio_net_hdr_validate=0")
    p = eth(ippkt(False, 6))
    bad = vh(F_NEEDS_CSUM, 0, 0, p.th + 4, 16) + p.data
    stop = []
    wrote = [0]

    def writer(fd):
        while not stop:
            try:
                os.write(fd, bad)
                wrote[0] += 1
            except OSError:
                time.sleep(0.0005)

    rounds = int(os.environ.get("STRESS_ROUNDS", "150"))
    for i in range(rounds):
        fd = tun_open("tapK", IFF_TAP | IFF_NO_PI | IFF_VNET_HDR, 10)
        sh("ip link set tapK up")
        stop.clear()
        t = threading.Thread(target=writer, args=(fd,))
        t.start()
        sh("ip netns add nsM; ip netns exec nsM sysctl -qw "
           "net.core.virtio_net_hdr_validate=0; ip link set tapK netns nsM; "
           "ip -n nsM link set tapK up")
        time.sleep(0.01)
        sh("ip netns del nsM")
        time.sleep(0.01)
        stop.append(1)
        t.join()
        os.close(fd)
    sh("ip netns del nsK")
    time.sleep(1)
    w = dmesg_bad()
    res.line(w == 0, "v11-p6/netns-stress",
             "%d rounds: a tap moved into a netns with validate=0 and that "
             "netns deleted while mismatched frames are written (%d "
             "written)" % (rounds, wrote[0]), "no kernel warning",
             "%d warning lines" % w)


def main():
    res = Results("sysctl")
    print("# kernel", os.uname().release, flush=True)
    sh("sysctl -qw net.ipv6.conf.all.disable_ipv6=1 "
       "net.ipv6.conf.default.disable_ipv6=1")
    counter(res)
    if modes(res):
        userns(res)
        hooks(res)
        netns_stress(res)
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
