#!/usr/bin/env python3
# 2026-12-29.  A survey: does a tunnel device changed with "ip link change"
# end up with the MTU of one made anew with the same parameters?  The
# header lengths are not readable from outside, the MTU follows them.
from vlib import *

A4 = "local 10.9.0.1 remote 10.9.0.2"
A6 = "local fd09::1 remote fd09::2"
FOU = "encap fou encap-sport 5555 encap-dport 5555"
GUE = "encap gue encap-sport 5555 encap-dport 5555"


def mtu(dev):
    return int(open("/sys/class/net/%s/mtu" % dev).read())


def fresh(kind, args):
    rc, m = sh("ip link add ef type %s %s" % (kind, args))
    if rc:
        return "add: " + m[-60:]
    v = str(mtu("ef"))
    sh("ip link del ef")
    return v


def case(res, cid, kind, base, changes, same_as):
    rc, m = sh("ip link add e1 type %s %s" % (kind, base))
    if rc:
        res.skipped(cid, "%s made" % kind, m[-60:])
        return
    m0 = mtu("e1")
    got = None
    for c in changes:
        rc, m = sh("ip link change e1 type %s %s" % (kind, c))
        if rc:
            got = "change: " + m[-60:]
            break
    if got is None:
        got = str(mtu("e1"))
    sh("ip link del e1")
    want = fresh(kind, same_as)
    res.line(got == want, cid, "%s: %s (made with MTU %d)" %
             (kind, "; ".join(changes), m0), want, got)


def encap(res, kind, base, mark="fwmark 7"):
    for name, e in (("fou", FOU), ("gue", GUE)):
        case(res, "%s-%s" % (kind, name), kind, base, [e], base + " " + e)
        case(res, "%s-%s-then-mark" % (kind, name), kind, base, [e, mark],
             "%s %s %s" % (base, e, mark))
        case(res, "%s-%s-with-mark" % (kind, name), kind, base,
             [e + " " + mark], "%s %s %s" % (base, e, mark))
        case(res, "%s-%s-off" % (kind, name), kind, base, [e, "encap none"],
             base)
        case(res, "%s-%s-off-then-mark" % (kind, name), kind, base,
             [e, "encap none", mark], base + " " + mark)


def keys(res, kind, base, mark="fwmark 7"):
    case(res, kind + "-key", kind, base, ["key 1"], base + " key 1")
    case(res, kind + "-key-then-mark", kind, base, ["key 1", mark],
         "%s key 1 %s" % (base, mark))
    case(res, kind + "-key-off", kind, base + " key 1", ["nokey"], base)
    case(res, kind + "-csum-seq", kind, base, ["csum seq"],
         base + " csum seq")
    case(res, kind + "-csum-seq-then-mark", kind, base, ["csum seq", mark],
         "%s csum seq %s" % (base, mark))


def main():
    res = Results("chg")
    print("# kernel", os.uname().release, flush=True)
    for c in ("ip link add u0 type veth peer name u1",
              "ip addr add 10.9.0.1/24 dev u0",
              "ip addr add fd09::1/64 dev u0 nodad",
              "ip link set u0 up", "ip link set u1 up"):
        sh(c, check=True)
    time.sleep(1)
    for kind in ("ipip", "sit"):
        encap(res, kind, A4)
    for kind in ("gre", "gretap"):
        encap(res, kind, A4)
        keys(res, kind, A4)
    encap(res, "ip6tnl", A6 + " mode ip6ip6")
    for kind in ("ip6gre", "ip6gretap"):
        encap(res, kind, A6)
        keys(res, kind, A6)
    for kind, a in (("erspan", A4), ("ip6erspan", A6)):
        b = a + " seq key 1"
        v1, v2 = b + " erspan_ver 1 erspan 5", b + " erspan_ver 2"
        case(res, kind + "-mark", kind, v1, ["fwmark 7"], v1 + " fwmark 7")
        case(res, kind + "-v1-v2", kind, v1, ["erspan_ver 2"], v2)
        case(res, kind + "-v2-v1", kind, v2, ["erspan_ver 1 erspan 5"], v1)
        case(res, kind + "-v1-v2-then-mark", kind, v1,
             ["erspan_ver 2", "fwmark 7"], v2 + " fwmark 7")
        case(res, kind + "-v1-v0", kind, v1, ["erspan_ver 0"],
             b + " erspan_ver 0")
        case(res, kind + "-v0-v1", kind, b + " erspan_ver 0",
             ["erspan_ver 1 erspan 5"], v1)
        case(res, kind + "-v0-v1-then-mark", kind, b + " erspan_ver 0",
             ["erspan_ver 1 erspan 5", "fwmark 7"], v1 + " fwmark 7")
        encap(res, kind, v1)
    sh("ip link del u0")
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
