#!/usr/bin/env python3
# 2026-12-29.  Does erspan_changelink() keep tunnel->hlen?  The length is
# not readable from outside; ip_tunnel_bind_dev() computes the MTU from it
# when the fwmark changes, so a changed device is compared with one made
# anew with the same parameters.
from vlib import *

BASE = "local 10.9.0.1 remote 10.9.0.2 seq key 1"


def mtu(dev):
    return int(open("/sys/class/net/%s/mtu" % dev).read())


def fresh(args):
    sh("ip link add ef type erspan %s %s" % (BASE, args), check=True)
    m = mtu("ef")
    sh("ip link del ef", check=True)
    return m


def case(res, cid, desc, make, change, same_as):
    sh("ip link add e1 type erspan %s %s" % (BASE, make), check=True)
    m0 = mtu("e1")
    rc, m = sh("ip link change e1 type erspan %s" % change)
    got = m[-80:] if rc else str(mtu("e1"))
    sh("ip link del e1", check=True)
    want = fresh(same_as)
    res.line(got == str(want), cid, "%s (made with MTU %d)" % (desc, m0),
             str(want), got)


def main():
    res = Results("erspan")
    print("# kernel", os.uname().release, flush=True)
    for c in ("ip link add u0 type veth peer name u1",
              "ip addr add 10.9.0.1/24 dev u0", "ip link set u0 up",
              "ip link set u1 up"):
        sh(c, check=True)
    v1, v2 = "erspan_ver 1 erspan 5", "erspan_ver 2"
    case(res, "v1-fwmark", "version 1, fwmark changed", v1, "fwmark 7",
         v1 + " fwmark 7")
    case(res, "v2-fwmark", "version 2, fwmark changed", v2, "fwmark 7",
         v2 + " fwmark 7")
    case(res, "v1-fwmark-encap-none", "version 1, fwmark changed, encap "
         "none given", v1, "fwmark 7 encap none", v1 + " fwmark 7")
    case(res, "v1-to-v2", "version 1 changed to 2 with the fwmark", v1,
         v2 + " fwmark 7", v2 + " fwmark 7")
    case(res, "v2-to-v1", "version 2 changed to 1 with the fwmark", v2,
         v1 + " fwmark 7", v1 + " fwmark 7")
    case(res, "v1-ttl", "version 1, TTL changed", v1, "ttl 9", v1 + " ttl 9")
    case(res, "v1-to-v2-plain", "version 1 changed to 2", v1, v2, v2)
    case(res, "v2-to-v1-plain", "version 2 changed to 1", v2, v1, v1)
    sh("ip link del u0")
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
