#!/usr/bin/env python3
# 2026-12-29.  Do the changelink callbacks of ip_gre keep the lengths of
# the device?  tunnel->hlen and hard_header_len are not readable from
# outside; ip_tunnel_bind_dev() computes the MTU from both when the fwmark
# changes, so a changed device is compared with one made anew with the
# same parameters.
import re
from vlib import *

ADDR = "local 10.9.0.1 remote 10.9.0.2"
FOU = "encap fou encap-sport 5555 encap-dport 5555"


def mtu(dev):
    return int(open("/sys/class/net/%s/mtu" % dev).read())


def fresh(kind, args):
    sh("ip link add ef type %s %s" % (kind, args), check=True)
    m = mtu("ef")
    sh("ip link del ef", check=True)
    return m


def case(res, cid, desc, kind, base, make, changes, same_as):
    sh("ip link add e1 type %s %s %s" % (kind, base, make), check=True)
    m0 = mtu("e1")
    got = None
    for c in changes:
        rc, m = sh("ip link change e1 type %s %s" % (kind, c))
        if rc:
            got = m[-80:]
            break
    if got is None:
        got = str(mtu("e1"))
    sh("ip link del e1", check=True)
    want = fresh(kind, "%s %s" % (base, same_as))
    res.line(got == str(want), cid, "%s (made with MTU %d)" % (desc, m0),
             str(want), got)


def refused(res, cid, desc, es, make, bad):
    """A change that ip_tunnel_changelink() refuses, since e2 has the key
    already, leaves the version and the lengths as they were."""
    sh("ip link add e1 type erspan %s %s" % (es, make), check=True)
    sh("ip link add e2 type erspan %s seq key 2 erspan_ver 2" % ADDR,
       check=True)
    rc, m = sh("ip link change e1 type erspan %s" % bad)
    rc2, shown = sh("ip -d link show e1")
    ver = re.search(r"erspan_ver (\d)", shown)
    ver = ver.group(1) if ver else "not shown"
    want = re.search(r"erspan_ver (\d)", make).group(1)
    res.line(rc != 0 and ver == want, cid + "-version",
             "%s: the version the device reports" % desc,
             "refused, version %s" % want,
             "%s, version %s" % ("refused" if rc else "taken", ver))
    rc, m = sh("ip link change e1 type erspan fwmark 7")
    got = m[-80:] if rc else str(mtu("e1"))
    sh("ip link del e1; ip link del e2", check=True)
    w = fresh("erspan", "%s %s fwmark 7" % (es, make))
    res.line(got == str(w), cid + "-mtu",
             "%s: the MTU once the fwmark is changed" % desc, str(w), got)


def main():
    res = Results("erspan")
    print("# kernel", os.uname().release, flush=True)
    for c in ("ip link add u0 type veth peer name u1",
              "ip addr add 10.9.0.1/24 dev u0", "ip link set u0 up",
              "ip link set u1 up"):
        sh(c, check=True)
    es = ADDR + " seq key 1"
    v1, v2 = "erspan_ver 1 erspan 5", "erspan_ver 2"
    for cid, desc, make, changes, same in (
            ("v1-fwmark", "version 1, fwmark changed", v1, ["fwmark 7"],
             v1 + " fwmark 7"),
            ("v2-fwmark", "version 2, fwmark changed", v2, ["fwmark 7"],
             v2 + " fwmark 7"),
            ("v1-fwmark-encap-none", "version 1, fwmark changed, encap "
             "none given", v1, ["fwmark 7 encap none"], v1 + " fwmark 7"),
            ("v1-to-v2", "version 1 changed to 2 with the fwmark", v1,
             [v2 + " fwmark 7"], v2 + " fwmark 7"),
            ("v2-to-v1", "version 2 changed to 1 with the fwmark", v2,
             [v1 + " fwmark 7"], v1 + " fwmark 7"),
            ("v1-ttl", "version 1, TTL changed", v1, ["ttl 9"],
             v1 + " ttl 9"),
            ("v1-to-v2-plain", "version 1 changed to 2", v1, [v2], v2),
            ("v2-to-v1-plain", "version 2 changed to 1", v2, [v1], v1),
            ("v1-to-v2-then-fwmark", "version 1 changed to 2, then the "
             "fwmark", v1, [v2, "fwmark 7"], v2 + " fwmark 7")):
        case(res, cid, desc, "erspan", es, make, changes, same)
    refused(res, "refused-v1-to-v2", "version 1, a change to version 2 "
            "with the key of another tunnel", es, v1, v2 + " key 2")
    refused(res, "refused-v0-to-v1", "version 0, a change to version 1 "
            "with the key of another tunnel", ADDR + " key 1",
            "erspan_ver 0", v1 + " seq key 2")
    for kind in ("gretap", "gre"):
        for cid, desc, changes, same in (
                ("key", "a key set", ["key 1"], "key 1"),
                ("key-then-fwmark", "a key set, then the fwmark",
                 ["key 1", "fwmark 7"], "key 1 fwmark 7"),
                ("key-with-fwmark", "a key set with the fwmark",
                 ["key 1 fwmark 7"], "key 1 fwmark 7"),
                ("fou", "FOU added", [FOU], FOU),
                ("fou-then-fwmark", "FOU added, then the fwmark",
                 [FOU, "fwmark 7"], FOU + " fwmark 7"),
                ("fou-with-fwmark", "FOU added with the fwmark",
                 [FOU + " fwmark 7"], FOU + " fwmark 7"),
                ("fou-off", "FOU taken away", [FOU, "encap none"], "")):
            case(res, kind + "-" + cid, kind + ", " + desc, kind, ADDR, "",
                 changes, same)
    sh("ip link del u0")
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
