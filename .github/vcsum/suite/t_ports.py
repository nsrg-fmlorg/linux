#!/usr/bin/env python3
# 2026-12-30.  Send rate of a packet socket with PACKET_VNET_HDR on a
# bridge with many ports, with and without NEEDS_CSUM.  Nothing is
# judged; the lines are measurements.  One port is the reference:
# runners differ, the ratio does not.
from shapes import *
from entries import *
import t_rest as T

N = [650000]


def nid():
    N[0] += 1
    return N[0], b"P%07d" % N[0]


def rate(nports, secs):
    sh("ip link add br0 type bridge; ip link set br0 type bridge "
       "ageing_time 0", check=True)
    with open("/run/ports.batch", "w") as f:
        for i in range(nports):
            f.write("link add d%d type dummy\n" % i)
            f.write("link set d%d master br0 up\n" % i)
    sh("ip -batch /run/ports.batch", check=True, timeout=600)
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
    with open("/run/ports.batch", "w") as f:
        for i in range(nports):
            f.write("link del d%d\n" % i)
    sh("ip -batch /run/ports.batch", timeout=600)
    return "; ".join(out)


def main():
    res = Results("ports")
    print("# kernel", os.uname().release, flush=True)
    for nports in (1, 1000, 1):
        res.line(True, "ports/rate/%d ports" % nports, "packet socket on a "
                 "bridge with %d ports, the destination a static entry, "
                 "frames per second, two rounds" % nports, "measured",
                 rate(nports, 3))
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
