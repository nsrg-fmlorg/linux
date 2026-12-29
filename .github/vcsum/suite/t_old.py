#!/usr/bin/env python3
# 2026-12-29.  Things noted earlier as being there without the series:
# each case states what a correct kernel does.
import select
from vlib import *


def bond_jumbo(res):
    """bond_ether_setup() is ether_setup(), which sets max_mtu to 1500;
    bond_setup() raises it to ETH_MAX_MTU afterwards, bond_ether_setup()
    does not."""
    for c in ("ip link add v0 type veth peer name v1",
              "ip link set v0 mtu 9000", "ip link set v1 mtu 9000",
              "ip link add bc type bond mode active-backup",
              "ip link set v0 master bc"):
        sh(c, check=True)
    rc, m = sh("ip link set bc mtu 9000")
    res.line(not rc, "old/bond-jumbo-plain", "bond over a veth, MTU 9000",
             "set", m[-80:] if rc else "set")
    sh("ip link del bc")
    for c in ("ip link add gx type gre local 10.9.0.1",
              "ip link add bx type bond mode active-backup",
              "ip link set gx master bx"):
        sh(c, check=True)
    t = open("/sys/class/net/bx/type").read().strip()
    sh("ip link set gx nomaster", check=True)
    rc, m = sh("ip link set v0 master bx")
    if not rc:
        rc, m = sh("ip link set bx mtu 9000")
    res.line(not rc, "old/bond-jumbo-after-type", "bond that had an ipgre "
             "port (type %s), then a veth, MTU 9000" % t, "set",
             m[-80:] if rc else "set")
    sh("ip link del bx; ip link del gx; ip link del v0")


def taprio(res):
    """taprio_reset() cancels the timer that moves the gates, and only
    taprio_change() starts it."""
    for c in ("ip link add e0 numtxqueues 2 type veth peer name e1",
              "ip link set e1 up", "ip link set e0 up"):
        sh(c, check=True)
    rc, o = sh("tc qdisc replace dev e0 parent root handle 100 taprio "
               "num_tc 2 map 0 1 queues 1@0 1@1 base-time 0 "
               "sched-entry S 01 50000000 sched-entry S 02 50000000 "
               "clockid CLOCK_TAI")
    if rc:
        res.line(False, "old/taprio", "software taprio on a veth", "set",
                 o[-100:])
        sh("ip link del e0")
        return
    cap = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                        socket.htons(ETH_P_ALL))
    cap.bind(("e1", ETH_P_ALL))
    so = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)

    def both(i):
        bad = []
        for prio in (0, 1):
            so.setsockopt(socket.SOL_SOCKET, socket.SO_PRIORITY, prio)
            tag = b"TAPRIO%d%d" % (i, prio)
            so.sendto(b"\xff" * 6 + b"\x02" * 6 + b"\x08\x00" + tag +
                      bytes(40), ("e0", 0))
            end, seen = time.time() + 1.0, False
            while not seen and time.time() < end:
                if select.select([cap], [], [], end - time.time())[0]:
                    seen = tag in cap.recv(2000)
            if not seen:
                bad.append("round %d, class %d" % (i, prio))
        return bad

    time.sleep(0.5)
    bad = both(0) + both(1)
    res.line(not bad, "old/taprio-running", "software taprio (two classes, "
             "50 ms each), untouched", "a frame of each class leaves "
             "within 1 s", "; ".join(bad) or "so")
    bad = []
    for i in range(2, 6):
        sh("ip link set e0 down; ip link set e0 up")
        time.sleep(0.3)
        bad += both(i)
    res.line(not bad, "old/taprio-after-updown", "the device set down and "
             "up four times", "a frame of each class leaves within 1 s "
             "after each", "; ".join(bad) or "so")
    so.close()
    cap.close()
    sh("ip link del e0")


def main():
    res = Results("old")
    print("# kernel", os.uname().release, flush=True)
    sh("ip link add u0 type veth peer name u1; ip addr add 10.9.0.1/24 "
       "dev u0; ip link set u0 up; ip link set u1 up", check=True)
    bond_jumbo(res)
    taprio(res)
    sh("ip link del u0")
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
