#!/usr/bin/env python3
# 2026-12-29.  For a kernel built with CONFIG_KCSAN: two queues of one tun
# device receive frames of one flow at the same time, and
# tun_flow_update() writes the flow entry's time stamp from both.
import threading
from vlib import *

IFF_MULTI_QUEUE = 0x0100
SECS = 40


def reports():
    rc, o = sh("dmesg | grep 'BUG: KCSAN'")
    return [l for l in o.splitlines() if "tun_flow" in l]


def main():
    res = Results("kcold")
    print("# kernel", os.uname().release, flush=True)
    sh("mount -t debugfs none /sys/kernel/debug 2>/dev/null")
    if not os.path.exists("/sys/kernel/debug/kcsan"):
        res.skipped("all", "KCSAN", "this kernel has no CONFIG_KCSAN")
        return res.done()
    fds = []
    for i in range(2):
        fd = os.open("/dev/net/tun", os.O_RDWR)
        fcntl.ioctl(fd, TUNSETIFF, struct.pack(
            "16sH", b"tq", IFF_TUN | IFF_NO_PI | IFF_MULTI_QUEUE))
        fds.append(fd)
    sh("ip link set tq up", check=True)
    pkt = ippkt(False, 17, paylen=32).data
    end = time.time() + SECS
    sent = [0, 0]

    def writer(i):
        while time.time() < end:
            try:
                os.write(fds[i], pkt)
                sent[i] += 1
            except OSError:
                pass

    ts = [threading.Thread(target=writer, args=(i,)) for i in range(2)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    r = reports()
    res.line(min(sent) > 1000, "kcold/tun-flow/ran", "two queues, one flow, "
             "%d s" % SECS, "frames on both", "%d and %d frames" %
             tuple(sent))
    res.line(not r, "kcold/tun-flow/race", "KCSAN reports that name "
             "tun_flow_*", "0", "%d: %s" % (len(r), "; ".join(
                 sorted(set(re.sub(r"^\[[^\]]*\]\s*|\+0x\S+", "", l)
                            for l in r)))[:200]) if r else "0")
    for fd in fds:
        os.close(fd)
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
