#!/usr/bin/env python3
# 2026-12-11.  Sashiko v13, patch 1: tun's rx_csum_sw is bumped with
# this_cpu_inc() on the receive path and read with a plain load by
# ethtool -S.  On a KCSAN kernel: writers on every CPU feed a multi-queue
# tap frames whose checksum has to be completed, a reader takes the
# statistic in a loop, and the KCSAN reports are collected from dmesg.
# Also checks that the value read never goes backwards and ends at the
# number of frames written.
import ctypes, multiprocessing
from lib13 import *

IFF_MULTI_QUEUE = 0x0100
SIOCETHTOOL, ETHTOOL_GSTATS = 0x8946, 0x1d
SECS = int(os.environ.get("SECS", "30"))


def gstats(sock, dev):
    buf = ctypes.create_string_buffer(struct.pack("II", ETHTOOL_GSTATS, 1) +
                                      bytes(8))
    ifr = struct.pack("16sP", dev.encode(), ctypes.addressof(buf))
    fcntl.ioctl(sock, SIOCETHTOOL, ifr)
    return struct.unpack("Q", buf.raw[8:16])[0]


def writer(i, q):
    os.sched_setaffinity(0, {i % os.cpu_count()})
    fd = tun("tap0", IFF_TAP | IFF_NO_PI | IFF_VNET_HDR | IFF_MULTI_QUEUE)
    # IPv4 protocol 99 with NEEDS_CSUM: not TCP or UDP, so the checksum is
    # completed in software and the counter goes up.
    fr = vhdr(F_NEEDS_CSUM, 0, 0, 34) + eth(ip4(I4S, I4D, 99, bytes(64)))
    n, end = 0, time.time() + SECS
    while time.time() < end:
        for _ in range(200):
            os.write(fd, fr)
        n += 200
    q.put(n)


def main():
    print(os.uname().release, flush=True)
    print("kcsan:", sh("zcat /proc/config.gz | grep -c '^CONFIG_KCSAN=y'")[1],
          sh("cat /sys/module/kcsan/parameters/skip_watch 2>/dev/null")[1],
          flush=True)
    sh("dmesg -C")
    fd0 = tun("tap0", IFF_TAP | IFF_NO_PI | IFF_VNET_HDR | IFF_MULTI_QUEUE)
    sh("ip link set tap0 up")
    q = multiprocessing.Queue()
    ws = [multiprocessing.Process(target=writer, args=(i, q))
          for i in range(max(2, os.cpu_count() - 1))]
    for w in ws:
        w.start()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    last, back, reads = 0, 0, 0
    end = time.time() + SECS + 1
    while time.time() < end:
        v = gstats(s, "tap0")
        reads += 1
        if v < last:
            back += 1
        last = v
    for w in ws:
        w.join()
    written = sum(q.get() for _ in ws)
    final = gstats(s, "tap0")
    out("rx_csum_sw under %d writers" % len(ws),
        "%d frames written, final value %d, %d reads, went backwards %d times"
        % (written, final, reads, back))
    rc, o = sh("dmesg | grep -A28 'BUG: KCSAN' | grep -B3 -A25 -E 'tun_get_ethtool_stats|rx_csum' | head -80")
    n_all = sh("dmesg | grep -c 'BUG: KCSAN'")[1]
    n_tun = sh("dmesg | grep 'BUG: KCSAN' | grep -c 'tun_get_ethtool_stats'")[1]
    out("KCSAN reports", "%s in all, %s naming tun_get_ethtool_stats" %
        (n_all, n_tun))
    print(o)
    print(sh("dmesg | grep 'BUG: KCSAN' | sort | uniq -c | sort -rn | head -12")[1])


if __name__ == "__main__":
    sys.exit(main())
