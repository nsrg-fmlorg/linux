#!/usr/bin/env python3
# 2026-12-11.  Sashiko v13, patch 5: netdev_compute_master_upper_features()
# stores dev->hard_header_len with a plain store while packet_snd() reads
# it.  On a KCSAN kernel: a sender on a team, ports added and removed.
import threading
from lib13 import *

SECS = int(os.environ.get("SECS", "40"))
print(os.uname().release, flush=True)
sh("dmesg -C")
sh("ip link add e0 type veth peer name e1; ip link set e1 up")
team_new("t0")
sh("ip link set t0 up")
stop = threading.Event()
n = [0]


def blast():
    s = pkt_sock()
    f = vh10(F_NEEDS_CSUM, 0, 0, 34, 6) + eth(udp4(I4S, I4D, 1000, 2000, bytes(48)))
    while not stop.is_set():
        try:
            s.sendto(f, ("t0", 0))
            n[0] += 1
        except OSError:
            pass


ths = [threading.Thread(target=blast) for _ in range(2)]
for t in ths:
    t.start()
t0, c = time.time(), 0
while time.time() - t0 < SECS:
    team_port("t0", "e0", check=False)
    sh("ip link set e0 nomaster")
    c += 1
stop.set()
for t in ths:
    t.join()
print("%d port changes, %d frames sent" % (c, n[0]))
print("KCSAN reports in all:", sh("dmesg | grep -c 'BUG: KCSAN'")[1])
print(sh("dmesg | grep 'BUG: KCSAN' | sed 's/^\\[[^]]*\\] //' | sort | uniq -c | sort -rn | head -14")[1])
print(sh("dmesg | grep -A24 'BUG: KCSAN: data-race in .*netdev_compute_master_upper_features' | head -40")[1])
