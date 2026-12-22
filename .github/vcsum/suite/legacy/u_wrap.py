#!/usr/bin/env python3
# 2026-12-11.  The 64-bit side of wrap/: the same four frames into a tap
# named wrap0 on a kernel with wrap/seed.diff (v13w).
from lib13 import *

print(os.uname().release, struct.calcsize("P") * 8, "bit", flush=True)
fd = tun("wrap0", IFF_TAP | IFF_NO_PI | IFF_VNET_HDR, vnet_sz=10)
sh("ip link set wrap0 up")
fr = vh10(F_NEEDS_CSUM, 0, 0, 34, 16) + eth(ip4(I4S, I4D, 99, bytes(44)))
print("rx_csum_sw after frame 0:", csum_sw("wrap0"))
for i in range(1, 5):
    os.write(fd, fr)
    print("rx_csum_sw after frame %d: %s" % (i, csum_sw("wrap0")))
