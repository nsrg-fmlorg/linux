#!/usr/bin/env python3
# 2026-12-23.  Fable review of v15, finding 4: the zerocopy path of
# macvtap (tap_get_user() with a ubuf from vhost-net).  A small vhost-net
# driver here takes the place of a guest: one TX ring in memory of this
# process, one descriptor holding a virtio header and a frame.  The
# frame asks for its UDP checksum.  netem on the device under the
# macvtap holds the frame; meanwhile the "guest" changes payload bytes
# that sit in the zerocopy frags.  What leaves has to carry a checksum
# that its own bytes agree with: whoever fills it has to copy the
# guest's pages first, as for any shared frag.
#
# Needs vhost_net.experimental_zcopytx=1 on the kernel command line.
import ctypes
import mmap
from shapes import *
from entries import *

N = [500000]


def ioc(d, nr, size):
    return (d << 30) | (size << 16) | (0xAF << 8) | nr


SET_OWNER = ioc(0, 0x01, 0)
SET_FEATURES = ioc(1, 0x00, 8)
SET_MEM_TABLE = ioc(1, 0x03, 8)
SET_VRING_NUM = ioc(1, 0x10, 8)
SET_VRING_ADDR = ioc(1, 0x11, 40)
SET_VRING_BASE = ioc(1, 0x12, 8)
SET_VRING_KICK = ioc(1, 0x20, 8)
SET_VRING_CALL = ioc(1, 0x21, 8)
NET_SET_BACKEND = ioc(1, 0x30, 8)
QN = 16
TXQ = 1


def main():
    res = Results("vhost")
    print("# kernel", os.uname().release, flush=True)
    zc = "/sys/module/vhost_net/parameters/experimental_zcopytx"
    zv = open(zc).read().strip() if os.path.exists(zc) else "absent"
    if zv != "1" or not os.path.exists("/dev/vhost-net"):
        res.skipped("vhost/zcopy", "vhost-net zerocopy",
                    "experimental_zcopytx %s" % zv)
        return res.done()
    sh("ip link add vG type veth peer name vH; ip link set vH up; "
       "ip link set vG up; ethtool -K vG tx off; ethtool -K vH gro off; "
       "tc qdisc replace dev vG root netem delay 400ms", check=True)
    sh("ip link add link vG name mvt0 type macvtap mode bridge; "
       "ip link set mvt0 up", check=True)
    idx = open("/sys/class/net/mvt0/ifindex").read().strip()
    dev = "/dev/tap" + idx
    if not os.path.exists(dev):
        maj, mnr = open("/sys/class/net/mvt0/tap%s/dev" % idx).read() \
            .strip().split(":")
        os.mknod(dev, 0o600 | 0o020000, os.makedev(int(maj), int(mnr)))
    tapfd = os.open(dev, os.O_RDWR)
    cap = Cap("vH")
    time.sleep(0.5)

    size = 1 << 20
    mem = mmap.mmap(-1, size, mmap.MAP_SHARED | mmap.MAP_ANONYMOUS,
                    mmap.PROT_READ | mmap.PROT_WRITE)
    base = ctypes.addressof(ctypes.c_char.from_buffer(mem))
    v = os.open("/dev/vhost-net", os.O_RDWR)
    fcntl.ioctl(v, SET_OWNER)
    fcntl.ioctl(v, SET_FEATURES, struct.pack("Q", 0))
    fcntl.ioctl(v, SET_MEM_TABLE, struct.pack("II", 1, 0) +
                struct.pack("QQQQ", 0, size, base, 0))
    kick, call = os.eventfd(0), os.eventfd(0)
    desc, avail, used = 0, 0x1000, 0x2000
    for q in (0, 1):
        o = q * 0x4000
        fcntl.ioctl(v, SET_VRING_NUM, struct.pack("II", q, QN))
        fcntl.ioctl(v, SET_VRING_BASE, struct.pack("II", q, 0))
        fcntl.ioctl(v, SET_VRING_ADDR, struct.pack(
            "IIQQQQ", q, 0, base + o + desc, base + o + used,
            base + o + avail, 0))
        fcntl.ioctl(v, SET_VRING_KICK, struct.pack("Ii", q,
                                                   kick if q else
                                                   os.eventfd(0)))
        fcntl.ioctl(v, SET_VRING_CALL, struct.pack("Ii", q,
                                                   call if q else
                                                   os.eventfd(0)))
    fcntl.ioctl(v, NET_SET_BACKEND, struct.pack("Ii", TXQ, tapfd))

    n = N[0] + 1
    tag = b"Z%07d" % n
    p = eth(ippkt(False, 17, tag=tag, paylen=1200, dport=9999))
    start, off = p.th, p.co
    pkt = vh(F_NEEDS_CSUM, 0, 0, start, off, 0, 10) + p.data
    PG = 0x10000
    mem[PG:PG + len(pkt)] = pkt
    o = TXQ * 0x4000
    mem[o + desc:o + desc + 16] = struct.pack("QIHH", PG, len(pkt), 0, 0)
    mem[o + avail + 4:o + avail + 6] = struct.pack("H", 0)
    mem[o + avail:o + avail + 4] = struct.pack("HH", 0, 1)
    cap.drain()
    os.eventfd_write(kick, 1)
    time.sleep(0.1)
    used_idx = struct.unpack("H", mem[o + used + 2:o + used + 4])[0]
    # change 32 bytes near the end, far behind the linear part
    at = PG + 10 + len(p.data) - 64
    mem[at:at + 32] = b"\xa5" * 32
    rec = cap.get(2.0, lambda r: tag in r["frame"])
    used_after = struct.unpack("H", mem[o + used + 2:o + used + 4])[0]
    got = None
    if rec:
        f = rec["frame"]
        n = len(f) - start
        ok = csum_add(f[start:], pseudo(f[26:30], f[30:34], 17, n))
        got = (ok == 0xffff, b"\xa5" * 32 in f)
    os.close(v)
    os.close(tapfd)
    cap.close()
    sh("ip link del mvt0; ip link del vG")
    res.line(got is not None and got[0], "vhost/zcopy-changed",
             "vhost-net zerocopy through macvtap, request completed at "
             "ingress, payload changed by the guest while netem holds the "
             "frame", "the stored value is the sum of the bytes that leave",
             "not seen (used idx %d -> %d)" % (used_idx, used_after)
             if got is None else "checksum %s, changed bytes %s on the "
             "wire" % ("right" if got[0] else "WRONG",
                       "are" if got[1] else "not"))
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
