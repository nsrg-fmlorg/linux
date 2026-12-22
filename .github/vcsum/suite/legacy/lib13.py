# 2026-12-11.  Helpers for the checks of Sashiko's v13 review.
#
# Frames are written into a tap or tun device with a virtio net header, or
# sent from a packet socket with PACKET_VNET_HDR.  What the host stack is
# then handed is read from a second packet socket with PACKET_VNET_HDR
# bound to the same device: its virtio header says whether the skb is
# still CHECKSUM_PARTIAL and where csum_start points.
import errno, fcntl, os, re, select, socket, struct, subprocess, sys, time

_here = os.path.dirname(os.path.abspath(__file__))
exec(open(os.path.join(_here, "tnlpad.py")).read().replace("sys.exit(main())", ""))

IFF_TUN = 0x0001
TUNSETLINK = 0x400454cd
TUNSETOFFLOAD = 0x400454d0
SOL_PACKET, PACKET_VNET_HDR, PACKET_AUXDATA = 263, 15, 8
TP_STATUS_CSUMNOTREADY = 8
ETH_P_ALL = 3


def sh(cmd, check=False):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                       timeout=120)
    if check and r.returncode:
        raise RuntimeError("%s: %s" % (cmd, (r.stdout + r.stderr).strip()))
    return r.returncode, (r.stdout + r.stderr).strip()


def out(name, verdict):
    print("%-46s %s" % (name, verdict), flush=True)


def wr(fd, data):
    try:
        os.write(fd, data)
        return None
    except OSError as e:
        return errno.errorcode[e.errno]


def tun(name, flags, vnet_sz=VHDR_LEN, offload=0):
    """@offload: TUNSETOFFLOAD bits.  Without TUN_F_CSUM (1) the device has
    no NETIF_F_HW_CSUM and every checksum is completed before its xmit, as
    for a guest that did not negotiate VIRTIO_NET_F_CSUM."""
    fd = os.open("/dev/net/tun", os.O_RDWR)
    fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH", name.encode(), flags))
    if flags & IFF_VNET_HDR:
        fcntl.ioctl(fd, TUNSETVNETHDRSZ, struct.pack("i", vnet_sz))
    if offload:
        fcntl.ioctl(fd, TUNSETOFFLOAD, offload)
    return fd


def fd_read(fd, timeout=1.0):
    """One frame from a tun/tap fd: (flags, gso_type, gso_size, csum_start,
    csum_offset, frame) or None."""
    r, _, _ = select.select([fd], [], [], timeout)
    if not r:
        return None
    f = os.read(fd, 70000)
    if len(f) < VHDR_LEN:
        return None
    fl, gso, hl, gs, cs, co = struct.unpack("<BBHHHH", f[:10])
    return fl, gso, gs, cs, co, f[VHDR_LEN:]


def fd_drain(fd):
    n = 0
    while fd_read(fd, 0.05):
        n += 1
    return n


class Cap:
    """A packet socket with PACKET_VNET_HDR on @dev."""

    def __init__(self, dev):
        self.s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                               socket.htons(ETH_P_ALL))
        self.s.setsockopt(SOL_PACKET, PACKET_VNET_HDR, 1)
        self.s.bind((dev, 0))
        self.s.setblocking(False)

    def drain(self):
        while self.get(0.02) is not None:
            pass

    def get(self, timeout=1.0, pred=None):
        end = time.time() + timeout
        while True:
            r, _, _ = select.select([self.s], [], [],
                                    max(0, end - time.time()))
            if not r:
                return None
            try:
                d, (ifn, proto, pkttype, ha, addr) = self.s.recvfrom(70000)
            except BlockingIOError:
                continue
            except OSError as e:
                if e.errno == errno.ENETDOWN:      # reported once
                    continue
                raise
            fl, gso, hl, gs, cs, co = struct.unpack("<BBHHHH", d[:10])
            rec = dict(flags=fl, gso=gso, gso_size=gs, start=cs, off=co,
                       frame=d[10:], pkttype=pkttype)
            if pred is None or pred(rec):
                return rec

    def close(self):
        self.s.close()


def desc(rec):
    if rec is None:
        return "not seen"
    if rec["flags"] & F_NEEDS_CSUM:
        s = "PARTIAL csum_start=%d off=%d" % (rec["start"], rec["off"])
    else:
        s = "checksum complete"
    if rec["gso"]:
        s += " gso_type=%d gso_size=%d" % (rec["gso"], rec["gso_size"])
    return s


def csum_sw(dev):
    rc, o = sh("ethtool -S %s 2>/dev/null | awk '/rx_csum_sw/{print $2}'" % dev)
    return int(o) if o.strip().isdigit() else None


def vh10(flags, gso_type, gso_size, start, off, hdr_len=0):
    return struct.pack("<BBHHHH", flags, gso_type, hdr_len, gso_size, start,
                       off)


def udp4(src, dst, sport, dport, payload, ulen=None):
    n = 8 + len(payload)
    seed = pseudo(src, dst, 17, n)
    return ip4(src, dst, 17, struct.pack("!HHHH", sport, dport,
                                         n if ulen is None else ulen, seed)
               + payload)


def eth(payload, proto=0x0800):
    return DST_MAC + SRC_MAC + struct.pack("!H", proto) + payload


def pkt_sock(dev=None, proto=0):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(proto))
    s.setsockopt(SOL_PACKET, PACKET_VNET_HDR, 1)
    if dev:
        s.bind((dev, proto))
    return s


def dmesg_bad():
    return sh("dmesg | grep -cE 'BUG|WARNING|Oops|RCU stall|refcount_t'")[1]


def team_new(name):
    """A team in activebackup mode: the only mode besides loadbalance that
    does not set the port's MAC address, which tun (IFF_TUN) and GRE
    devices do not support (roundrobin answers EOPNOTSUPP for them)."""
    sh("ip link add %s type team" % name, check=True)
    sh("teamnl %s setoption mode activebackup" % name, check=True)


def team_port(name, port, check=True):
    sh("ip link set %s down" % port)
    rc, msg = sh("ip link set %s master %s" % (port, name), check=check)
    if rc == 0:
        sh("teamnl %s setoption activeport %s" % (
            name, open("/sys/class/net/%s/ifindex" % port).read().strip()),
           check=check)
    return rc, msg


def nft_probe(dev, hook, byte_off, value16):
    """Count frames whose 16 bits at @byte_off from the link layer header
    still equal @value16 when the netdev @hook of @dev sees them."""
    sh("nft delete table netdev probe")
    sh("nft add table netdev probe", check=True)
    sh("nft 'add chain netdev probe c { type filter hook %s device %s "
       "priority 0; }'" % (hook, dev), check=True)
    sh("nft add rule netdev probe c @ll,%d,16 0x%04x counter" %
       (byte_off * 8, value16), check=True)


def nft_count():
    rc, o = sh("nft list chain netdev probe c")
    return sum(int(x) for x in re.findall(r"counter packets (\d+)", o))


def nft_done():
    sh("nft delete table netdev probe")
