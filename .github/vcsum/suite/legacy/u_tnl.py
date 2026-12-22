#!/usr/bin/env python3
# 2026-12-11.  Sashiko v13: patches 8, 9 and 10, measured at ingress.
#
# tap0 has a 24-byte virtio header (tunnel fields included).  Each frame is
# written into tap0; "ingress" is what a packet socket on tap0 is handed:
# EINVAL from the write means the series dropped it.  rx_csum_sw (patch 1)
# says whether the checksum was completed in software at ingress.
from lib13 import *

OTH = 14 + 20            # outer transport header (IPv4)
TNL = OTH + 8            # tunnel header
VX = struct.pack("!II", 0x08000000, 42 << 8)


def eth_ip4_udp(dport, body, ulen=None, sport=40000):
    return eth(udp4(O4S, O4D, sport, dport, body, ulen))


def inner_eth_tcp(n=64, smac=SRC_MAC):
    return DST_MAC + smac + b"\x08\x00" + ip4(I4S, I4D, 6,
                                               tcp_seeded(I4S, I4D, bytes(n)))


def crafted_l3():
    """An IPv4/UDP packet that also reads as Ethernet + IPv4 + UDP: bytes
    12..13 (the source address) are 0x0800, byte 14 is 0x45, the "IP
    header" at 14 has protocol 17 (the low byte of the UDP destination
    port) and no fragment bits (the UDP source port), and its "UDP header"
    is at 34, 6 bytes into the real UDP payload.  Returns the packet and
    the two transport offsets (real, as-Ethernet)."""
    src = bytes([8, 0, 0x45, 0])
    return udp4(src, I4D, 0x4000, 17, bytes(40)), 20, 34


def run_case(name, t0, cap, vh, frame, note=""):
    cap.drain()
    before = csum_sw("tap0")
    e = wr(t0, vh + frame)
    if e:
        out(name, "write %s (dropped)%s" % (e, note))
        return None
    rec = cap.get(1.0, lambda r: r["frame"][:len(frame)][:60] == frame[:60])
    after = csum_sw("tap0")
    sw = "" if before is None else "; rx_csum_sw +%d" % (after - before)
    out(name, desc(rec) + sw + note)
    return rec


def plain(t0, cap):
    # control: VXLAN on 4789, inner TCP checksum partial (patch 10's case)
    fr = eth_ip4_udp(4789, VX + inner_eth_tcp())
    st = TNL + 8 + 14 + 20
    run_case("p10 control: vxlan, csum at inner tcp (%d)" % st, t0, cap,
             vhdr(F_NEEDS_CSUM, 0, 0, st), fr)

    # VXLAN-GPE, I|P flags, next protocol IPv4: the inner packet is IPv4
    # right behind the header.
    gpe = struct.pack("!BBBBI", 0x0c, 0, 0, 1, 42 << 8)
    inner = ip4(I4S, I4D, 6, tcp_seeded(I4S, I4D, bytes(64)))
    st = TNL + 8 + 20
    run_case("p10 gpe on 4789, csum at real inner tcp (%d)" % st, t0, cap,
             vhdr(F_NEEDS_CSUM, 0, 0, st), eth_ip4_udp(4789, gpe + inner))
    l3, real, fake = crafted_l3()
    run_case("p10 gpe on 4789, crafted: real udp at %d, csum_start %d" %
             (TNL + 8 + real, TNL + 8 + fake), t0, cap,
             struct.pack("<BBHHHH", F_NEEDS_CSUM, 0, 0, 0, TNL + 8 + fake, 6)
             + bytes(14), eth_ip4_udp(4789, gpe + l3))

    st = TNL + 8 + 14 + 20
    for fl, nm in ((0x09, "I|O (OAM)"), (0x18, "I, version 1"),
                   (0x0c, "I|P (next protocol)")):
        hdr = struct.pack("!BBBBI", fl, 0, 0, 0, 42 << 8)
        run_case("p10 vxlan flags %s, csum at %d" % (nm, st), t0, cap,
                 vhdr(F_NEEDS_CSUM, 0, 0, st),
                 eth_ip4_udp(4789, hdr + inner_eth_tcp()))

    gnv = struct.pack("!BBHI", 0, 0x80, 0x6558, 42 << 8)        # O bit
    run_case("p10 geneve with the OAM bit, csum at %d" % st, t0, cap,
             vhdr(F_NEEDS_CSUM, 0, 0, st),
             eth_ip4_udp(6081, gnv + inner_eth_tcp()))

    body = VX + inner_eth_tcp()
    run_case("p10 uh->len 16 (ends before the inner), csum at %d" % st, t0,
             cap, vhdr(F_NEEDS_CSUM, 0, 0, st),
             eth_ip4_udp(4789, body, ulen=16))

    # Not a tunnel at all: a UDP datagram to 4789 whose payload happens to
    # read as VXLAN.  The checksum the sender asks for is 2 bytes of the
    # datagram's payload.
    run_case("p10 udp to 4789, csum in the payload (%d)" % st, t0, cap,
             vhdr(F_NEEDS_CSUM, 0, 0, st),
             eth_ip4_udp(4789, VX + inner_eth_tcp()))


def tnl(t0, cap):
    def gso(name, dport, hdr, inner, inner_nh, st=None, flags=F_NEEDS_CSUM,
            gso_size=1400, note=""):
        vh = vhdr(flags, GSO_TCPV4 | GSO_TNL4, gso_size,
                  inner_nh + 20 if st is None else st, OTH, inner_nh)
        return run_case(name, t0, cap, vh, eth_ip4_udp(dport, hdr + inner),
                        note)

    big = inner_eth_tcp(3000)
    gnv = struct.pack("!BBHI", 0, 0, 0x6558, 42 << 8)
    gso("p9 control: vxlan on 4789, gso", 4789, VX, big, TNL + 8 + 14)
    gso("p9 control: geneve on 6081, gso", 6081, gnv, big, TNL + 8 + 14)
    gso("p9 geneve on 4789, gso (selftest layout)", 4789, gnv, big,
        TNL + 8 + 14)
    gso("p9 vxlan on 6081, gso", 6081, VX, big, TNL + 8 + 14)
    gso("p9 vxlan on 8472 (Linux default), gso", 8472, VX, big, TNL + 8 + 14)
    gpe = struct.pack("!BBBBI", 0x0c, 0, 0, 1, 42 << 8)
    ipbig = ip4(I4S, I4D, 6, tcp_seeded(I4S, I4D, bytes(3000)))
    gso("p9 vxlan-gpe on 4789, inner ipv4, gso", 4789, gpe, ipbig, TNL + 8)
    gso("p9 vxlan-gpe on 4790 (its IANA port), gso", 4790, gpe, ipbig,
        TNL + 8)

    # GENEVE on 4789 with opt_len 9: the first byte is 0x09, which has
    # VXLAN's I flag (0x08).  Read as VXLAN the "inner frame" is in the
    # options; a GENEVE endpoint skips 8 + 36 bytes instead.
    opts = bytearray(36)
    opts[12:14] = b"\x08\x00"                      # "EtherType"
    fake_ip = ip4(I4S, I4D, 6, b"")
    opts[14:34] = fake_ip                          # "IP header" at TNL+8+14
    smac = bytes.fromhex("02000000") + b"\x50\x00"  # doff 5 at frame byte 96
    g9 = struct.pack("!BBHI", 9, 0, 0x6558, 42 << 8) + bytes(opts)
    real_nh = TNL + 8 + 36 + 14
    fake_nh = TNL + 8 + 14
    gso("p9 geneve on 4789 opt_len 9, inner_nh at the real inner (%d)" %
        real_nh, 4789, g9, inner_eth_tcp(3000, smac), real_nh)
    gso("p9 geneve on 4789 opt_len 9, inner_nh in the options (%d)" %
        fake_nh, 4789, g9, inner_eth_tcp(3000, smac), fake_nh)

    # VXLAN in VXLAN, inner_nh at the innermost IP header.
    inner2 = inner_eth_tcp(3000)
    mid_udp = struct.pack("!HHHH", 40001, 4789, 16 + len(inner2), 0) + VX + \
        inner2
    mid = eth(ip4(I4S, I4D, 17, mid_udp))
    nh2 = TNL + 8 + 14 + 20 + 8 + 8 + 14
    gso("p9 vxlan in vxlan, inner_nh innermost (%d), gso" % nh2, 4789, VX,
        mid, nh2)
    gso("p9 vxlan in vxlan, inner_nh at the middle ip (%d), gso" %
        (TNL + 8 + 14), 4789, VX, mid, TNL + 8 + 14, st=TNL + 8 + 14 + 20)

    # Default branch: a small datagram to port 53 with a tunnel GSO type
    # and a gso_size above its length, so it is not GSO.
    body = bytes(8) + inner_eth_tcp()
    nh = TNL + 8 + 14
    gso("p9 port 53, tunnel gso type, not gso, csum at %d" % (nh + 20), 53,
        b"", body, nh, gso_size=9000)
    gso("p9 same on 4789 with a zero vxlan header", 4789, b"", body, nh,
        gso_size=9000)


def nsh():
    fd = tun("tun8", IFF_TUN | IFF_VNET_HDR)
    sh("ip link set tun8 up")
    cap = Cap("tun8")
    # NSH MD type 2, no metadata, next protocol IPv4 (RFC 8300 2.2)
    nshh = struct.pack("!BBBBI", 0x00, 0x02, 0x02, 0x01, (1 << 8) | 255)
    pi = struct.pack("!HH", 0, 0x894f)
    for big, name in ((True, "gso"), (False, "not gso")):
        fr = nshh + ip4(I4S, I4D, 6, tcp_seeded(I4S, I4D,
                                                 bytes(3000 if big else 64)))
        vh = vhdr(F_NEEDS_CSUM, GSO_TCPV4 if big else 0, 1400 if big else 0,
                  8 + 20)
        cap.drain()
        before = csum_sw("tun8")
        e = wr(fd, pi + vh + fr)
        if e:
            out("p8 iff_tun, pi NSH, " + name, "write %s (dropped)" % e)
            continue
        rec = cap.get(1.0)
        after = csum_sw("tun8")
        out("p8 iff_tun, pi NSH, " + name, desc(rec) +
            ("" if before is None else "; rx_csum_sw +%d" % (after - before)))
    # the same through a tap, where patch 8 does reach
    cap.close()
    os.close(fd)


def nsh_tap(t0, cap):
    nshh = struct.pack("!BBBBI", 0x00, 0x02, 0x02, 0x01, (1 << 8) | 255)
    fr = eth(nshh + ip4(I4S, I4D, 6, tcp_seeded(I4S, I4D, bytes(3000))),
             0x894f)
    run_case("p8 control: tap, eth + NSH, gso", t0, cap,
             vhdr(F_NEEDS_CSUM, GSO_TCPV4, 1400, 14 + 8 + 20), fr)


def main():
    print(os.uname().release, flush=True)
    sh("sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1")
    t0 = tun("tap0", IFF_TAP | IFF_NO_PI | IFF_VNET_HDR)
    sh("ip link set tap0 up")
    time.sleep(0.5)
    cap = Cap("tap0")
    plain(t0, cap)
    tnl(t0, cap)
    nsh_tap(t0, cap)
    nsh()
    print("kernel BUG/WARNING lines:", dmesg_bad(), flush=True)


if __name__ == "__main__":
    sys.exit(main())
