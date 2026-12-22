#!/usr/bin/env python3
# Reproduce the reviewer's finding on patch 5
# (virtio_net_tnl_set_outer_csum): with the inner checksum completed in
# software (ip_summed != CHECKSUM_PARTIAL, forced here by an inner
# more-fragments bit) the outer UDP checksum is summed over
# skb->len - outer_th, which also covers trailing Ethernet padding.  With
# NON-ZERO padding the full-sum fallback yields a wrong outer checksum.
# Zero padding does not change a ones-complement sum, which is why the
# earlier pad case (pad=6 of zeroes, and PARTIAL anyway) never caught it.
#
# Each named frame is written into tap0, bridged to tap1 (no offloads),
# and the outer UDP checksum of what comes out is verified against the
# datagram alone.  Exit 0 iff every case's outer checksum is correct.

import errno, fcntl, os, select, socket, struct, subprocess, sys

TUNSETIFF = 0x400454ca
TUNSETVNETHDRSZ = 0x400454d8
IFF_TAP, IFF_NO_PI, IFF_VNET_HDR = 0x0002, 0x1000, 0x4000

F_NEEDS_CSUM, F_UDP_TUNNEL_CSUM = 1, 8
GSO_TCPV4, GSO_TNL4, GSO_TNL6 = 1, 0x20, 0x40
VHDR_LEN = 24

SRC_MAC = bytes.fromhex("020000000001")
DST_MAC = bytes.fromhex("020000000002")
O4S, O4D = socket.inet_aton("192.0.2.1"), socket.inet_aton("192.0.2.2")
O6S = socket.inet_pton(socket.AF_INET6, "2001:db8::1")
O6D = socket.inet_pton(socket.AF_INET6, "2001:db8::2")
I4S, I4D = socket.inet_aton("198.51.100.1"), socket.inet_aton("198.51.100.2")


def run(*cmd):
	subprocess.run(cmd, check=True)


def tap(name, vnet):
	fd = os.open("/dev/net/tun", os.O_RDWR)
	flags = IFF_TAP | IFF_NO_PI | (IFF_VNET_HDR if vnet else 0)
	fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH", name.encode(), flags))
	if vnet:
		fcntl.ioctl(fd, TUNSETVNETHDRSZ, struct.pack("i", VHDR_LEN))
	return fd


def csum_add(data, s=0):
	if len(data) % 2:
		data += b"\0"
	for (w,) in struct.iter_unpack("!H", data):
		s += w
	while s >> 16:
		s = (s & 0xffff) + (s >> 16)
	return s


def pseudo(src, dst, proto, length):
	if len(src) == 4:
		tail = struct.pack("!BBH", 0, proto, length)
	else:
		tail = struct.pack("!I3xB", length, proto)
	return csum_add(src + dst + tail)


def l4_ok(src, dst, proto, seg):
	return csum_add(seg, pseudo(src, dst, proto, len(seg))) == 0xffff


def ip4(src, dst, proto, payload, frag_off=0):
	h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1,
	    frag_off, 64, proto, 0, src, dst)
	c = (~csum_add(h)) & 0xffff
	return h[:10] + struct.pack("!H", c) + h[12:] + payload


def ip6(src, dst, nh, payload):
	return struct.pack("!IHBB", 6 << 28, len(payload), nh, 64) + src + \
	    dst + payload


def tcp_seeded(src, dst, payload):
	seg_len = 20 + len(payload)
	seed = pseudo(src, dst, 6, seg_len)
	return struct.pack("!HHIIBBHHH", 1234, 80, 1, 0, 5 << 4, 0x18, 65535,
	    seed, 0) + payload


def tunnel_frame(outer6, payload, sport, inner_frag):
	inner_ip = ip4(I4S, I4D, 6, tcp_seeded(I4S, I4D, payload),
	    0x2000 if inner_frag else 0)
	inner = DST_MAC + SRC_MAC + b"\x08\x00" + inner_ip
	vxlan = struct.pack("!II", 0x08000000, 42 << 8)
	ulen = 8 + len(vxlan) + len(inner)
	src, dst = (O6S, O6D) if outer6 else (O4S, O4D)
	return src, dst, ulen, vxlan + inner


def vhdr(flags, gso_type, gso_size, csum_start, outer_th=0, inner_nh=0):
	return struct.pack("<BBHHHHH", flags, gso_type, 0, gso_size,
	    csum_start, 16, 0) + bytes(8) + struct.pack("<HH", outer_th,
	    inner_nh)


def build_tunnel(outer6, payload_len, gso_size, sport, inner_frag, pad,
    padbyte):
	src, dst, ulen, body = tunnel_frame(outer6, bytes(payload_len), sport,
	    inner_frag)
	seed = pseudo(src, dst, 17, ulen)
	udp = struct.pack("!HHHH", sport, 4789, ulen, seed) + body
	if outer6:
		l3 = ip6(src, dst, 17, udp)
		outer_th = 14 + 40
	else:
		l3 = ip4(src, dst, 17, udp)
		outer_th = 14 + 20
	frame = DST_MAC + SRC_MAC + (b"\x86\xdd" if outer6 else b"\x08\x00") \
	    + l3 + bytes([padbyte]) * pad
	inner_nh = outer_th + 8 + 8 + 14
	gso = GSO_TCPV4 | (GSO_TNL6 if outer6 else GSO_TNL4)
	flags = F_NEEDS_CSUM | F_UDP_TUNNEL_CSUM
	return vhdr(flags, gso, gso_size, inner_nh + 20, outer_th,
	    inner_nh) + frame


def parse_out(frame):
	et = frame[12:14]
	if et == b"\x08\x00":
		ihl = (frame[14] & 15) * 4
		tot = struct.unpack("!H", frame[16:18])[0]
		return frame[26:30], frame[30:34], frame[23], \
		    frame[14 + ihl:14 + tot]
	if et == b"\x86\xdd":
		plen = struct.unpack("!H", frame[18:20])[0]
		return frame[22:38], frame[38:54], frame[20], \
		    frame[54:54 + plen]
	return None


def check_outer(frame):
	src, dst, proto, udp = parse_out(frame)
	if proto != 17:
		return "outer is not UDP"
	check = struct.unpack("!H", udp[6:8])[0]
	if check == 0:
		return "outer UDP checksum is zero"
	if not l4_ok(src, dst, 17, udp):
		return "outer UDP checksum %#06x is WRONG (padding counted?)" % check
	return None


def is_tunnel(sport):
	def p(f):
		o = parse_out(f)
		return o and o[2] == 17 and \
		    struct.unpack("!H", o[3][0:2])[0] == sport
	return p


def recv_matching(fd, pred, n, timeout=2.0):
	got = []
	while len(got) < n:
		r, _, _ = select.select([fd], [], [], timeout)
		if not r:
			break
		f = os.read(fd, 65536)
		if pred(f):
			got.append(f)
	return got


def main():
	run("sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=1")
	run("sysctl", "-qw", "net.ipv6.conf.default.disable_ipv6=1")
	t0, t1 = tap("tap0", True), tap("tap1", False)
	run("ip", "link", "add", "br0", "type", "bridge")
	for d in ("tap0", "tap1", "br0"):
		if d != "br0":
			run("ip", "link", "set", d, "master", "br0")
		run("ip", "link", "set", d, "up")
	for d in ("tap0", "tap1"):
		run("ip", "link", "set", d, "txqueuelen", "1000")

	# inner_frag forces software completion of the inner checksum, so the
	# outer checksum goes through the full-sum fallback.  The padding must
	# be non-zero AND not 0xff: a 0xffff word is negative zero in a
	# ones-complement sum (65535 == 0 mod 65535), so 0xff padding is as
	# invisible to the checksum as zero padding.  0x01 is not.
	cases = []
	sport = 41000
	for outer6 in (False, True):
		v = "v6" if outer6 else "v4"
		for pad, pb in ((0, 0x00), (18, 0x00), (18, 0x01), (17, 0xab)):
			cases.append(("tnl-%s-innerfrag-pad%d-%02x" % (v, pad, pb),
			    outer6, pad, pb))

	results = {}
	for name, outer6, pad, pb in cases:
		sp = sport
		sport += 1
		pkt = build_tunnel(outer6, 100, 1400, sp, True, pad, pb)
		try:
			os.write(t0, pkt)
		except OSError as e:
			results[name] = "write: %s" % e
			continue
		frames = recv_matching(t1, is_tunnel(sp), 2)
		if len(frames) != 1:
			results[name] = "%d frame(s) out, wanted 1" % len(frames)
			continue
		results[name] = check_outer(frames[0])

	bad = 0
	for name in sorted(results):
		err = results[name]
		mark = "PASS" if err is None else "FAIL"
		bad += err is not None
		print("%-28s %s%s" % (name, mark, "" if err is None else ": " + err))
	print("RESULT: %s" % ("PASS" if bad == 0 else "FAIL"))
	return 1 if bad else 0


sys.exit(main())
