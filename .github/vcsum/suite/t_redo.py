#!/usr/bin/env python3
# 2026-12-12.  The second open issue of the cover letter, and the fix that
# is tried for it: a checksum request the series cannot verify is
# completed at the entry, as before, and noted on the skb; where the
# packet leaves the stack the checksum is completed again
# (skb_checksum_help_redo(), skb_checksum_redo()).
#
# REDO=1 says the kernel under test has that.  Without it the cases
# marked "open" are expected to fail and are printed as xfail.
#
#   edit        something on the way sets one payload byte and leaves the
#               checksum alone (tc pedit without a csum action, an XDP
#               program): every checksum of the frame that leaves is
#               right.  Bridged, routed, flooded to two ports, redirected
#               by mirred, through a macvtap, through generic XDP_TX.
#   unchanged   nothing writes to the frame: it leaves byte for byte as
#               the entry made it.
#   stack       what the stack itself writes when it forwards (TTL, the
#               IPv4 header checksum) or trims (padding behind the IP
#               packet) does not make the checksum come out differently.
#   guard       an edit that also writes the checksum field: the field
#               leaves as the edit set it.
#   hook        what a hook saw and what leaves, with a false request
#               that stores its "checksum" in the destination port.
#               Without an edit behind the hook the two are the same.
#               With one they differ, and by an amount the sender can
#               work out if he knows the edit: this is what the fix
#               costs, and it is printed as it is.
#   veth        an edit behind a veth pair: the note is dropped with the
#               other skb extensions when the packet is scrubbed.
from shapes import *
from entries import *

REDO = os.environ.get("REDO") == "1"
OPEN = "completing a checksum at the entry leaves it stale when a later " \
    "program edits the payload and relies on CHECKSUM_PARTIAL (cover " \
    "letter, open issue 2)"
GUE = struct.pack("!BBH", 0, 4, 0)
N = [200000]


def nid():
    N[0] += 1
    return N[0], b"T%07d" % N[0]


def completed(frame, start, off):
    """The frame as skb_checksum_help() leaves it."""
    v = filled_value(frame, start, off) or 0xffff
    return frame[:start + off] + struct.pack("!H", v) + frame[start + off + 2:]


def lco_outer(p):
    """Give the outer UDP header of @p the checksum a sender computes by
    local checksum offload: right once the inner one is completed."""
    done = completed(p.data, p.th, p.co)
    nh, th, proto, src, dst, n = p.l4[0]
    seg = bytearray(done[th:th + n])
    seg[6:8] = b"\0\0"
    c = (~csum_add(bytes(seg), pseudo(src, dst, 17, n))) & 0xffff or 0xffff
    p.data = p.data[:th + 6] + struct.pack("!H", c) + p.data[th + 8:]
    return p


def sums(frame, p):
    bad = [str(e[1]) for e in p.l4 if verify_l4(frame, e) not in ("ok",
                                                                 "zero")]
    return "right" if not bad else "WRONG at " + ",".join(bad)


SHAPES = (
    # name, factory(tag), open without the fix (and without FOLLOW_ANY)
    ("tcp", lambda tag: ippkt(False, 6, tag=tag, paylen=64), False),
    ("vxlan on 4789", lambda tag: udp_encap(
        ippkt(False, 6, tag=tag, paylen=64), VXLAN, 4789, csum=False), False),
    ("vxlan on 8472", lambda tag: udp_encap(
        ippkt(False, 6, tag=tag, paylen=64), VXLAN, 8472, csum=False),
     not ANY),
    ("gue on 6080", lambda tag: udp_encap(
        ippkt(False, 6, tag=tag, paylen=64), GUE, 6080, teb=False,
        csum=False), True),
    ("gue on 6080, outer checksum by lco", lambda tag: lco_outer(udp_encap(
        ippkt(False, 6, tag=tag, paylen=64), GUE, 6080, teb=False,
        csum=True)), True),
    ("gue on 6080, inner udp", lambda tag: udp_encap(
        ippkt(False, 17, tag=tag, paylen=64), GUE, 6080, teb=False,
        csum=False), True),
    ("mpls over udp on 6635", lambda tag: udp_encap(
        ippkt(False, 6, tag=tag, paylen=64), struct.pack("!I", 0x64140),
        6635, teb=False, csum=False), True),
    ("three tunnels deep", lambda tag: udp_encap(udp_encap(udp_encap(
        ippkt(False, 6, tag=tag, paylen=64), VXLAN, 4789, csum=False),
        VXLAN, 4789, csum=False), VXLAN, 4789, csum=False), True),
    ("icmp echo", lambda tag: ippkt(False, 1, tag=tag, paylen=64), True),
)


def edit_rule(dev, hook, p, tag_at, value=0x55, extra="", prio=1):
    """One payload byte: the second of the tag (the tag is 24 bytes into
    the payload).  pedit counts from the network header."""
    sh("tc qdisc add dev %s clsact" % dev)
    sh("tc filter add dev %s %s protocol ip prio %d u32 match u32 0 0 "
       "action pedit ex munge offset %d u8 set 0x%02x %s" % (
           dev, hook, prio, tag_at + 1 - 14, value, extra), check=True)


def unedit(*devs):
    for d in devs:
        sh("tc qdisc del dev %s clsact" % d)


def tag_pos(p, tag):
    return p.data.index(tag)


def read_tagged(fd, tag, vsz=10, timeout=0.5, edited=None):
    end = time.time() + timeout
    alt = tag[:1] + b"\x55" + tag[2:]
    while True:
        r, _, _ = select.select([fd], [], [], max(0, end - time.time()))
        if not r:
            return None
        d = os.read(fd, 70000)
        if tag in d or alt in d:
            return d[vsz:]


def drain(*fds):
    for fd in fds:
        while select.select([fd], [], [], 0)[0]:
            os.read(fd, 70000)


def verdict(res, cid, desc, p, tag, got, want_edit, is_open):
    if got is None:
        res.line(False, cid, desc, "seen where it leaves", "not seen")
        return
    alt = tag[:1] + b"\x55" + tag[2:]
    edited = alt in got
    res.line(edited == want_edit and sums(got, p) == "right", cid, desc,
             "byte %s, every checksum right" %
             ("edited" if want_edit else "not edited"),
             "byte %s, checksums %s" % ("edited" if edited else "not edited",
                                        sums(got, p)),
             xfail=OPEN if is_open and not REDO else None)


class Bridge:
    def __init__(self, n=2, csum=()):
        self.fd = []
        sh("ip link add br0 type bridge", check=True)
        sh("ip link set br0 type bridge ageing_time 0")
        for i in range(n):
            self.fd.append(tun_open("tap%d" % i, IFF_TAP | IFF_NO_PI |
                                    IFF_VNET_HDR, 10,
                                    TUN_F_CSUM if i in csum else None))
            sh("ip link set tap%d mtu 9000 master br0 up" % i, check=True)
        sh("ip link set br0 mtu 9000 up", check=True)
        time.sleep(1.5)

    def close(self):
        for fd in self.fd:
            os.close(fd)
        sh("ip link del br0")


def send(fd, p, start=None, off=None, data=None):
    try:
        os.write(fd, vh(F_NEEDS_CSUM, 0, 0, p.th if start is None else start,
                        p.co if off is None else off, 0, 10) +
                 (p.data if data is None else data))
        return None
    except OSError as e:
        return errname(e)


def bridged(res):
    b = Bridge(3)
    for sname, f, is_open in SHAPES:
        # nothing edits
        n, tag = nid()
        p = eth(f(tag))
        drain(*b.fd)
        send(b.fd[0], p)
        got = read_tagged(b.fd[1], tag)
        want = completed(p.data, p.th, p.co)
        res.line(got == want, "redo/unchanged/" + sname,
                 "tap0 -> bridge -> tap1, %s, nothing writes to the frame" %
                 p.name, "the frame as the entry completed it",
                 "the same" if got == want else "not seen" if got is None
                 else "differs at byte %d" % next(
                     (i for i in range(min(len(got), len(want)))
                      if got[i] != want[i]), -1))
        # an edit on the egress of tap1; tap2 gets the same frame unedited
        n, tag = nid()
        p = eth(f(tag))
        edit_rule("tap1", "egress", p, tag_pos(p, tag))
        drain(*b.fd)
        send(b.fd[0], p)
        got1 = read_tagged(b.fd[1], tag)
        got2 = read_tagged(b.fd[2], tag)
        unedit("tap1")
        verdict(res, "redo/edit/bridge/" + sname,
                "tap0 -> bridge -> tap1, %s, tc pedit on the egress of tap1 "
                "sets a payload byte, no csum action" % p.name, p, tag, got1,
                True, is_open)
        verdict(res, "redo/edit/flood/" + sname,
                "the same frame flooded to tap2, where nothing edits", p,
                tag, got2, False, False)
    # the edit also writes the checksum field
    n, tag = nid()
    p = eth(SHAPES[3][1](tag))
    edit_rule("tap1", "egress", p, tag_pos(p, tag),
              extra="munge offset %d u16 set 0x1234" % (p.th + p.co - 14))
    drain(*b.fd)
    send(b.fd[0], p)
    got = read_tagged(b.fd[1], tag)
    unedit("tap1")
    fld = None if got is None else got[p.th + p.co:p.th + p.co + 2].hex()
    res.line(fld == "1234", "redo/guard/field-written",
             "tap0 -> bridge -> tap1, gue, tc pedit sets a payload byte and "
             "the checksum field to 1234", "the field leaves as 1234",
             str(fld))
    # mirred: edited on the ingress of tap0 and redirected to tap2
    for sname, f, is_open in SHAPES[2:5]:
        n, tag = nid()
        p = eth(f(tag))
        edit_rule("tap0", "ingress", p, tag_pos(p, tag),
                  extra="pipe action mirred egress redirect dev tap2")
        drain(*b.fd)
        send(b.fd[0], p)
        got = read_tagged(b.fd[2], tag)
        unedit("tap0")
        verdict(res, "redo/edit/mirred/" + sname,
                "%s into tap0, tc pedit on its ingress, then mirred "
                "redirect to tap2" % p.name, p, tag, got, True, is_open)
    hook(res, b)
    b.close()


def steer(f, start, off, want):
    """Set the last two bytes so that the value stored at start+off comes
    out as @want."""
    f = bytearray(f)
    f[-2:] = b"\0\0"
    have = (~filled_value(bytes(f), start, off)) & 0xffff
    x = ((~want) & 0xffff) - have
    if x <= 0:
        x += 0xffff
    f[-2:] = struct.pack("!H", x & 0xffff)
    assert filled_value(bytes(f), start, off) == want
    return bytes(f)


def hook(res, b):
    """A false request: the "checksum" goes into the destination port of
    the inner TCP header.  An nft rule on the egress hook of tap1 counts
    frames that say port 80 there; tc pedit runs behind that hook."""
    if sh("nft --version")[0]:
        res.skipped("redo/hook", "hook", "no nft")
        return
    for edit in (False, True):
        n, tag = nid()
        p = eth(udp_encap(ippkt(False, 6, tag=tag, paylen=64, dport=80),
                          GUE, 6080, teb=False, csum=False))
        start, off = p.th, 2
        f = bytearray(p.data)
        # The byte the edit will set to 0x3a holds 0 now, and is the low
        # byte of a 16-bit word of the sum: the edit takes 58 off the
        # stored value.  The sender wants 80 before it and 22 after.
        at = tag_pos(p, tag) + 9
        if (at - start) % 2 == 0:
            at += 1
        f[at] = 0
        f = steer(bytes(f), start, off, 80)
        sh("nft delete table netdev probe")
        sh("nft add table netdev probe", check=True)
        sh("nft 'add chain netdev probe c { type filter hook egress device "
           "tap1 priority 0; }'", check=True)
        sh("nft add rule netdev probe c @ll,%d,16 0x0050 counter" %
           ((start + off) * 8), check=True)
        if edit:
            sh("tc qdisc add dev tap1 clsact")
            sh("tc filter add dev tap1 egress protocol ip prio 1 u32 match "
               "u32 0 0 action pedit ex munge offset %d u8 set 0x3a" %
               (at - 14), check=True)
        drain(*b.fd)
        send(b.fd[0], p, start, off, f)
        got = read_tagged(b.fd[1], tag)
        rc, o = sh("nft list chain netdev probe c")
        saw80 = sum(int(x) for x in re.findall(r"counter packets (\d+)", o))
        sh("nft delete table netdev probe")
        unedit("tap1")
        if got is None:
            res.line(False, "redo/hook/" + ("edit" if edit else "no edit"),
                     "hook then exit", "seen", "not seen")
            continue
        left = struct.unpack("!H", got[start + off:start + off + 2])[0]
        saw = 80 if saw80 else "not 80"
        if not edit:
            res.line(saw80 and left == 80, "redo/hook/no edit",
                     "gue, a request that stores its sum in the inner "
                     "destination port, nothing edits: the port the nft "
                     "egress hook of tap1 saw and the port that leaves",
                     "80 and 80", "%s and %d" % (saw, left))
        else:
            # What the fix costs.  Not a pass or a fail of the kernel:
            # the line records which of the two it does.
            want = (80, 22) if REDO else (80, 80)
            res.line(bool(saw80) and (80, left) == want,
                     "redo/hook/edit behind the hook",
                     "the same, and a tc pedit behind the hook sets one "
                     "payload byte the sender left at 0 to 0x3a: the port "
                     "the hook saw and the port that leaves",
                     "80 and 22 (the checksum is completed again after the "
                     "edit; the sender chose the bytes so that this comes "
                     "out as 22)" if REDO else "80 and 80 (nothing is "
                     "completed again)", "%s and %d" % (saw, left))


def routed(res):
    """tap0 and tap1 are two interfaces of this host, which forwards."""
    fd0 = tun_open("tap0", IFF_TAP | IFF_NO_PI | IFF_VNET_HDR, 10)
    fd1 = tun_open("tap1", IFF_TAP | IFF_NO_PI | IFF_VNET_HDR, 10)
    # set -e: a step that fails stops here, and says which.
    sh("set -e; ip link set tap0 address 02:00:00:00:00:02 mtu 9000 up; "
       "ip link set tap1 mtu 9000 up; ip addr add 192.0.2.254/24 dev tap0; "
       "ip addr add 198.51.100.254/24 dev tap1; "
       "ip neigh replace 192.0.2.2 lladdr 02:00:00:00:00:09 dev tap1; "
       "ip neigh replace 198.51.100.2 lladdr 02:00:00:00:00:09 dev tap1; "
       "ip route replace 192.0.2.2/32 dev tap1; "
       "sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 "
       "net.ipv4.conf.tap0.rp_filter=0 net.ipv4.conf.all.accept_local=1 "
       "net.ipv4.conf.tap0.accept_local=1 "
       "net.ipv4.conf.all.send_redirects=0 "
       "net.ipv4.conf.tap0.send_redirects=0", check=True)
    time.sleep(0.5)
    # A debug kernel was seen to lose the entries set above (INCOMPLETE
    # when the frames came): set them again and look.
    for _ in range(10):
        sh("ip neigh replace 192.0.2.2 lladdr 02:00:00:00:00:09 dev tap1 "
           "nud permanent; ip neigh replace 198.51.100.2 lladdr "
           "02:00:00:00:00:09 dev tap1 nud permanent")
        if sh("ip neigh show dev tap1 | grep -c PERMANENT")[1] == "2":
            break
        time.sleep(0.5)

    def why():
        o = sh("nstat -az | grep -E 'IpInHdrErrors|IpInAddrErrors|"
               "IpForwDatagrams|IpInDiscards|IpOutNoRoutes|IpExtInCsumErrors|"
               "TcpExtIPReversePathFilter|IpExtInNoRoutes' | "
               "awk '{printf \"%s=%s \", $1, $2}'; "
               "ip route get 192.0.2.2 from 198.51.100.2 iif tap0 | head -1; "
               "ip -s -o link show tap1 | head -c 300; "
               "ip -s -o link show tap0 | head -c 300; "
               "ip -o addr show; "
               "sysctl net.ipv4.ip_forward; ip neigh show dev tap1")[1]
        return o.replace("\n", " | ")[:1500]

    def fwd(p, tag, **kw):
        drain(fd0, fd1)
        send(fd0, p, **kw)
        return read_tagged(fd1, tag, timeout=2)

    # the stack decrements the TTL and updates the IPv4 header checksum
    for sname, f, is_open in SHAPES[3:5]:
        n, tag = nid()
        p = eth(f(tag))
        got = fwd(p, tag)
        want = completed(p.data, p.th, p.co)
        same = got is not None and got[34:] == want[34:] and \
            got[14 + 8] == want[14 + 8] - 1
        res.line(same, "redo/stack/forwarded/" + sname,
                 "%s forwarded from tap0 to tap1, nothing edits" % p.name,
                 "TTL one less, everything behind the outer IP header as "
                 "the entry completed it", "so" if same else
                 ("not seen; " + why()) if got is None else "differs")
        n, tag = nid()
        p = eth(f(tag))
        edit_rule("tap1", "egress", p, tag_pos(p, tag))
        got = fwd(p, tag)
        unedit("tap1")
        verdict(res, "redo/edit/routed/" + sname,
                "%s forwarded from tap0 to tap1, tc pedit on the egress of "
                "tap1" % p.name, p, tag, got, True, is_open)
    # A false request whose sum starts inside the outer IP header: it
    # covers the header checksum, which forwarding updates, and not the
    # TTL.  Completed again at the exit it would come out 0x100 higher.
    n, tag = nid()
    p = eth(ippkt(False, 6, tag=tag, paylen=64))
    start, off = 14 + 10, p.th + 2 - (14 + 10)
    got = fwd(p, tag, start=start, off=off)
    want = filled_value(p.data, start, off) or 0xffff
    fld = None if got is None else struct.unpack(
        "!H", got[start + off:start + off + 2])[0]
    res.line(fld == want, "redo/stack/sum over the ip header checksum",
             "ip4/tcp forwarded, a request that sums from the IPv4 header "
             "checksum on and stores into the destination port",
             "the port leaves as the entry stored it (%04x)" % want,
             "not seen" if fld is None else "%04x" % fld)
    # Padding behind the IP packet, which ip_rcv() trims: the sum the
    # entry took included it.
    n, tag = nid()
    p = eth(SHAPES[3][1](tag))
    pad = b"\x01\x02\x03\x04\x05\x06"
    got = fwd(p, tag, data=p.data + pad)
    want = filled_value(p.data + pad, p.th, p.co) or 0xffff
    fld = None if got is None else struct.unpack(
        "!H", got[p.th + p.co:p.th + p.co + 2])[0]
    res.line(fld == want and len(got) == len(p.data),
             "redo/stack/padding trimmed",
             "gue forwarded with 6 bytes of non-zero padding behind the IP "
             "packet", "trimmed, the checksum as the entry stored it "
             "(%04x)" % want, "not seen" if fld is None else
             "%04x, %d bytes" % (fld, len(got)))
    # Delivered to this host instead of leaving it: an ICMP echo request
    # with a checksum request (not one the series verifies), edited on
    # the ingress of tap0.  No exit is passed on the way to icmp_rcv().
    sh("ip neigh replace 192.0.2.1 lladdr 02:00:00:00:00:01 dev tap0")
    for edit in (False, True):
        n, tag = nid()
        p = eth(ippkt(False, 1, tag=tag, paylen=64, src=A4[0],
                      dst=socket.inet_aton("192.0.2.254")))
        if edit:
            edit_rule("tap0", "ingress", p, tag_pos(p, tag))
        drain(fd0, fd1)
        send(fd0, p)
        got = read_tagged(fd0, tag, timeout=1.0)
        unedit("tap0")
        if not edit:
            res.line(got is not None, "redo/local/icmp echo",
                     "an ICMP echo request with a checksum request, to an "
                     "address of this host", "answered", "answered" if got
                     is not None else "no answer")
        else:
            # Recorded, not judged: open with and without the fix.
            print("note   redo:redo/local/icmp echo edited on ingress | the "
                  "same, tc pedit on the ingress of tap0 | %s" %
                  ("answered" if got is not None else "no answer: the "
                   "checksum is stale when icmp_rcv() verifies it"),
                  flush=True)
    os.close(fd0)
    os.close(fd1)
    sh("ip link del tap0; ip link del tap1")


def veth(res):
    """tap0 - br0 - vA | vB - br1 - tap1: an edit on the egress of vA is
    in front of the scrub, one on the ingress of vB behind it."""
    fd0 = tun_open("tap0", IFF_TAP | IFF_NO_PI | IFF_VNET_HDR, 10)
    fd1 = tun_open("tap1", IFF_TAP | IFF_NO_PI | IFF_VNET_HDR, 10)
    sh("ip link add br0 type bridge; ip link add br1 type bridge; "
       "ip link add vA type veth peer name vB", check=True)
    for d, br in (("tap0", "br0"), ("vA", "br0"), ("vB", "br1"),
                  ("tap1", "br1")):
        sh("ip link set %s mtu 9000 master %s up" % (d, br), check=True)
    sh("ip link set br0 mtu 9000 up; ip link set br1 mtu 9000 up")
    time.sleep(1.5)
    for where, dev, hk in (("in front of the veth pair", "vA", "egress"),
                           ("behind the veth pair", "vB", "ingress")):
        n, tag = nid()
        p = eth(SHAPES[3][1](tag))
        edit_rule(dev, hk, p, tag_pos(p, tag))
        drain(fd0, fd1)
        send(fd0, p)
        got = read_tagged(fd1, tag, timeout=2)
        unedit(dev)
        if hk == "egress":
            verdict(res, "redo/edit/veth/" + where,
                    "tap0 - bridge - veth | veth - bridge - tap1, gue, tc "
                    "pedit on the %s of %s" % (hk, dev), p, tag, got, True,
                    True)
        else:
            # Stays open with the fix: skb_scrub_packet() drops the
            # extensions.  Recorded, not judged a failure of the fix.
            s = "not seen" if got is None else sums(got, p)
            res.line(got is not None, "redo/veth/" + where,
                     "the same, tc pedit on the %s of %s" % (hk, dev),
                     "right", s, xfail=None)
            if s != "right":
                print("#   open with and without the fix: an edit behind a "
                      "veth pair leaves the checksum stale (%s)" % s,
                      flush=True)
    os.close(fd0)
    os.close(fd1)
    sh("ip link del br0; ip link del br1; ip link del vA")


XDP_EDIT_C = """#include <linux/bpf.h>
#define SEC(n) __attribute__((section(n), used))
SEC("xdp") int xed(struct xdp_md *ctx)
{
	unsigned char *d = (void *)(long)ctx->data;
	unsigned char *e = (void *)(long)ctx->data_end;

	if (d + OFF + 1 > e)
		return XDP_PASS;
	d[OFF] = 0x55;
	return XDP_TX;
}
char _license[] SEC("license") = "GPL";
"""


def xdp(res):
    """Generic XDP on tapX sets the byte and returns XDP_TX: the frame
    goes straight to the device's xmit and comes back out of its file
    descriptor."""
    n, tag = nid()
    p = eth(SHAPES[3][1](tag))
    open("/run/xed.c", "w").write(XDP_EDIT_C)
    rc, o = sh("clang -O2 -target bpf -DOFF=%d -I/usr/include/aarch64-linux-"
               "gnu -I/usr/include/x86_64-linux-gnu -c /run/xed.c -o "
               "/run/xed.o" % (tag_pos(p, tag) + 1))
    if rc:
        res.skipped("redo/edit/xdp-tx", "XDP", "build: " + o[-80:])
        return
    fd = tun_open("tapX", IFF_TAP | IFF_NO_PI | IFF_VNET_HDR, 10)
    sh("ip link set tapX mtu 9000 up", check=True)
    rc, o = sh("ip link set tapX xdpgeneric obj /run/xed.o sec xdp")
    if rc:
        res.skipped("redo/edit/xdp-tx", "XDP", "attach: " + o[-80:])
    else:
        time.sleep(0.3)
        drain(fd)
        send(fd, p)
        got = read_tagged(fd, tag)
        verdict(res, "redo/edit/xdp-tx", "gue into tapX, a generic XDP "
                "program sets a payload byte and returns XDP_TX", p, tag,
                got, True, True)
    os.close(fd)
    sh("ip link del tapX")


def macvtap(res):
    """A macvtap on top of tap0: its reader is handed the frame by
    tap_handle_frame(), not by a device's xmit."""
    fd0 = tun_open("tap0", IFF_TAP | IFF_NO_PI | IFF_VNET_HDR, 10)
    sh("ip link set tap0 mtu 9000 up", check=True)
    rc, o = sh("ip link add link tap0 name mvt0 type macvtap mode passthru")
    if rc:
        res.skipped("redo/edit/macvtap", "macvtap", o[-80:])
        os.close(fd0)
        sh("ip link del tap0")
        return
    sh("ip link set mvt0 mtu 9000 up", check=True)
    idx = open("/sys/class/net/mvt0/ifindex").read().strip()
    dev = "/dev/tap" + idx
    if not os.path.exists(dev):
        maj, mnr = open("/sys/class/net/mvt0/tap%s/dev" % idx).read() \
            .strip().split(":")
        os.mknod(dev, 0o600 | 0o020000, os.makedev(int(maj), int(mnr)))
    fdm = os.open(dev, os.O_RDWR)
    time.sleep(0.5)
    for edit in (False, True):
        n, tag = nid()
        p = eth(SHAPES[3][1](tag))
        if edit:
            edit_rule("tap0", "ingress", p, tag_pos(p, tag))
        drain(fdm)
        send(fd0, p)
        got = read_tagged(fdm, tag)
        unedit("tap0")
        verdict(res, "redo/%s/macvtap" % ("edit" if edit else "unedited"),
                "gue into tap0, read from a macvtap on top of it%s" %
                (", tc pedit on the ingress of tap0" if edit else ""), p,
                tag, got, edit, edit)
    os.close(fdm)
    os.close(fd0)
    sh("ip link del mvt0; ip link del tap0")


def main():
    res = Results("redo")
    print("# kernel", os.uname().release, "REDO" if REDO else "", flush=True)
    sh("sysctl -qw net.ipv6.conf.all.disable_ipv6=1 "
       "net.ipv6.conf.default.disable_ipv6=1")
    bridged(res)
    routed(res)
    veth(res)
    xdp(res)
    macvtap(res)
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
