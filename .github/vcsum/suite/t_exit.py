#!/usr/bin/env python3
# 2026-12-11.  What a device with checksum offload is handed.
#
# The other stages look at the frame right behind the entry.  This one
# looks where it leaves: tap0 (the entry) and tap1 are bridged, tap1 has
# TUN_F_CSUM, so its xmit is given CHECKSUM_PARTIAL frames as they are,
# and what is read from its file descriptor carries the virtio header
# the next guest would get.
#
#   a request the series can verify          KEEP: still partial at tap1,
#                                            csum_start/offset as sent
#   a request it cannot verify, or a false   FILL: not partial at tap1,
#   one                                      the value skb_checksum_help()
#                                            computes
#
# Whether the checksum was completed at the entry or on the way out is
# not told apart here, and does not matter for the device.  (With the
# deferred completion of v14 the entry stages print DEFER for the cases
# this stage sees completed.)
#
# Then the same through a mutation fuzzer (t_fuzz.py's seeds, mutations
# and reference parser): EXIT_FUZZ_SECS, default 20.
import random, re
from shapes import *
from entries import *
import t_fuzz

SECS = float(os.environ.get("EXIT_FUZZ_SECS", "20"))


class Exit:
    """tap0 -> br0 -> tap1; frames are written into tap0 and read back,
    virtio header included, from tap1."""

    def __init__(self, vsz=10):
        self.vsz = vsz
        self.fd0 = tun_open("tap0", IFF_TAP | IFF_NO_PI | IFF_VNET_HDR, vsz)
        self.fd1 = tun_open("tap1", IFF_TAP | IFF_NO_PI | IFF_VNET_HDR, vsz,
                            TUN_F_CSUM)
        sh("ip link add br0 type bridge", check=True)
        for d in ("tap0", "tap1"):
            sh("ip link set %s mtu 9000 master br0 up" % d, check=True)
        sh("ip link set br0 mtu 9000 up", check=True)
        self.obs = FdObs(self.fd1, vsz)
        time.sleep(1.5)

    def send(self, vhb, frame):
        try:
            os.write(self.fd0, vhb + frame)
            return None
        except OSError as e:
            return errname(e)

    def close(self):
        os.close(self.fd0)
        os.close(self.fd1)
        sh("ip link del br0")


def at_exit(ex, frame, flags, start, off, tag, gso=0, gs=0, oth=0, inh=0):
    """-> (outcome, record)"""
    ex.obs.drain()
    err = ex.send(vh(flags, gso, gs, start, off, 0, ex.vsz, oth, inh), frame)
    if err:
        return "DROP", None
    rec = ex.obs.get(0.5, lambda r: tag in r["frame"])
    if rec is None:
        return "LOST", None
    if rec["flags"] & F_NEEDS_CSUM:
        if (rec["start"], rec["off"]) != (start, off):
            return "KEEP(moved to %d+%d)" % (rec["start"], rec["off"]), rec
        return "KEEP", rec
    if not flags & F_NEEDS_CSUM:
        return "PASS", rec
    pos = start + off
    val = struct.unpack("!H", rec["frame"][pos:pos + 2])[0]
    want = filled_value(frame, start, off)
    if val != want and not (val == 0xffff and want == 0):
        return "FILL(value %04x, sum says %04x)" % (val, want), rec
    return "FILL", rec


def shapes_at_exit(res, ex):
    n = 70000
    for sname, f in l3_shapes() + encap_shapes():
        p0 = eth(f(paylen=64))
        for i, (mname, fl, st, off, verdict) in enumerate(
                meta_variants(p0, len(p0.data))):
            if verdict in ("invalid", "none"):
                continue
            n += 1
            tag = b"T%07d" % n
            p = eth(f(tag=tag, sport=1024 + n % 60000, paylen=64))
            mv = meta_variants(p, len(p.data))[i]
            exp = expect_for(p, verdict, False)
            got, rec = at_exit(ex, p.data, mv[1], mv[2], mv[3], tag)
            res.line(got in exp, "exit/eth/%s/%s" % (sname, mname),
                     "tap0 -> bridge -> tap1 (TUN_F_CSUM): %s, %s; "
                     "csum_start %d offset %d" % (p.name, mname, mv[2],
                                                  mv[3]),
                     "/".join(sorted(exp)), got)


def fuzz_at_exit(res, ex, secs):
    rnd = random.Random(t_fuzz.SEED + 1)
    corpus = [s for s in t_fuzz.seeds("eth") if not s["gso"]]
    st = dict(sent=0, DROP=0, KEEP=0, FILL=0, PASS=0, UNSEEN=0)
    viol = []
    end = time.time() + secs
    while time.time() < end:
        c = t_fuzz.mutate(rnd, corpus[rnd.randrange(len(corpus))], corpus)
        f = c["f"]
        # the frame has to get through the bridge
        if len(f) < 60 or f[0] & 1 or f[6] & 1:
            continue
        c["gso"] = 0
        ex.obs.drain()
        st["sent"] += 1
        v = vh(c["flags"] & 0xff, 0, 0, c["st"] & 0xffff, c["off"] & 0xffff,
               c["hl"] & 0xffff, ex.vsz)
        if ex.send(v, f):
            st["DROP"] += 1
            continue
        rec = ex.obs.get(0.03)
        if rec is None or len(rec["frame"]) != len(f):
            st["UNSEEN"] += 1
            continue
        g = rec["frame"]
        if rec["flags"] & F_NEEDS_CSUM:
            if not c["flags"] & F_NEEDS_CSUM:
                st["PASS"] += 1
                continue
            st["KEEP"] += 1
            if (rec["start"], rec["off"]) != (c["st"], c["off"]) or \
                    not t_fuzz.ref_allowed(g, "eth", 0, rec["start"],
                                           rec["off"], 0, 0):
                viol.append(("partial at the exit at %d+%d" % (
                    rec["start"], rec["off"]), v, f))
        elif c["flags"] & F_NEEDS_CSUM:
            st["FILL"] += 1
            pos = c["st"] + c["off"]
            want = filled_value(f, c["st"], c["off"])
            got = struct.unpack("!H", g[pos:pos + 2])[0]
            if got != want and not (got == 0xffff and want == 0):
                viol.append(("filled %04x, sum %04x" % (got, want), v, f))
        else:
            st["PASS"] += 1
    res.line(not viol, "exit/fuzz",
             "%d mutated frames in %d s through tap0 -> bridge -> tap1: %s"
             % (st["sent"], secs, ", ".join("%s %d" % (k, st[k]) for k in
                                            ("DROP", "KEEP", "FILL", "PASS",
                                             "UNSEEN"))),
             "nothing partial at the exit that the reference parser does "
             "not allow, every completed value right",
             "%d violations" % len(viol))
    for what, v, f in viol[:4]:
        print("#   %s: vnet %s frame %s" % (what, v.hex(), f[:120].hex()),
              flush=True)


def inspected(res, ex):
    """What a hook on the way sees is what leaves.

    The frame is VXLAN on 8472, or a datagram to port 9: nothing the
    series follows.  The virtio header asks for a "checksum" over the
    inner TCP segment, stored in the destination port of that segment
    (csum_start at the TCP header, csum_offset 2), and two payload bytes
    are chosen so that the stored value comes out as 22.  The frame is
    written with port 80 there.  An nft rule on the egress hook of tap1
    counts frames that still say 80 when it sees them; the frame read
    from tap1 says what left.  A filter that let the frame through on
    the strength of port 80 was shown one packet and passed another if
    the two differ."""
    rc, _ = sh("nft --version")
    if rc:
        res.skipped("exit/inspected", "hook", "no nft")
        return
    n = 95000
    for name, port, hdr in (("vxlan on 8472", 8472, VXLAN),
                            ("vxlan on 4789", 4789, VXLAN),
                            ("udp to 9, no tunnel header", 9, bytes(8))):
        n += 1
        tag = b"T%07d" % n
        p = eth(udp_encap(ippkt(False, 6, tag=tag, paylen=64, dport=80),
                          hdr, port, csum=False))
        f = bytearray(p.data)
        start, off = p.th, 2
        # the last two payload bytes steer the sum
        f[-2:] = b"\0\0"
        cur = filled_value(bytes(f), start, off)        # ~sum
        need = (~22) & 0xffff                           # sum wanted
        have = (~cur) & 0xffff
        x = need - have
        if x <= 0:
            x += 0xffff
        f[-2:] = struct.pack("!H", x & 0xffff)
        f = bytes(f)
        assert filled_value(f, start, off) == 22, filled_value(f, start, off)
        sh("nft delete table netdev probe")
        sh("nft add table netdev probe", check=True)
        sh("nft 'add chain netdev probe c { type filter hook egress device "
           "tap1 priority 0; }'", check=True)
        sh("nft add rule netdev probe c @ll,%d,16 0x0050 counter" %
           ((start + off) * 8), check=True)
        ex.obs.drain()
        err = ex.send(vh(F_NEEDS_CSUM, 0, 0, start, off, 0, ex.vsz), f)
        rec = None if err else ex.obs.get(0.5, lambda r: tag in r["frame"])
        rc, o = sh("nft list chain netdev probe c")
        saw80 = sum(int(x) for x in re.findall(r"counter packets (\d+)", o))
        sh("nft delete table netdev probe")
        if rec is None:
            res.line(False, "exit/inspected/" + name, "hook then exit",
                     "the hook sees what leaves", "write %s" % err if err
                     else "not seen on tap1")
            continue
        left = struct.unpack("!H", rec["frame"][start + off:start + off +
                                                2])[0]
        hook = 80 if saw80 else left
        note = ""
        if rec["flags"] & F_NEEDS_CSUM:
            # tap1 has TUN_F_CSUM: the frame leaves with the request still
            # attached, for whoever reads tap1 to carry out.  What that
            # writes is what the frame ends up with.
            pos = rec["start"] + rec["off"]
            if pos == start + off:
                left = filled_value(rec["frame"], rec["start"], rec["off"])
                note = " (by a request still attached at tap1)"
            else:
                note = " (a request for %d+%d still attached at tap1)" % (
                    rec["start"], rec["off"])
        res.line(hook == left, "exit/inspected/" + name,
                 "tap0 -> bridge -> tap1, %s, inner tcp to port 80 with a "
                 "checksum request that rewrites the port: the port an "
                 "nft egress hook on tap1 saw, and the port the frame "
                 "ends up with" % name, "the same port",
                 "hook saw %d, ends up with %d%s" % (hook, left, note))


XDP_TX_C = """#include <linux/bpf.h>
#define SEC(n) __attribute__((section(n), used))
SEC("xdp") int xtx(struct xdp_md *ctx) { return XDP_TX; }
char _license[] SEC("license") = "GPL";
"""


def xdp_tx(res):
    """XDP_TX sends the skb straight to the device's xmit, not through
    validate_xmit_skb().  tapX has TUN_F_CSUM: what comes back out of its
    file descriptor is what the device was handed."""
    open("/run/xdptx.c", "w").write(XDP_TX_C)
    rc, o = sh("clang -O2 -target bpf -I/usr/include/aarch64-linux-gnu "
               "-I/usr/include/x86_64-linux-gnu -c /run/xdptx.c "
               "-o /run/xdptx.o")
    if rc:
        res.skipped("exit/xdp-tx", "XDP_TX", "build: " + o[-80:])
        return
    n = 90000
    for mode in ("xdpdrv", "xdpgeneric"):
        fd = tun_open("tapX", IFF_TAP | IFF_NO_PI | IFF_VNET_HDR, 10,
                      TUN_F_CSUM)
        sh("ip link set tapX mtu 9000 up", check=True)
        rc, o = sh("ip link set tapX %s obj /run/xdptx.o sec xdp" % mode)
        if rc:
            res.skipped("exit/xdp-tx/" + mode, "XDP_TX", "attach: " + o[-80:])
            os.close(fd)
            continue
        time.sleep(0.3)
        obs = FdObs(fd, 10)
        for sname, f, mname, exp in (
                ("ip4/tcp", lambda **kw: ippkt(False, 6, **kw), "true",
                 {"KEEP"}),
                ("ip4/tcp", lambda **kw: ippkt(False, 6, **kw), "start+4",
                 {"FILL"}),
                ("ip4/icmp", lambda **kw: ippkt(False, 1, **kw), "true",
                 {"FILL"}),
                ("vxlan on 8472", lambda **kw: udp_encap(
                    ippkt(False, 6, **kw), VXLAN, 8472, csum=False,
                    known=NOTANY), "true", {"KEEP"} if ANY else {"FILL"}),
                ("gue on 6080", lambda **kw: udp_encap(
                    ippkt(False, 6, **kw), struct.pack("!BBH", 0, 4, 0),
                    6080, teb=False, csum=False, known=False), "true",
                 {"FILL"}),
                ("vxlan on 4789", lambda **kw: udp_encap(
                    ippkt(False, 6, **kw), VXLAN, 4789, csum=False), "true",
                 {"KEEP"})):
            n += 1
            tag = b"T%07d" % n
            p = eth(f(tag=tag, paylen=64))
            mv = [m for m in meta_variants(p, len(p.data))
                  if m[0] == mname][0]
            obs.drain()
            got = "DROP"
            try:
                os.write(fd, vh(mv[1], 0, 0, mv[2], mv[3], 0, 10) + p.data)
                rec = obs.get(0.5, lambda r: tag in r["frame"])
                if rec is None:
                    got = "LOST"
                elif rec["flags"] & F_NEEDS_CSUM:
                    got = "KEEP"
                else:
                    pos = mv[2] + mv[3]
                    val = struct.unpack("!H", rec["frame"][pos:pos + 2])[0]
                    want = filled_value(p.data, mv[2], mv[3])
                    got = "FILL" if val == want or (val == 0xffff and
                                                    want == 0) else \
                        "FILL(value %04x, sum says %04x)" % (val, want)
            except OSError as e:
                got = "DROP " + errname(e)
            res.line(got in exp, "exit/xdp-tx/%s/%s/%s" % (mode, sname,
                                                           mname),
                     "tap with TUN_F_CSUM and an XDP program (%s) that "
                     "returns XDP_TX: %s, %s, as the device's xmit is "
                     "handed it" % (mode, p.name, mname),
                     "/".join(sorted(exp)), got)
        os.close(fd)
        sh("ip link del tapX")


def main():
    res = Results("exit")
    print("# kernel", os.uname().release, flush=True)
    sh("sysctl -qw net.ipv6.conf.all.disable_ipv6=1 "
       "net.ipv6.conf.default.disable_ipv6=1")
    ex = Exit()
    shapes_at_exit(res, ex)
    fuzz_at_exit(res, ex, SECS)
    inspected(res, ex)
    ex.close()
    xdp_tx(res)
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
