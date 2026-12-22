#!/usr/bin/env python3
# 2026-12-11.  Checks for single findings of the Sashiko reviews (RFC v9
# to v13) that the matrix does not already cover by its shape.  The id
# of each case names the round and the patch; findings.tsv has the list.
from shapes import *
from entries import *

N = [200000]
T = "/sys/kernel/tracing"
FNS = ["ipv6_find_hdr", "__pskb_pull_tail", "pskb_expand_head",
       "skb_checksum_help"]


def nid():
    N[0] += 1
    return N[0]


def protocol_kept(res):
    """v9 p4 / v11 p4: a frame that fails the validation must leave
    skb->protocol as the caller had it."""
    e = TunTap("tunS", tap=False, pi=True)
    time.sleep(0.2)
    for nm, mkp, st, off in (
            ("ip4/udp, csum_offset 16 (not udp's)",
             lambda tag: ippkt(False, 17, tag=tag).data, 20, 16),
            ("ip4/udp, csum_start 24",
             lambda tag: ippkt(False, 17, tag=tag).data, 24, 6),
            ("64 bytes starting with 0x60 that are not IPv6",
             lambda tag: b"\x60" + bytes(39) + tag + bytes(16), 24, 0)):
        n = nid()
        tag = b"T%07d" % n
        d = mkp(tag)
        e.obs.drain()
        try:
            os.write(e.fd, struct.pack("!HH", 0, 0) +
                     vh(F_NEEDS_CSUM, 0, 0, st, off) + d)
            rec = e.obs.get(0.5, lambda r: tag in r["frame"])
            got = "not seen" if rec is None else "0x%04x" % rec["proto"]
        except OSError as x:
            got = errname(x)
        res.line(got == "0x0000", "v11-p4/protocol-kept/" + nm,
                 "iff_tun with tun_pi proto 0, %s: skb->protocol behind the "
                 "entry" % nm, "0x0000", got)
    # control: a frame that passes has the protocol filled in
    n = nid()
    tag = b"T%07d" % n
    e.obs.drain()
    os.write(e.fd, struct.pack("!HH", 0, 0) + vh(F_NEEDS_CSUM, 0, 0, 20, 6)
             + ippkt(False, 17, tag=tag).data)
    rec = e.obs.get(0.5, lambda r: tag in r["frame"])
    got = "not seen" if rec is None else "0x%04x" % rec["proto"]
    res.line(got in ("0x0800", "0x0000"), "v11-p4/protocol-kept/control",
             "the same with an honest header", "0x0800 (0x0000 without the "
             "series)", got)
    e.close()


def transport_header(res):
    """v9 p4, v11 p4, v12 p4 (stale transport header): after a mismatch
    the transport header must be where the packet has it, not where
    csum_start pointed, and not left over from another frame.  The
    net:net_dev_start_xmit trace event prints skb_transport_offset() of
    the frame when it leaves through the bridge's other port."""
    ev = T + "/events/net/net_dev_start_xmit"
    sh("mount -t tracefs none %s 2>/dev/null" % T)
    if not os.path.exists(ev):
        res.skipped("v11-p4/transport-header", "trace event",
                    "no net:net_dev_start_xmit (CONFIG_FTRACE)")
        return
    sh("ip link add br0 type bridge; ip link add vA type veth peer name vB;"
       " ip link set vA master br0; ip link set vA up; ip link set vB up; "
       "ip link set br0 up")
    sh("echo 'name == \"vA\"' > %s/filter; echo 1 > %s/enable" % (ev, ev),
       check=True)
    for frags in (False, True):
        e = TunTap("tapS", vsz=10, frags=frags, bridge="br0")
        time.sleep(0.5)
        for nm, dst in (("honest header", 0), ("csum_start 4 bytes late",
                                               4), ("csum_start at the last "
                                                    "two bytes", None)):
            n = nid()
            tag = b"T%07d" % n
            p = eth(ippkt(False, 17, tag=tag, dport=2000, paylen=64 + n % 50))
            st = p.th + dst if dst is not None else len(p.data) - 2
            off = 6 if dst is not None else 0
            sh("echo > %s/trace" % T)
            err = e.send(vh(F_NEEDS_CSUM, 0, 0, st, off), p.data, p)
            time.sleep(0.1)
            rc, o = sh("grep 'len=%d ' %s/trace | tail -1" % (len(p.data),
                                                             T))
            m = re.search(r"network_offset=(-?\d+) transport_offset_valid="
                          r"(\d) transport_offset=(-?\d+)", o)
            if err or not m:
                got = err or "not seen at vA"
                ok = False
            else:
                got = "network_offset %s, transport_offset %s%s" % (
                    m.group(1), m.group(3), "" if m.group(2) == "1" else
                    " (not set)")
                ok = m.group(2) == "0" or int(m.group(3)) == p.th
            res.line(ok, "v11-p4/transport-header/%s%s" % (
                nm, "/napi_frags" if frags else ""),
                "%s, %s: skb_transport_offset() when the frame leaves" % (
                    e.name, nm), "%d (the udp header) or not set" % p.th,
                got)
        e.close()
    sh("echo 0 > %s/enable; echo 0 > %s/filter" % (ev, ev))
    sh("ip link del br0; ip link del vA")


def prof(n, fn):
    sh("echo 0 > %s/function_profile_enabled" % T)
    sh("echo '%s' > %s/set_ftrace_filter" % (" ".join(FNS), T), check=True)
    sh("echo 1 > %s/function_profile_enabled" % T, check=True)
    for _ in range(n):
        fn()
    sh("echo 0 > %s/function_profile_enabled" % T)
    d = dict.fromkeys(FNS, 0)
    for f in os.listdir(T + "/trace_stat"):
        for line in open(T + "/trace_stat/" + f):
            w = line.split()
            if len(w) > 1 and w[0] in d and w[1].isdigit():
                d[w[0]] += int(w[1])
    return d


def walk_cost(res):
    """v11 p4 / v12 p4 (2 bytes pulled per packet), v11 p5 / v12 p5 /
    v13 p10 (outer headers walked twice, needless pulls): counted with
    the ftrace function profiler over 200 frames."""
    sh("mount -t tracefs none %s 2>/dev/null" % T)
    if not os.path.exists(T + "/function_profile_enabled"):
        res.skipped("v13-p10/walk-cost", "function profiler",
                    "CONFIG_FUNCTION_PROFILER is off")
        return
    e = TunTap("tapS", vsz=24)
    time.sleep(0.5)
    cnt = 200

    def one(cid, desc, p, st, off, limits, hdr_len=0):
        v = vh(F_NEEDS_CSUM, 0, 0, st, off, hdr_len, 24)
        d = prof(cnt, lambda: e.send(v, p.data, p))
        got = ", ".join("%s %.2f" % (k, d[k] / cnt) for k in FNS)
        ok = all(d[k] / cnt <= lim + 0.05 for k, lim in limits.items())
        res.line(ok, cid, desc + ": calls per frame",
                 ", ".join("%s <= %g" % kv for kv in limits.items()), got)

    one("v13-p10/walk-cost/ip6-tcp", "ip6/tcp, honest",
        eth(ippkt(True, 6)), 54, 16, {"ipv6_find_hdr": 0,
                                      "__pskb_pull_tail": 0})
    one("v13-p10/walk-cost/ip6-ipip-tcp", "ip6/ipip/ip4/tcp, csum at the "
        "inner tcp header", eth(ip_encap(ippkt(False, 6), "ip", True)), 74,
        16, {"ipv6_find_hdr": 1, "__pskb_pull_tail": 0})
    one("v13-p10/walk-cost/ip6-gre-tcp", "ip6/gre/ip4/tcp, csum at the "
        "inner tcp header", eth(ip_encap(ippkt(False, 6), "gre", True)), 78,
        16, {"ipv6_find_hdr": 1, "__pskb_pull_tail": 0})
    one("v13-p10/walk-cost/ip6-dstopt-tcp", "ip6+dstopt/tcp, honest",
        eth(ippkt(True, 6, ext=("dst",))), 62, 16, {"ipv6_find_hdr": 1})
    big = ippkt(False, 6, paylen=6000)
    p = eth(ip_encap(big, "gre", teb=True))
    one("v13-p10/walk-cost/mismatch-gre-paged", "ip4/gre/eth/ip4/tcp, 6 kB "
        "with 40 bytes linear, csum_start 30 (inside the outer ip header)",
        p, 30, 2, {"__pskb_pull_tail": 0, "pskb_expand_head": 0},
        hdr_len=40)
    p = eth(udp_encap(ippkt(False, 6, paylen=6000), VXLAN, 4789, csum=False))
    one("v13-p10/walk-cost/mismatch-vxlan-paged", "ip4/vxlan/eth/ip4/tcp, "
        "6 kB with 40 bytes linear, csum_start 30", p, 30, 2,
        {"__pskb_pull_tail": 0, "pskb_expand_head": 0}, hdr_len=40)
    # v11 p5 / v12 p5: a small tunnel packet with UDP_TUNNEL_CSUM.  The
    # outer headers are walked to check outer_th_offset; the outer
    # checksum must not walk them again.  (An outer IPv6 header with an
    # extension header makes every walk a call of ipv6_find_hdr().)
    p = eth(udp_encap(ippkt(False, 6, paylen=100), VXLAN, 4789, True,
                      csum=True, ext=("dst",)))
    v = vh(F_NEEDS_CSUM | F_UDP_TUNNEL_CSUM, GSO_TCPV4 | GSO_TNL6, 1400,
           p.th, 16, 0, 24, p.outer_th, p.inner_nh)
    d = prof(cnt, lambda: e.send(v, p.data, p))
    res.line(d["ipv6_find_hdr"] / cnt <= 1.05, "v12-p5/outer-walk",
             "ip6+dstopt/udp 4789/vxlan/eth/ip4/tcp, tunnel gso type, not "
             "gso, UDP_TUNNEL_CSUM: calls per frame", "ipv6_find_hdr <= 1",
             ", ".join("%s %.2f" % (k, d[k] / cnt) for k in FNS))
    # hdr_len = csum_start + csum_offset + 2, what tun computes for a
    # zerocopy sender that left hdr_len 0: the head ends 2 bytes short
    # of the TCP header.
    p = eth(ippkt(False, 6, paylen=6000))
    one("v12-p4/no-pull/ip4-tcp-paged", "ip4/tcp, 6 kB, honest, head ends "
        "behind the checksum field", p, p.th, 16, {"__pskb_pull_tail": 0},
        hdr_len=p.th + 16 + 2)
    p = eth(ippkt(False, 17, paylen=6000))
    one("v12-p4/no-pull/ip4-udp-paged", "ip4/udp, 6 kB, honest, head ends "
        "behind the checksum field", p, p.th, 6, {"__pskb_pull_tail": 0},
        hdr_len=p.th + 6 + 2)
    e.close()


def small_gso(res):
    """v9 p4: a packet with a GSO type that is too small to segment and
    whose checksum request does not match is completed, not dropped."""
    e = TunTap("tapS", vsz=10)
    time.sleep(0.2)
    for nm, d, exp in (("honest", 0, {"KEEP"}), ("csum_start+4", 4,
                                                 {"FILL"})):
        n = nid()
        tag = b"T%07d" % n
        p = eth(ippkt(False, 6, tag=tag))
        judge(res, e, "v9-p4/sub-mss-gso/" + nm,
              "eth/ip4/tcp, 64 bytes of payload, gso_type tcpv4 gso_size "
              "1400, " + nm, p, p.data, F_NEEDS_CSUM, GSO_TCPV4, 1400,
              p.th + d, 16, exp, False, tag=tag)
    e.close()


def gpe_crafted(res):
    """v13 p10: on port 4789 a VXLAN-GPE header (next protocol IPv4) must
    not be read as VXLAN with an inner Ethernet frame."""
    e = TunTap("tapS", vsz=24)
    time.sleep(0.2)
    n = nid()
    tag = b"T%07d" % n
    src = bytes([8, 0, 0x45, 0])
    inner = ippkt(False, 17, src=src, sport=0x4000, dport=17,
                  payload=bytes(24) + tag + bytes(16))
    p = eth(udp_encap(inner, gpe(1), 4789, teb=False, csum=False))
    fake = p.inner_nh + 34
    judge(res, e, "v13-p10/gpe-crafted",
          "vxlan-gpe on 4789 carrying ip4/udp that also reads as "
          "eth/ip4/udp; csum_start %d is the udp header of that reading, "
          "the real one is at %d" % (fake, p.th), p, p.data, F_NEEDS_CSUM,
          0, 0, fake, 6, {"FILL"}, False, tag=tag)
    for ul, nm in ((16, "16 (ends before the inner packet)"),
                   (8 + 8 + 14 + 20 + 10, "ends inside the inner tcp "
                    "header")):
        n = nid()
        tag = b"T%07d" % n
        p = eth(udp_encap(ippkt(False, 6, tag=tag), VXLAN, 4789, csum=False,
                          ulen=ul))
        judge(res, e, "v13-p10/uh-len/%d" % ul,
              "vxlan on 4789, outer uh->len %s, csum_start at the inner "
              "tcp header" % nm, p, p.data, F_NEEDS_CSUM, 0, 0, p.th, 16,
              {"FILL"}, False, tag=tag)
    e.close()


def nsh_gso(res):
    """v11 p4: NSH GSO from a packet socket (what nsh_gso.sh sends) must
    be accepted and segmented."""
    sh("ip link add vA type veth peer name vB; ip link set vA up; "
       "ip link set vB up; ethtool -K vA tx off sg off tso off gso off; "
       "ethtool -K vB gro off")
    time.sleep(0.5)
    cap = Cap("vB")
    e = Psock("vA", cap)
    e.eobs = cap
    for v6 in (False, True):
        n = nid()
        tag = b"T%07d" % n
        p = eth(nsh(ippkt(v6, 6, tag=tag, sport=1024 + n % 60000, paylen=3000)))
        cap.drain()
        err = e.send(vh(F_NEEDS_CSUM, GSO_TCPV6 if v6 else GSO_TCPV4, 1000,
                        p.th, 16), p.data, p)
        key = p.data[p.th:p.th + 2]
        segs = [] if err else cap.get(all_for=0.4, pred=lambda r:
                                      r["frame"][p.th:p.th + 2] == key)
        bad = 0
        for s in segs:
            nh, th, proto, src, dst, _ = p.l4[0]
            f = s["frame"]
            ln = struct.unpack("!H", f[nh + 4:nh + 6])[0] if v6 else \
                struct.unpack("!H", f[nh + 2:nh + 4])[0] - 20
            if verify_l4(f, (nh, th, 6, src, dst, ln)) != "ok":
                bad += 1
        got = err or "%d segments, %d with a wrong checksum" % (len(segs),
                                                                bad)
        res.line(not err and len(segs) == 3 and not bad,
                 "v11-p4/nsh-gso/ip%d" % (6 if v6 else 4),
                 "packet socket on a veth, eth/nsh/ip%d/tcp, gso_size 1000, "
                 "3000 bytes" % (6 if v6 else 4),
                 "3 segments, 0 with a wrong checksum", got)
    e.close()
    cap.close()
    sh("ip link del vA")


def main():
    res = Results("sashiko")
    print("# kernel", os.uname().release, flush=True)
    sh("sysctl -qw net.ipv6.conf.all.disable_ipv6=1 "
       "net.ipv6.conf.default.disable_ipv6=1")
    protocol_kept(res)
    transport_header(res)
    small_gso(res)
    gpe_crafted(res)
    nsh_gso(res)
    walk_cost(res)
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
