#!/usr/bin/env python3
# 2026-12-12.  Tunnel GSO packets the stack makes behind a header the
# series does not follow.  The same wire as u_nest.py: two network
# namespaces, each with a tap that has the tunnel offloads, and this
# program carrying what one tap gives, virtio header included, to the
# other.  A write that fails with EINVAL is a frame the receiving side's
# ingress validation dropped.
#
#   FOU and GUE (ip fou): IPIP and GRE over them.
#   A UDP tunnel a BPF program makes with bpf_skb_adjust_room()
#   (tnlbpf.c): UDP, a 4-byte header, the IP packet.  The header is a GUE
#   header, an MPLS label, and an MPLS label whose first nibble is 4,
#   which reads as an IP header right behind the UDP header.
from u_nest import *

HERE = os.path.dirname(os.path.abspath(__file__))


def fou_case(w, name, kind, encap, port, extra=""):
    try:
        for ns, me, peer, a in (("a", "10.1.0.1", "10.1.0.2", "10.2.0.1"),
                                ("b", "10.1.0.2", "10.1.0.1", "10.2.0.2")):
            sh("ip netns exec %s ip fou add port %d %s" % (
                ns, port, "gue" if encap == "gue" else "ipproto %d" %
                (4 if kind == "ipip" else 47)), check=True)
            sh("ip -n %s link add t0 type %s local %s remote %s encap %s "
               "encap-sport auto encap-dport %d %s" % (
                   ns, kind, me, peer, encap, port, extra), check=True)
            sh("ip -n %s addr add %s/24 dev t0; ip -n %s link set t0 up" %
               (ns, a, ns), check=True)
        sh("ip netns exec a ping -c2 -W1 10.2.0.2")
        w.reset()
        n = tcp("10.2.0.2")
        sa = dict(w.stat["a"])
        first = sa.pop("first", None)
        out(name, "%.1f MB in 4 s; frames a->b: %s%s" % (
            n / 1e6, sa or "none", "; first dropped: " + first if first
            else ""))
    except Exception as e:
        out(name, "TEST ERROR %r" % e)
    for ns in ("a", "b"):
        sh("ip -n %s link del t0; ip netns exec %s ip fou del port %d" %
           (ns, ns, port))


def bpf_case(w, name, hdr):
    obj = "/run/tnlbpf-%08x.o" % hdr
    rc, o = sh("clang -O2 -g -target bpf -DHDR=0x%08x "
               "-I/usr/include/aarch64-linux-gnu "
               "-I/usr/include/x86_64-linux-gnu -c %s/tnlbpf.c -o %s" %
               (hdr, HERE, obj))
    if rc:
        out(name, "TEST ERROR build: " + o[-200:])
        return
    try:
        for ns in ("a", "b"):
            sh("tc -n %s qdisc add dev tap%s clsact" % (ns, ns), check=True)
            sh("ip netns exec %s tc filter add dev tap%s egress bpf da obj "
               "%s sec tc/encap" % (ns, ns, obj))
            rc, o = sh("ip netns exec %s tc filter show dev tap%s egress" %
                       (ns, ns))
            if "tnlbpf" not in o:
                # older iproute2 names the section by the program
                sh("ip netns exec %s tc filter add dev tap%s egress bpf da "
                   "obj %s program encap" % (ns, ns, obj), check=True)
                sh("ip netns exec %s tc filter add dev tap%s ingress bpf da "
                   "obj %s program decap" % (ns, ns, obj), check=True)
            else:
                sh("ip netns exec %s tc filter add dev tap%s ingress bpf da "
                   "obj %s sec tc/decap" % (ns, ns, obj), check=True)
        w.reset()
        n = tcp("10.1.0.2")
        sa = dict(w.stat["a"])
        first = sa.pop("first", None)
        out(name, "%.1f MB in 4 s; frames a->b: %s%s" % (
            n / 1e6, sa or "none", "; first dropped: " + first if first
            else ""))
    except Exception as e:
        out(name, "TEST ERROR %r" % e)
    for ns in ("a", "b"):
        sh("tc -n %s qdisc del dev tap%s clsact" % (ns, ns))


def main():
    print(os.uname().release, flush=True)
    w = Wire()
    time.sleep(1)
    fou_case(w, "ipip over gue", "ipip", "gue", 5555)
    fou_case(w, "ipip over gue, encap-csum", "ipip", "gue", 5555,
             "encap-csum")
    fou_case(w, "gre over gue", "gre", "gue", 5555)
    fou_case(w, "ipip over fou", "ipip", "fou", 5556)
    bpf_case(w, "bpf udp tunnel, gue header", 0x00040000)
    bpf_case(w, "bpf udp tunnel, mpls label 1000", 0x003e8140)
    bpf_case(w, "bpf udp tunnel, mpls label 0x40000", 0x40000140)
    w.close()
    print("kernel BUG/WARNING lines:", dmesg_bad(), flush=True)


if __name__ == "__main__":
    sys.exit(main())
