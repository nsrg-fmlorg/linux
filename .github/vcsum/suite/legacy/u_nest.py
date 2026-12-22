#!/usr/bin/env python3
# 2026-12-11.  Sashiko v13, patch 9: tunnel GSO packets the stack itself
# makes.  Two network namespaces, each with a tap that has the tunnel
# offloads (as a guest with VIRTIO_NET_F_GUEST/HOST_UDP_TUNNEL_GSO); this
# program is the wire: what it reads from one tap, virtio header included,
# it writes into the other.  A write that fails with EINVAL is a frame the
# receiving side's ingress validation dropped.
#
# TCP is run through: one tunnel on its IANA port (control), GENEVE on
# 4789, VXLAN on 6081, VXLAN-GPE on 4789, VXLAN in VXLAN, GENEVE in VXLAN.
import threading
from lib13 import *

TUN_F = 0x01 | 0x02 | 0x04 | 0x20 | 0x40 | 0x80 | 0x100   # CSUM TSO4 TSO6 USO4 USO6 UDP_TUNNEL_GSO(_CSUM)


class Wire:
    def __init__(self):
        self.fd = {}
        for ns in ("a", "b"):
            sh("ip netns add %s" % ns, check=True)
            self.fd[ns] = tun("tap" + ns, IFF_TAP | IFF_NO_PI | IFF_VNET_HDR,
                              offload=TUN_F)
            sh("ip link set tap%s address 02:00:00:00:00:0%s" %
               (ns, "1" if ns == "a" else "2"))
            sh("ip link set tap%s netns %s" % (ns, ns), check=True)
            ip = "10.1.0.%s/24" % ("1" if ns == "a" else "2")
            sh("ip -n %s addr add %s dev tap%s; ip -n %s link set tap%s up; "
               "ip -n %s link set lo up" % (ns, ip, ns, ns, ns, ns), check=True)
        self.stat = {"a": {}, "b": {}}
        self.stop = False
        self.th = [threading.Thread(target=self.pump, args=(s, d))
                   for s, d in (("a", "b"), ("b", "a"))]
        for t in self.th:
            t.start()

    def pump(self, src, dst):
        st = self.stat[src]
        while not self.stop:
            r, _, _ = select.select([self.fd[src]], [], [], 0.2)
            if not r:
                continue
            f = os.read(self.fd[src], 70000)
            gso = f[1]
            k = "tnl-gso" if gso & 0x60 else "gso" if gso else "plain"
            try:
                os.write(self.fd[dst], f)
                st[k + " ok"] = st.get(k + " ok", 0) + 1
            except OSError as e:
                kk = k + " " + errno.errorcode[e.errno]
                st[kk] = st.get(kk, 0) + 1
                if "first" not in st:
                    outer_th, inner_nh = struct.unpack("<HH", f[20:24])
                    st["first"] = "gso_type %#x csum_start %d outer_th %d inner_nh %d len %d" % (
                        gso, struct.unpack("<H", f[6:8])[0], outer_th,
                        inner_nh, len(f) - VHDR_LEN)

    def reset(self):
        self.stat["a"].clear()
        self.stat["b"].clear()

    def close(self):
        self.stop = True
        for t in self.th:
            t.join()
        sh("ip netns del a; ip netns del b")


SRV = ("import socket,sys;s=socket.socket();s.setsockopt(1,2,1);s.bind((sys.argv[1],5001));"
       "s.listen(1);c,_=s.accept();n=0\n"
       "while True:\n d=c.recv(1<<20)\n if not d: break\n n+=len(d)\nprint(n)")
CLI = ("import socket,sys,time;s=socket.socket();s.settimeout(5);s.connect((sys.argv[1],5001));"
       "t=time.time();n=0;b=bytes(1<<16)\n"
       "try:\n while time.time()-t<4 and n<(64<<20): n+=s.send(b)\nexcept Exception as e: pass\n"
       "s.close()")


def tcp(dst):
    srv = subprocess.Popen(["ip", "netns", "exec", "b", "python3", "-c", SRV, dst],
                           stdout=subprocess.PIPE, text=True)
    time.sleep(0.5)
    try:
        subprocess.run(["ip", "netns", "exec", "a", "python3", "-c", CLI, dst],
                       timeout=20)
    except subprocess.TimeoutExpired:
        pass
    try:
        o = srv.communicate(timeout=8)[0].strip()
    except subprocess.TimeoutExpired:
        srv.kill()
        o = "0"
    return int(o or 0)


def tunnel(ns, name, kind, me, peer, vni, addr, extra=""):
    if kind == "vxlan":
        sh("ip -n %s link add %s type vxlan id %d local %s remote %s %s" %
           (ns, name, vni, me, peer, extra), check=True)
    elif kind == "gpe":
        # VXLAN-GPE exists only in collect-metadata mode: the VNI and the
        # remote come from the route.
        sh("ip -n %s link add %s type vxlan gpe external %s" %
           (ns, name, extra), check=True)
    elif kind == "bareudp":
        # no tunnel header: the IP header is right behind the UDP header
        sh("ip -n %s link add %s type bareudp %s ethertype ipv4" %
           (ns, name, extra), check=True)
    else:
        sh("ip -n %s link add %s type geneve id %d remote %s %s" %
           (ns, name, vni, peer, extra), check=True)
    sh("ip -n %s addr add %s dev %s; ip -n %s link set %s up" %
       (ns, addr, name, ns, name), check=True)
    if kind in ("gpe", "bareudp"):
        net = addr.rsplit(".", 1)[0] + ".0/24"
        sh("ip -n %s route replace %s encap ip id %d dst %s dev %s" %
           (ns, net, vni, peer, name), check=True)


def case(w, name, layers):
    """layers: list of (kind, extra) from the outermost tunnel inwards."""
    under = ("10.1.0.1", "10.1.0.2")
    devs = []
    try:
        for i, (kind, extra) in enumerate(layers):
            net = "10.%d.0" % (2 + i)
            for ns, me, peer in (("a", under[0], under[1]),
                                 ("b", under[1], under[0])):
                tunnel(ns, "t%d" % i, kind, me, peer, 7 + i,
                       "%s.%s/24" % (net, "1" if ns == "a" else "2"), extra)
            devs.append("t%d" % i)
            under = (net + ".1", net + ".2")
        sh("ip netns exec a ping -c2 -W1 %s" % under[1])
        w.reset()
        n = tcp(under[1])
        sa = dict(w.stat["a"])
        first = sa.pop("first", None)
        out(name, "%.1f MB in 4 s; frames a->b: %s%s" % (
            n / 1e6, sa or "none", "; first dropped: " + first if first else ""))
    except Exception as e:
        out(name, "TEST ERROR %r" % e)
    for d in ("t2", "t1", "t0"):
        sh("ip -n a link del %s; ip -n b link del %s" % (d, d))


def main():
    print(os.uname().release, flush=True)
    w = Wire()
    time.sleep(1)
    case(w, "no tunnel (control)", [])
    case(w, "vxlan on 4789 (control)", [("vxlan", "dstport 4789")])
    case(w, "geneve on 6081 (control)", [("geneve", "dstport 6081")])
    case(w, "vxlan on 8472", [("vxlan", "dstport 8472")])
    case(w, "geneve on 4789", [("geneve", "dstport 4789")])
    case(w, "vxlan on 6081", [("vxlan", "dstport 6081")])
    if sh("zcat /proc/config.gz | grep -q '^CONFIG_LWTUNNEL=y'")[0] == 0:
        case(w, "vxlan-gpe on 4789", [("gpe", "dstport 4789")])
        case(w, "vxlan-gpe on 4790", [("gpe", "dstport 4790")])
    case(w, "vxlan-gbp on 4789", [("vxlan", "dstport 4789 gbp")])
    case(w, "vxlan-gbp on 8472", [("vxlan", "dstport 8472 gbp")])
    if sh("zcat /proc/config.gz | grep -q '^CONFIG_BAREUDP=y'")[0] == 0 and \
            sh("zcat /proc/config.gz | grep -q '^CONFIG_LWTUNNEL=y'")[0] == 0:
        case(w, "bareudp on 6635", [("bareudp", "dstport 6635")])
    case(w, "vxlan (4789) in vxlan (4789)", [("vxlan", "dstport 4789"),
                                             ("vxlan", "dstport 4789")])
    case(w, "geneve (6081) in vxlan (4789)", [("vxlan", "dstport 4789"),
                                              ("geneve", "dstport 6081")])
    case(w, "vxlan (4789) in geneve (6081)", [("geneve", "dstport 6081"),
                                              ("vxlan", "dstport 4789")])
    case(w, "vxlan (8472) in vxlan (4789)", [("vxlan", "dstport 4789"),
                                             ("vxlan", "dstport 8472")])
    w.close()
    print("kernel BUG/WARNING lines:", dmesg_bad(), flush=True)


if __name__ == "__main__":
    sys.exit(main())
