#!/usr/bin/env python3
# 2026-12-11.  Sashiko v13, patch 9: the GENEVE GRO hint.
#
#   a --- wire --- b --- wire --- c
#
# a and c talk TCP over VXLAN inside GENEVE; the GENEVE devices have the
# GRO hint.  b only routes, but has a GENEVE socket with the hint on 6081
# and a tap with NAPI towards a, so GRO there puts the doubly encapsulated
# packets together.  Its tap towards c has the tunnel offloads, like a
# guest with VIRTIO_NET_F_GUEST_UDP_TUNNEL_GSO: what b forwards is read
# from it with a tunnel virtio header and written into c's tap, where the
# ingress validation of the kernel under test sees it.
import threading
from lib13 import *

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from u_nest import TUN_F, SRV, CLI

IFF_NAPI = 0x0010


class Net:
    def __init__(self):
        for ns in "abc":
            sh("ip netns add %s" % ns, check=True)
            sh("ip -n %s link set lo up" % ns)
        self.fd = {}
        for dev, ns, ip, extra in (("tapa", "a", "10.1.0.1/24", 0),
                                   ("tapb1", "b", "10.1.0.2/24", IFF_NAPI),
                                   ("tapb2", "b", "10.5.0.1/24", 0),
                                   ("tapc", "c", "10.5.0.2/24", 0)):
            self.fd[dev] = tun(dev, IFF_TAP | IFF_NO_PI | IFF_VNET_HDR | extra,
                               offload=TUN_F)
            sh("ip link set %s netns %s" % (dev, ns), check=True)
            sh("ip -n %s addr add %s dev %s; ip -n %s link set %s up" %
               (ns, ip, dev, ns, dev), check=True)
        # tun runs its NAPI once per write: without a flush timeout GRO
        # never has two frames to put together.
        sh("ip netns exec b sh -c 'echo 1000000 > /sys/class/net/tapb1/gro_flush_timeout; "
           "echo 4 > /sys/class/net/tapb1/napi_defer_hard_irqs'")
        sh("ip -n a route add 10.5.0.0/24 via 10.1.0.2")
        sh("ip -n c route add 10.1.0.0/24 via 10.5.0.1")
        sh("ip netns exec b sysctl -qw net.ipv4.ip_forward=1")
        self.stat = {}
        self.stop = False
        self.th = [threading.Thread(target=self.pump, args=p) for p in
                   (("tapa", "tapb1"), ("tapb1", "tapa"), ("tapb2", "tapc"),
                    ("tapc", "tapb2"))]
        for t in self.th:
            # 2026-12-22: an exception in main() must not leave the
            # process waiting on these, which showed as a timeout only
            t.daemon = True
            t.start()

    def pump(self, src, dst):
        st = self.stat.setdefault(src, {})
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
            if gso & 0x60 and "first" not in st:
                outer_th, inner_nh = struct.unpack("<HH", f[20:24])
                st["first"] = "csum_start %d outer_th %d inner_nh %d, %d bytes" % (
                    struct.unpack("<H", f[6:8])[0], outer_th, inner_nh,
                    len(f) - VHDR_LEN)

    def close(self):
        self.stop = True
        for t in self.th:
            t.join()
        sh("ip netns del a; ip netns del b; ip netns del c")


def main():
    print(os.uname().release, flush=True)
    n = Net()
    here = os.path.dirname(os.path.abspath(__file__))
    for hint in (False, True):
        for ns, me, peer in (("a", "1", "10.5.0.2"), ("c", "2", "10.1.0.1")):
            if hint:
                sh("ip netns exec %s python3 %s/mkgeneve.py g0 7 %s 6081" %
                   (ns, here, peer), check=True)
            else:
                sh("ip -n %s link add g0 type geneve id 7 remote %s dstport 6081" %
                   (ns, peer), check=True)
            sh("ip -n %s addr add 10.2.0.%s/24 dev g0; ip -n %s link set g0 up" %
               (ns, me, ns), check=True)
            other = "2" if me == "1" else "1"
            sh("ip -n %s link add v0 type vxlan id 8 local 10.2.0.%s remote 10.2.0.%s dstport 4789" %
               (ns, me, other), check=True)
            sh("ip -n %s addr add 10.3.0.%s/24 dev v0; ip -n %s link set v0 up" %
               (ns, me, ns), check=True)
        if hint:
            sh("ip netns exec b python3 %s/mkgeneve.py gb 0 external 6081" % here,
               check=True)
            sh("ip -n b link set gb up", check=True)
        sh("ip netns exec a ping -c2 -W1 10.3.0.2")
        for d in n.stat.values():
            d.clear()
        T = "/sys/kernel/tracing"
        FN = ["geneve_gro_receive", "skb_gro_receive", "__skb_gso_segment",
              "skb_udp_tunnel_segment"]
        sh("mount -t tracefs none %s 2>/dev/null; echo 0 > %s/function_profile_enabled; "
           "echo '%s' > %s/set_ftrace_filter; echo 1 > %s/function_profile_enabled" %
           (T, T, " ".join(FN), T, T))
        srv = subprocess.Popen(["ip", "netns", "exec", "c", "python3", "-c", SRV,
                                "10.3.0.2"], stdout=subprocess.PIPE, text=True)
        time.sleep(0.5)
        try:
            subprocess.run(["ip", "netns", "exec", "a", "python3", "-c", CLI,
                            "10.3.0.2"], timeout=20)
        except subprocess.TimeoutExpired:
            pass
        try:
            got = int(srv.communicate(timeout=8)[0].strip() or 0)
        except subprocess.TimeoutExpired:
            srv.kill()
            got = 0
        sh("echo 0 > %s/function_profile_enabled" % T)
        cnt = dict.fromkeys(FN, 0)
        for f in os.listdir(T + "/trace_stat"):
            for line in open(T + "/trace_stat/" + f):
                w = line.split()
                if len(w) > 1 and w[0] in cnt and w[1].isdigit():
                    cnt[w[0]] += int(w[1])
        st = dict(n.stat.get("tapb2", {}))
        first = st.pop("first", None)
        sw = sh("ip netns exec b ethtool -S tapb1 2>/dev/null | awk '/rx_csum_sw/{print $2}'")[1]
        cnt["rx_csum_sw of the router's tap (since it was created)"] = int(sw) if sw.isdigit() else -1
        out("vxlan in geneve through a router, %s" %
            ("GRO hint on a, b and c" if hint else "no GRO hint"),
            "%.1f MB in 4 s; frames b->c: %s%s; calls on the host: %s" % (
                got / 1e6, st or "none",
                "; first tunnel GSO frame: " + first if first else "",
                ", ".join("%s %d" % kv for kv in cnt.items())))
        for ns in "abc":
            sh("ip -n %s link del v0; ip -n %s link del g0; ip -n %s link del gb" %
               (ns, ns, ns))
    n.close()
    print("kernel BUG/WARNING lines:", dmesg_bad(), flush=True)


if __name__ == "__main__":
    sys.exit(main())
