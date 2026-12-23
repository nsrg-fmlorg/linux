#!/usr/bin/env python3
# 2026-12-24.  The frame of a report to netdev of 2026-12-23 (a reply to
# the v14 cover letter): VIRTIO_NET_HDR_F_NEEDS_CSUM with csum_start
# inside the IPv4 header, csum_offset 0, on two IPv4 fragments of
# protocol 253 with 8 bytes each, sent through Open vSwitch: a veth
# whose peer is a port of br-int, a conntrack action there (which
# reassembles), a patch port to br-tun, VXLAN out of a veth whose peer
# is in another namespace.
#
# Nothing is judged.  Every case prints what was seen, to be compared
# between a kernel without the series and one with it:
#   was the write accepted
#   what the OVS port was handed: still CHECKSUM_PARTIAL, and the IPv4
#   header against the one sent
#   how often queue_userspace_packet() ran
#   what left in the tunnel, the inner IPv4 header against the one sent
#   the datapath flows
#
# Without ovs-vswitchd the same frames are forwarded by this host with
# conntrack loaded (nf_defrag_ipv4 reassembles) and leave by a veth;
# the lines say so.
from vlib import *
import t_rest as T

D = "/run/ovs-erwan"
SRC, DST = A4[2], A4[3]
N = [700000]


def nid():
    N[0] += 1
    return N[0]


def frames(n, frag, dst):
    a, b = b"E%06da" % n, b"E%06db" % n
    mac = DST_MAC + SRC_MAC + struct.pack("!H", 0x0800)
    if frag:
        return [mac + ip4hdr(SRC, dst, 253, 8, frag=0x2000) + a,
                mac + ip4hdr(SRC, dst, 253, 8, frag=0x0001) + b], (a, b)
    return [mac + ip4hdr(SRC, dst, 253, 16) + a + b], (a, b)


def hdrdiff(sent, got):
    if len(got) < 20:
        return "short"
    d = ["%d: %02x->%02x" % (i, sent[i], got[i]) for i in range(20)
         if sent[i] != got[i]]
    return "as sent" if not d else "byte " + ", ".join(d)


def ovs_up():
    if sh("which ovs-vswitchd ovsdb-server ovs-vsctl")[0]:
        return "no Open vSwitch programs"
    os.makedirs(D, exist_ok=True)
    for k in ("OVS_RUNDIR", "OVS_LOGDIR", "OVS_DBDIR", "OVS_SYSCONFDIR"):
        os.environ[k] = D
    cmds = (
        "ovsdb-tool create %s/conf.db /usr/share/openvswitch/"
        "vswitch.ovsschema" % D,
        "ovsdb-server %s/conf.db --remote=punix:%s/db.sock --pidfile "
        "--detach --no-chdir --log-file" % (D, D),
        "ovs-vsctl --no-wait init",
        "ovs-vswitchd --pidfile --detach --no-chdir --log-file",
        "ovs-vsctl add-br br-int -- add-br br-tun",
        "ovs-vsctl add-port br-int ga -- add-port br-int gt",
        "ovs-vsctl add-port br-int pi -- set interface pi type=patch "
        "options:peer=pt -- add-port br-tun pt -- set interface pt "
        "type=patch options:peer=pi",
        "ovs-vsctl add-port br-tun vx0 -- set interface vx0 type=vxlan "
        "options:remote_ip=10.99.0.2 options:key=42",
        "ovs-ofctl del-flows br-int",
        "ovs-ofctl add-flow br-int 'table=0,priority=10,ip,"
        "actions=ct(table=1)'",
        "ovs-ofctl add-flow br-int 'table=1,priority=10,actions=output:pi'",
        "ovs-ofctl del-flows br-tun",
        "ovs-ofctl add-flow br-tun 'in_port=pt,actions=output:vx0'",
    )
    for c in cmds:
        rc, o = sh(c)
        if rc:
            return "%s: %s" % (c.split()[0], o[-200:])
    return None


def ovs_down():
    for p in ("ovs-vswitchd", "ovsdb-server"):
        try:
            os.kill(int(open("%s/%s.pid" % (D, p)).read()), 15)
        except (OSError, ValueError):
            pass
    time.sleep(0.5)
    sh("ip link del br-int; ip link del br-tun; ip link del vxlan_sys_4789; "
       "ip link del ovs-system")


def flows():
    rc, o = sh("ovs-appctl dpctl/dump-flows")
    ls = [re.sub(r"(recirc_id|packets|bytes|used|ufid)[:=]?\S*,? ?", "", l)
          for l in o.splitlines() if "eth_type(0x0806)" not in l and
          "ipv6" not in l]
    return " || ".join(l.strip()[:260] for l in ls[:4]) or "none"


def control(res, ovs, ents, eg, eg_off, dst):
    # No checksum request: what the path does with a frame nobody
    # touches.  Without this nothing below can be told from a path
    # that forwards nothing.
    for ename, send, ecap in ents:
        for frag in (True, False):
            n = nid()
            fs, (a, b) = frames(n, frag, dst)
            key = b"%05d" % (n % 100000)
            eg.drain()
            errs = [send(vh(0, 0, 0, 0, 0, 0, 10) + f) or "ok" for f in fs]
            out = eg.get(all_for=1.0, pred=lambda r: key in r["frame"])
            egs = ["%d bytes, ip header %s" % (
                len(r["frame"][eg_off:]),
                hdrdiff(fs[0][14:34], r["frame"][eg_off:eg_off + 20]))
                for r in out]
            res.line(True, "erwan/control/%s/%s" % (
                ename, "2 fragments" if frag else "not fragmented"),
                "%s, no checksum request" % ename, "recorded",
                "write %s | left: %s%s" % (
                    ", ".join(errs), "; ".join(egs) or "nothing",
                    " | flows: " + flows() if ovs else ""))
    if ovs:
        for c in ("ovs-appctl dpctl/show", "ovs-ofctl dump-flows br-int",
                  "ovs-ofctl dump-flows br-tun", "ovs-appctl dpctl/dump-flows",
                  "ovs-appctl upcall/show",
                  "tail -n 25 %s/ovs-vswitchd.log" % D):
            rc, o = sh(c)
            print("#   $ %s (rc %d)" % (c, rc))
            for l in o.splitlines()[:40]:
                print("#     " + l[:300])
        sys.stdout.flush()


def cases(res, ovs, ents, eg, eg_off, dst):
    for ename, send, ecap in ents:
        for frag in (True, False):
            for start in (14, 20, 22, 23, 24, 26, 30, 33, 34):
                if ovs:
                    sh("ovs-appctl dpctl/del-flows")
                    sh("ovs-appctl revalidator/purge")
                for rnd in ("first", "again"):
                    n = nid()
                    fs, (a, b) = frames(n, frag, dst)
                    key = b"%05d" % (n % 100000)
                    ecap.drain()
                    eg.drain()
                    errs = []

                    def act():
                        for f in fs:
                            errs.append(send(vh(F_NEEDS_CSUM, 0, 0, start, 0,
                                                0, 10) + f) or "ok")
                        time.sleep(0.3)

                    up = T.kprobe_count("queue_userspace_packet", act) \
                        if ovs else None
                    if not ovs:
                        act()
                    seen = ecap.get(all_for=0.3,
                                    pred=lambda r: key in r["frame"])
                    out = eg.get(all_for=0.5,
                                 pred=lambda r: key in r["frame"])
                    ent = []
                    for i, r in enumerate(seen):
                        ent.append("%s, ip header %s" % (
                            "PARTIAL start %d offset %d" % (r["start"],
                                                            r["off"])
                            if r["flags"] & F_NEEDS_CSUM else "complete",
                            hdrdiff(fs[min(i, len(fs) - 1)][14:34],
                                    r["frame"][14:34])))
                    egs = []
                    for r in out:
                        f = r["frame"][eg_off:]
                        egs.append("%d bytes, ip header %s (%s)" % (
                            len(f), hdrdiff(fs[0][14:34], f[:20]),
                            f[:20].hex()))
                    res.line(True, "erwan/%s/%s/start%d/%s" % (
                        ename, "2 fragments" if frag else "not fragmented",
                        start, rnd),
                        "%s, protocol 253, %s, NEEDS_CSUM csum_start %d "
                        "csum_offset 0, sent %s" % (
                            ename, "2 fragments of 8 bytes" if frag else
                            "one packet of 16 bytes", start,
                            "after the flows were deleted" if rnd == "first"
                            else "again"), "recorded",
                        "write %s | handed to the port: %s | %s"
                        "left: %s%s" % (
                            ", ".join(errs),
                            "; ".join(ent) or "nothing",
                            "queue_userspace_packet ran %d times | " % up
                            if ovs else "",
                            "; ".join(egs) or "nothing",
                            " | flows: " + flows() if ovs else ""))


def main():
    res = Results("erwan")
    print("# kernel", os.uname().release, flush=True)
    sh("sysctl -qw net.ipv6.conf.all.disable_ipv6=1 "
       "net.ipv6.conf.default.disable_ipv6=1")
    sh("ip netns add far; ip link add ta type veth peer name tb netns far; "
       "ip addr add 10.99.0.1/24 dev ta; ip link set ta up; "
       "ip -n far addr add 10.99.0.2/24 dev tb; ip -n far link set tb up; "
       "ip -n far link set lo up", check=True)
    mac = sh("ip -n far -o link show tb")[1].split("link/ether ")[1].split()[0]
    sh("ip neigh replace 10.99.0.2 lladdr %s dev ta nud permanent" % mac,
       check=True)
    sh("ip link add ga type veth peer name gb; ip link set ga up; "
       "ip link set gb up", check=True)
    sh("ethtool -K ga gro off; ethtool -K gb gro off")
    fdt = tun_open("gt", IFF_TAP | IFF_NO_PI | IFF_VNET_HDR, 10)
    sh("ip link set gt up", check=True)
    why = ovs_up()
    ovs = why is None
    print("#   forwarding: %s" % (
        "Open vSwitch (%s), br-int with ct(), patch port, br-tun, vxlan" %
        sh("ovs-vswitchd --version")[1].splitlines()[0] if ovs else
        "NOT Open vSwitch (%s): this host routes, with conntrack loaded" %
        why), flush=True)
    dst = DST
    eg_off = 14 + 20 + 8 + 8 + 14
    if not ovs:
        ovs_down()
        dst = socket.inet_aton("10.99.0.2")
        eg_off = 14
        sh("ip link set ga address 02:00:00:00:00:02; ip link set gt "
           "address 02:00:00:00:00:02; ip addr add 198.51.100.254/24 dev "
           "ga; ip addr add 198.51.101.254/24 dev gt; sysctl -qw "
           "net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 "
           "net.ipv4.conf.ga.rp_filter=0 net.ipv4.conf.gt.rp_filter=0",
           check=True)
        sh("nft add table ip erwan; nft 'add chain ip erwan pre { type "
           "filter hook prerouting priority -150; }'; nft add rule ip erwan "
           "pre ct state new counter", check=True)
    time.sleep(1)
    s = T.psock("gb")

    def tapw(d):
        try:
            os.write(fdt, d)
            return None
        except OSError as e:
            return errname(e)

    cga, cgt, eg = Cap("ga"), Cap("gt"), Cap("ta", outgoing=True)
    ents = (("packet socket on a veth", lambda d: T.ssend(s, d), cga),
            ("tap", tapw, cgt))
    control(res, ovs, ents, eg, eg_off, dst)
    cases(res, ovs, ents, eg, eg_off, dst)
    s.close()
    os.close(fdt)
    if ovs:
        ovs_down()
    sh("nft delete table ip erwan; ip link del ga; ip link del gt; "
       "ip link del ta; ip netns del far")
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
