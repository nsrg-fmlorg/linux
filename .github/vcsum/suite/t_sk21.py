#!/usr/bin/env python3
# 2026-12-30.  Places that hand a noted frame on in another form.
# netem corrupt flips a bit on purpose: the checksum that leaves must not
# be taken again over the flipped bit.  A noted frame that is fragmented
# after an edit has the checksum of the edited packet once reassembled.
# A payload an NFQUEUE listener supplies leaves as the listener wrote it.
from t_redo import *
from t_rest import Nfq, NFNL_SUBSYS_QUEUE

COUNT = 50
FRAG_MTU = 100
NFQA_PACKET_HDR, NFQA_VERDICT_HDR, NFQA_PAYLOAD = 1, 2, 10
NFQA_CFG_PARAMS, NFQNL_COPY_PACKET = 2, 2
NFQNL_MSG_PACKET, NFQNL_MSG_VERDICT, NFQNL_MSG_CONFIG = 0, 1, 2
NF_ACCEPT = 1
NFPROTO_IPV4 = 2
FDS = []


def noted(tag):
    """The gue frame of t_redo: a request the entry cannot match to a
    checksum field, so it is completed there and noted."""
    return eth(SHAPES[3][1](tag))


def cleanup():
    """Everything a case of this stage makes.  The qdiscs and the tc
    filters go with the devices."""
    for fd in FDS:
        try:
            os.close(fd)
        except OSError:
            pass
    del FDS[:]
    sh("nft delete table ip sk21")
    for d in ("br0", "tap0", "tap1"):
        sh("ip link del %s" % d)


def bridge_up():
    b = Bridge(2)
    FDS.extend(b.fd)
    return b.fd


def route_up():
    """The setup of t_redo's routed(): tap0 and tap1 are two interfaces
    of this host, which forwards from the first to the second."""
    for name in ("tap0", "tap1"):
        FDS.append(tun_open(name, IFF_TAP | IFF_NO_PI | IFF_VNET_HDR, 10))
    sh("ip link set tap0 address 02:00:00:00:00:02 mtu 9000 up; "
       "ip link set tap1 mtu 9000 up; ip addr add 192.0.2.254/24 dev tap0; "
       "ip addr add 198.51.100.254/24 dev tap1; "
       "ip route replace 192.0.2.2/32 dev tap1; "
       "sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 "
       "net.ipv4.conf.tap0.rp_filter=0 net.ipv4.conf.all.accept_local=1 "
       "net.ipv4.conf.tap0.accept_local=1 "
       "net.ipv4.conf.all.send_redirects=0 "
       "net.ipv4.conf.tap0.send_redirects=0", check=True)
    time.sleep(0.5)
    for _ in range(10):
        sh("ip neigh replace 192.0.2.2 lladdr 02:00:00:00:00:09 dev tap1 "
           "nud permanent")
        if sh("ip neigh show dev tap1 | grep -c PERMANENT")[1] == "1":
            break
        time.sleep(0.5)
    return FDS[-2], FDS[-1]


# ---------------------------------------------------------------- netem

def read_like(fd, ref, field, timeout=1.0):
    """The next frame from @fd that is @ref with at most one byte
    changed, the two bytes at @field not counted.  Returns the frame and
    the positions that differ."""
    end = time.time() + timeout
    while True:
        r, _, _ = select.select([fd], [], [], max(0, end - time.time()))
        if not r:
            return None, None
        d = os.read(fd, 70000)[10:]
        if len(d) != len(ref):
            continue
        diff = [i for i in range(len(ref)) if d[i] != ref[i] and
                i not in (field, field + 1)]
        if len(diff) <= 1:
            return d, diff


def corrupt(res, cid, desc, edit):
    fds = bridge_up()
    rc, o = sh("tc qdisc add dev tap1 root netem corrupt 100%")
    if rc:
        res.skipped(cid, desc, "netem: " + o[-80:])
        return
    seen = judged = hidden = mended = 0
    for i in range(COUNT):
        n, tag = nid()
        p = noted(tag)
        field = p.th + p.co
        ref = bytearray(p.data)
        if edit:
            if i == 0:
                edit_rule("tap0", "ingress", p, tag_pos(p, tag))
            ref[tag_pos(p, tag) + 1] = 0x55
        drain(*fds)
        send(fds[0], p)
        got, diff = read_like(fds[1], bytes(ref), field)
        if got is None:
            continue
        seen += 1
        # A flipped bit in front of the sum, or in the checksum field,
        # says nothing about the checksum.
        if not diff or diff[0] < p.th:
            continue
        judged += 1
        if verify_l4(got, p.l4[-1]) == "ok":
            hidden += 1
        at = diff[0]
        back = got[:at] + bytes(ref[at:at + 1]) + got[at + 1:]
        if verify_l4(back, p.l4[-1]) == "ok":
            mended += 1
    res.line(judged > 0 and hidden == 0, cid, desc,
             "of the frames with the flipped bit in the summed range, 0 "
             "with a checksum that is right for the corrupted bytes",
             "%d sent, %d seen, %d judged, %d with a checksum that hides "
             "the corruption (%d right once the bit is flipped back)" % (
                 COUNT, seen, judged, hidden, mended))


def netem_corrupt(res):
    """netem flips one bit of a noted frame: the checksum is not taken
    again over the flipped bit where the frame leaves."""
    try:
        corrupt(res, "sk21/netem-corrupt", "tap0 -> bridge -> tap1, gue, "
                "netem corrupt 100% on tap1, nothing else writes", False)
    finally:
        cleanup()


def netem_corrupt_after_pedit(res):
    """The same behind an edit that leaves the checksum alone."""
    try:
        corrupt(res, "sk21/netem-corrupt-after-pedit", "tap0 -> bridge -> "
                "tap1, gue, tc pedit on the ingress of tap0 sets a payload "
                "byte, no csum action, then netem corrupt 100% on tap1",
                True)
    finally:
        cleanup()


# ------------------------------------------------------------ fragments

def read_frags(fd, src, dst, timeout=2.0):
    """Collect the IPv4 fragments from @src to @dst and put the packet
    together by offset.  Returns (frame, number of fragments); the frame
    has the headers of the first fragment in front."""
    parts, first, total = {}, None, None
    end = time.time() + timeout
    while True:
        r, _, _ = select.select([fd], [], [], max(0, end - time.time()))
        if not r:
            return None, len(parts)
        d = os.read(fd, 70000)[10:]
        if len(d) < 34 or d[12:14] != b"\x08\x00":
            continue
        ihl = (d[14] & 15) * 4
        tot, _, fo = struct.unpack("!HHH", d[16:22])
        if ihl < 20 or tot < ihl or 14 + tot > len(d) or \
           d[26:30] != src or d[30:34] != dst:
            continue
        off = (fo & 0x1fff) * 8
        parts[off] = d[14 + ihl:14 + tot]
        if off == 0:
            first = d[:14 + ihl]
        if not fo & 0x2000:
            total = off + len(parts[off])
        if first is None or total is None:
            continue
        body = b""
        for o in sorted(parts):
            if o != len(body):
                break
            body += parts[o]
        if len(body) == total:
            return first + body, len(parts)


def frag4(res):
    """A noted frame that is edited and then fragmented: the note cannot
    describe the fragments, so the checksum is taken again before."""
    try:
        fd0, fd1 = route_up()
        sh("ip link set tap1 mtu %d" % FRAG_MTU, check=True)
        for edit in (True, False):
            n, tag = nid()
            p = noted(tag)
            cid = "sk21/frag4" + ("" if edit else "-control")
            desc = "gue forwarded from tap0 to tap1 with an MTU of %d%s, " \
                "the fragments put together" % (
                    FRAG_MTU, ", tc pedit on the ingress of tap0 sets a "
                    "payload byte, no csum action" if edit else
                    ", nothing edits")
            if edit:
                edit_rule("tap0", "ingress", p, tag_pos(p, tag))
            drain(fd0, fd1)
            send(fd0, p)
            got, nfrag = read_frags(fd1, A4[0], A4[1])
            unedit("tap0")
            want = "fragmented, byte %s, every checksum right" % (
                "edited" if edit else "not edited")
            if got is None:
                res.line(False, cid, desc, want,
                         "%d fragments, not a whole packet" % nfrag)
                continue
            alt = tag[:1] + b"\x55" + tag[2:]
            edited = alt in got
            res.line(nfrag > 1 and edited == edit and
                     sums(got, p) == "right", cid, desc, want,
                     "%d fragments, byte %s, checksums %s" % (
                         nfrag, "edited" if edited else "not edited",
                         sums(got, p)),
                     xfail=OPEN if edit and not REDO else None)
    finally:
        cleanup()


def frag6(res):
    """Not reachable: a forwarded IPv6 packet is not fragmented."""
    res.skipped("sk21/frag6", "gue over IPv6 forwarded to a small MTU",
                "ip6_forward() answers a packet above the MTU with Packet "
                "Too Big; ip6_fragment() is for packets of this host, "
                "which a frame from a tap is not.  (routed() and "
                "edit_rule() of t_redo are IPv4 only as well.)")


# -------------------------------------------------------------- nfqueue

def nfq_packets(q, timeout):
    """[(packet id, payload)] of the next message of queue @q."""
    out = []
    end = time.time() + timeout
    while not out:
        r = select.select([q.s], [], [], max(0, end - time.time()))[0]
        if not r:
            break
        b = q.s.recv(65536)
        o = 0
        while o + 16 <= len(b):
            ln, typ = struct.unpack("=IH", b[o:o + 6])
            if ln < 16 or o + ln > len(b):
                break
            if typ == (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET:
                pid, pay = None, b""
                a = o + 20
                while a + 4 <= o + ln:
                    al, at = struct.unpack("=HH", b[a:a + 4])
                    if al < 4 or a + al > o + ln:
                        break
                    at &= 0x3fff
                    if at == NFQA_PACKET_HDR and al >= 8:
                        pid = struct.unpack("!I", b[a + 4:a + 8])[0]
                    elif at == NFQA_PAYLOAD:
                        pay = b[a + 4:a + al]
                    a += (al + 3) & ~3
                if pid is not None:
                    out.append((pid, pay))
            o += (ln + 3) & ~3
    return out


def nfq_verdict(q, pid, payload=None):
    """NF_ACCEPT, with the packet replaced by @payload if given."""
    attrs = struct.pack("=HH", 12, NFQA_VERDICT_HDR) + \
        struct.pack("!II", NF_ACCEPT, pid)
    if payload is not None:
        attrs += struct.pack("=HH", 4 + len(payload), NFQA_PAYLOAD) + \
            payload + bytes(-len(payload) % 4)
    q.msg(NFQNL_MSG_VERDICT, attrs)


def nfqueue(res):
    """A listener that replaces the payload owns the packet, checksum
    field and all: nothing completes the checksum again behind it.  On
    the forward path, since nfqnl_mangle() refuses the bridge family."""
    q = None
    try:
        fd0, fd1 = route_up()
        rc, o = sh("nft 'add table ip sk21; add chain ip sk21 f { type "
                   "filter hook forward priority 0; }; add rule ip sk21 f "
                   "udp dport 6080 queue num 0'")
        if rc:
            for c in ("accept", "mangle"):
                res.skipped("sk21/nfqueue-" + c, "nfqueue", o[-100:])
            return
        q = Nfq(NFPROTO_IPV4)
        q.msg(NFQNL_MSG_CONFIG, struct.pack("=HH", 9, NFQA_CFG_PARAMS) +
              struct.pack("!IB", 0xffff, NFQNL_COPY_PACKET) + b"\0\0\0")
        time.sleep(0.2)
        for mangle in (False, True):
            n, tag = nid()
            p = noted(tag)
            cid = "sk21/nfqueue-" + ("mangle" if mangle else "accept")
            desc = "gue forwarded from tap0 to tap1, queued in the forward " \
                "hook, accepted " + (
                    "with a payload of the same length that has one byte "
                    "in the summed range changed and the checksum field as "
                    "it was" if mangle else "without a payload")
            want = "leaves with the bytes the listener %s from the " \
                "network header on" % ("supplied" if mangle else "saw")
            drain(fd0, fd1)
            send(fd0, p)
            pk = nfq_packets(q, 2.0)
            at = tag_pos(p, tag) + 1 - 14
            if not pk or len(pk[0][1]) <= at:
                res.line(False, cid, desc, want, "not queued" if not pk
                         else "queued with %d bytes" % len(pk[0][1]))
                continue
            pid, new = pk[0]
            if mangle:
                new = new[:at] + b"\x55" + new[at + 1:]
            nfq_verdict(q, pid, new if mangle else None)
            for other, _ in pk[1:]:
                nfq_verdict(q, other)
            got = read_tagged(fd1, tag, timeout=2)
            fld = p.th + p.co
            if got is None:
                how = "not seen"
            elif got[14:] == new:
                how = "the same"
            else:
                how = "differs at byte %d of the packet (checksum field " \
                    "%s, the listener's %s)" % (
                        next((i for i in range(min(len(got) - 14, len(new)))
                              if got[14 + i] != new[i]), -1),
                        got[fld:fld + 2].hex(),
                        new[fld - 14:fld - 12].hex())
            res.line(how == "the same", cid, desc, want, how)
    finally:
        if q is not None:
            q.close()
        cleanup()


def main():
    res = Results("sk21")
    print("# kernel", os.uname().release, "REDO" if REDO else "", flush=True)
    sh("sysctl -qw net.ipv6.conf.all.disable_ipv6=1 "
       "net.ipv6.conf.default.disable_ipv6=1")
    for f in (netem_corrupt, netem_corrupt_after_pedit, frag4, frag6,
              nfqueue):
        try:
            f(res)
        except Exception as e:
            res.line(False, "sk21/error", f.__name__, "runs",
                     "%s: %s" % (type(e).__name__, str(e)[:200]))
            cleanup()
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
