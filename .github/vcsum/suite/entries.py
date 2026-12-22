# 2026-12-11.  Places where a frame with a virtio net header enters, and
# the one routine that sends a case and judges it.
from vlib import *


class Entry:
    kind = "eth"          # frames start with Ethernet; "l3" for IFF_TUN
    vsz = 10
    statdev = None
    eobs = None
    pi = False

    def close(self):
        pass


class TunTap(Entry):
    """write() into a tun or tap device."""

    def __init__(self, name, tap=True, vsz=10, pi=False, frags=False,
                 bridge=None, split=None, napi=False, be=False):
        flags = (IFF_TAP if tap else IFF_TUN) | IFF_VNET_HDR
        if not pi:
            flags |= IFF_NO_PI
        if frags:
            flags |= IFF_NAPI | IFF_NAPI_FRAGS
        elif napi:
            flags |= IFF_NAPI
        self.fd = tun_open(name, flags, vsz)
        self.dev = name
        if be:
            # needs CONFIG_TUN_VNET_CROSS_LE; OSError(EINVAL) without
            fcntl.ioctl(self.fd, TUNSETVNETBE, struct.pack("i", 1))
        self.be = be
        self.name = "%s(%s%s%s%s vnet%d%s)" % (
            name, "tap" if tap else "tun", "+pi" if pi else "",
            "+napi_frags" if frags else "+napi" if napi else "",
            "", vsz, " big-endian" if be else "")
        self.dev, self.kind, self.vsz, self.pi = name, \
            "eth" if tap else "l3", vsz, pi
        self.frags, self.split = frags, split
        sh("ip link set %s mtu 9000 up" % name, check=True)
        if bridge:
            sh("ip link set %s master %s" % (name, bridge), check=True)
        self.obs = Cap(name)
        self.statdev = name

    def send(self, vhb, frame, p):
        pre = b""
        if self.pi:
            pre = struct.pack("!HH", 0, p.l3proto if self.kind == "l3"
                              else 0)
        try:
            if self.frags:
                cuts = self.split(frame) if self.split else [14, 40]
                parts, last = [], 0
                for c in cuts:
                    if last < c < len(frame):
                        parts.append(frame[last:c])
                        last = c
                parts.append(frame[last:])
                os.writev(self.fd, [pre + vhb] + parts)
            else:
                os.write(self.fd, pre + vhb + frame)
            return None
        except OSError as e:
            return errname(e)

    def close(self):
        self.obs.close()
        os.close(self.fd)
        sh("ip link del %s" % self.dev)


class Psock(Entry):
    """send() on a packet socket with PACKET_VNET_HDR bound to @dev; the
    observer says what @dev's lower side was handed."""

    def __init__(self, dev, obs, kind="eth", name=None, proto=0,
                 bypass=False, vsz=10):
        self.s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                               socket.htons(proto))
        if vsz == 10:
            self.s.setsockopt(SOL_PACKET, PACKET_VNET_HDR, 1)
        else:
            self.s.setsockopt(SOL_PACKET, PACKET_VNET_HDR_SZ, vsz)
        if bypass:
            self.s.setsockopt(SOL_PACKET, PACKET_QDISC_BYPASS, 1)
        self.s.bind((dev, proto))
        self.dev, self.obs, self.kind, self.vsz = dev, obs, kind, vsz
        self.name = name or "packet socket on %s%s" % (
            dev, " (qdisc bypass)" if bypass else "")

    def send(self, vhb, frame, p):
        try:
            self.s.send(vhb + frame)
            return None
        except OSError as e:
            return errname(e)

    def close(self):
        self.s.close()


def judge(res, ent, cid, desc, p, frame, flags, gso, gso_size, start, off,
          expect, honest=False, outer_th=0, inner_nh=0, is_gso=False,
          hdr_len=0, tag=None, want_outer_csum=False, moved_ok=False,
          vhb=None, obs_off=0, xfail=None,
          outer_only=False):
    """Send one frame through @ent and print ok / not ok against @expect
    (a set of outcome names).  @obs_off: bytes the observer sees in front
    of the frame the sender wrote (a header the device adds), negative
    if the device strips some."""
    tag = tag or frame[-24:]
    if vhb is None:
        vhb = vh(flags, gso, gso_size, start, off, hdr_len, ent.vsz,
                 outer_th, inner_nh, getattr(ent, "be", False))
    ent.obs.drain()
    if ent.eobs:
        ent.eobs.drain()
    before = ethtool_stat(ent.statdev) if ent.statdev else None
    err = ent.send(vhb, frame, p)
    notes = []
    rec = None
    if err:
        got = "DROP"
        notes.append(err)
    else:
        rec = ent.obs.get(0.5, lambda r: tag in r["frame"])
        if rec is None:
            got = "LOST"
        elif rec.get("unrep"):
            got = "UFO"
            notes.append("accepted; the capture socket has no header for UFO")
            rec = None
        elif rec["flags"] & F_NEEDS_CSUM:
            got = "KEEP"
            if (rec["start"], rec["off"]) != (start + obs_off, off):
                notes.append("csum_start %d off %d" % (rec["start"],
                                                       rec["off"]))
                if not moved_ok:
                    got = "KEEP(moved)"
            if is_gso and not rec["gso"]:
                got = "KEEP(gso lost)"
            if rec["gso"]:
                notes.append("gso_type %d gso_size %d" % (rec["gso"],
                                                          rec["gso_size"]))
        elif not flags & F_NEEDS_CSUM:
            got = "PASS"
            f = rec["frame"]
            # a device that adds a header: compare what is behind the
            # link layer header
            if (frame if not obs_off else frame[14:]) not in f:
                got = "PASS(frame changed)"
            if rec["gso"]:
                notes.append("gso_type %d" % rec["gso"])
        else:
            got = "FILL"
            f = rec["frame"]
            pos = start + off + obs_off
            val = struct.unpack("!H", f[pos:pos + 2])[0]
            want = filled_value(frame, start, off)
            if is_gso and len(f) < len(frame) + obs_off:
                # A device that cannot take the GSO type: the stack
                # segmented before the observer.
                got = "SEG"
            elif val != want and not (val == 0xffff and want == 0):
                got = "FILL(value %04x, sum says %04x)" % (val, want)
            if rec["gso"]:
                notes.append("gso_type %d" % rec["gso"])
    d = None
    if before is not None:
        d = ethtool_stat(ent.statdev) - before
        notes.append("rx_csum_sw +%d" % d)
    # A request the entry could not verify, counted, and still partial
    # with the offsets as sent: with the deferred completion (v14) the
    # checksum is completed when the frame is about to reach a device,
    # which is where t_exit.py looks.  Wherever a completed checksum is
    # expected this is the same outcome, later.
    if got == "KEEP" and d == 1 and "FILL" in expect:
        got = "DEFER"
        ok = True
    else:
        ok = got in expect
        if d is not None and d != (1 if got.startswith("FILL") else 0):
            ok = False
            notes.append("COUNTER")
    # What leaves the host: every checksum of an honest packet is right.
    if ent.eobs and honest and rec is not None and p.l4:
        key = frame[p.th:p.th + 2] if p.proto in (6, 17, 136, 33) else None
        segs = ent.eobs.get(all_for=0.25 if is_gso else None, timeout=0.5,
                            pred=lambda r: (tag in r["frame"]) or (
                                is_gso and key and
                                r["frame"][p.th:p.th + 2] == key and
                                r["frame"][:12] == frame[:12]))
        if segs is None:
            segs = []
        elif isinstance(segs, dict):
            segs = [segs]
        if not segs:
            notes.append("egress: nothing")
            ok = False
        else:
            bad, pay = [], 0
            for s in segs:
                f = s["frame"]
                for i, (nh, th, proto, src, dst, n) in enumerate(
                        p.l4[:1] if outer_only else p.l4):
                    if len(src) == 16:
                        n2 = struct.unpack("!H", f[nh + 4:nh + 6])[0] - \
                            (th - nh - 40)
                    else:
                        n2 = struct.unpack("!H", f[nh + 2:nh + 4])[0] - \
                            (th - nh)
                    v = verify_l4(f, (nh, th, proto, src, dst, n2))
                    last = i == len(p.l4) - 1 and not outer_only
                    if v == "ok" or (v == "zero" and not want_outer_csum
                                     and (not last or (i == 0 and p.depth))):
                        pass
                    else:
                        bad.append("%s at %d" % (v, th))
                    if last:
                        pay += n2 - (8 if proto != 6 else
                                     (f[th + 12] >> 4) * 4)
            if bad:
                ok = False
                notes.append("egress: " + ", ".join(sorted(set(bad))))
            else:
                notes.append("egress: %d frame%s, checksums right" % (
                    len(segs), "" if len(segs) == 1 else "s"))
            if is_gso and len(segs) < 2:
                ok = False
                notes.append("egress: not segmented")
            elif is_gso:
                th, n = p.l4[-1][1], p.l4[-1][5]
                want = n - (8 if p.proto != 6 else (frame[th + 12] >> 4) * 4)
                if pay != want:
                    ok = False
                    notes.append("egress: %d payload bytes of %d" % (pay,
                                                                     want))
    res.line(ok, cid, "%s: %s" % (ent.name, desc), "/".join(sorted(expect)),
             got + (" (" + "; ".join(notes) + ")" if notes else ""), xfail)
    return got, rec
