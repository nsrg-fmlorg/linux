#!/usr/bin/env python3
# 2026-12-12.  What completing a checksum again at the exit costs
# (t_redo.py has what it does).  Nothing is judged; the lines are
# measurements.
#
#   wall     frames per second through tap0 -> bridge -> tap1, for a
#            request that is verified (kept partial), one that is not
#            (completed at the entry, noted with the fix) and the same
#            with a tc pedit on the way.  The same Python on every
#            kernel, so the difference between kernels is the kernel's.
#   counted  with the test-only counters (/proc/vnet_test_cnt): how many
#            requests were noted, how many notes an exit saw, what it did
#            with them, and the nanoseconds spent adding the note and in
#            skb_checksum_redo().
#   share    the same counters over the traffic the stack itself makes
#            (legacy/u_nest.py, u_gue.py): how many of its checksum
#            requests end up noted.
import subprocess
from shapes import *
from entries import *
import t_redo

CNT = "/proc/vnet_test_cnt"
HERE = os.path.dirname(os.path.abspath(__file__))


def counters():
    if not os.path.exists(CNT):
        return None
    return {l.split()[0]: int(l.split()[1]) for l in open(CNT)}


def delta(a, b):
    return {k: b[k] - a[k] for k in b}


def burst(b, p, n, start=None, off=None):
    v = vh(F_NEEDS_CSUM, 0, 0, p.th if start is None else start,
           p.co if off is None else off, 0, 10) + p.data
    fd0, fd1 = b.fd[0], b.fd[1]
    t_redo.drain(*b.fd)
    got = 0
    t0 = time.perf_counter()
    for i in range(n):
        os.write(fd0, v)
        if select.select([fd1], [], [], 0.2)[0]:
            os.read(fd1, 70000)
            got += 1
    return n / (time.perf_counter() - t0), got


def main():
    res = Results("rperf")
    print("# kernel", os.uname().release, flush=True)
    sh("sysctl -qw net.ipv6.conf.all.disable_ipv6=1 "
       "net.ipv6.conf.default.disable_ipv6=1")
    b = t_redo.Bridge(2)
    n = int(os.environ.get("RPERF_N", "20000"))
    for size in (64, 1400, 8000):
        for name, f in (
                ("tcp, verified", lambda tag: ippkt(False, 6, tag=tag,
                                                    paylen=size)),
                ("gue, not verified", lambda tag: udp_encap(
                    ippkt(False, 6, tag=tag, paylen=size), t_redo.GUE, 6080,
                    teb=False, csum=False))):
            for edit in (False, True):
                tag = b"T0000001"
                p = eth(f(tag))
                if edit:
                    t_redo.edit_rule("tap1", "egress", p,
                                     t_redo.tag_pos(p, tag))
                c0 = counters()
                best = 0
                for _ in range(3):
                    r, got = burst(b, p, n)
                    best = max(best, r)
                c1 = counters()
                t_redo.unedit("tap1")
                extra = ""
                if c0 is not None and "redo_noted" in c1:
                    d = delta(c0, c1)
                    extra = "; noted %d (%.0f ns each), seen at an exit %d " \
                        "(%.0f ns each): same %d, written %d, dropped %d" % (
                            d["redo_noted"], d["redo_note_ns"] /
                            max(1, d["redo_noted"]), d["redo_exit"],
                            d["redo_exit_ns"] / max(1, d["redo_exit"]),
                            d["redo_same"], d["redo_written"],
                            d["redo_forgot"])
                print("perf   rperf:wall/%s/%d bytes%s | %d frames, best of "
                      "3 | %.0f frames/s%s" % (
                          name, size, "/pedit" if edit else "", n, best,
                          extra), flush=True)
    b.close()
    c0 = counters()
    if c0 is not None and "redo_noted" in c0:
        for script in ("u_nest.py", "u_gue.py"):
            c0 = counters()
            try:
                subprocess.run([sys.executable, HERE + "/legacy/" + script],
                               capture_output=True, text=True, timeout=900)
            except subprocess.TimeoutExpired:
                pass
            sh("ip -all netns del")
            d = delta(c0, counters())
            print("perf   rperf:share/%s | frames with a checksum request "
                  "%d: kept partial %d, tunnel gso ok %d (behind a header "
                  "that is not followed %d), completed at the entry %d, of "
                  "those noted %d; notes seen at an exit %d" % (
                      script, d["partial"], d["partial"] - d["fill"] -
                      d["drop_gso"], d["tnl_gso_ok"], d["tnl_unknown_ok"],
                      d["fill"], d["redo_noted"], d["redo_exit"]),
                  flush=True)
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
