#!/usr/bin/env python3
# 2026-12-17.  Review of v14r2, finding 1: a bond or team gets a port of
# its own type that builds no Ethernet header (legacy/u_same.py).  Judged
# as t_race.py judges: a frame that is still CHECKSUM_PARTIAL when it is
# read from the tun port was validated as Ethernet, and the port carries
# L3.
#
# Without arguments: the scenarios that need no kernel change.
# With DELAY=1: those that need legacy dbg-delay.diff (a frame with mark
# 0xdead0001 waits 400 ms between validation and transmit).
# With DELAY=2: the one that needs dbg-delay2.diff on top.
import subprocess
from vlib import *

HERE = os.path.dirname(os.path.abspath(__file__))
PLAIN = [("same-team-qdisc", "a qdisc on a team holds frames across the "
          "add of a same-type tun port", {}),
         ("same-bond-qdisc", "the same for a bond", {}),
         ("same-stack-qdisc", "a qdisc on a team over a bond holds frames "
          "across the add of a same-type tun slave to the bond", {}),
         ("nest-team-team-qdisc", "a qdisc on a team holds frames across "
          "the add of a team that holds a same-type tun port", {}),
         ("nest-team-bond-qdisc", "the same, a bond inside a team", {}),
         ("nest-bond-team-qdisc", "the same, a team inside a bond", {}),
         ("nest-bond-bond-qdisc", "the same, a bond inside a bond", {}),
         ("nat-team-same", "team, a same-type tun port comes and goes "
          "under two senders", {"SECS": os.environ.get("SECS", "15")}),
         ("nat-bond-same", "the same for a bond",
          {"SECS": os.environ.get("SECS", "15")})]
DELAYED = [("same-team-dly", "team over veth, frame between validation "
            "and xmit while a same-type tun port is added", {}),
           ("same-team-first-dly", "the same, the tun port is the first",
            {}),
           ("same-bond-dly", "bond over veth, the same", {}),
           ("same-bond-first-dly", "bond, the tun slave is the first", {}),
           ("same-bond-tlb-dly", "bond in balance-tlb, the slave is a "
            "macvlan on the tun device", {}),
           ("same-bond-tlb-bypass-dly", "the same, a PACKET_QDISC_BYPASS "
            "sender validates while the add waits for another", {})]

DELAYED2 = [("same-team-dequeued-dly", "team, a frame leaves the qdisc "
             "between the add's wait and its reset", {})]

BAD = (re.compile(r"on tunT[^;\[]*?:[^;\[]*PARTIAL"),
       re.compile(r"read from tunT: [^\]]*PARTIAL"),
       re.compile(r"still partial: (?!none)"),
       re.compile(r"TEST ERROR"))


def main():
    delay = os.environ.get("DELAY") in ("1", "2")
    res = Results("samedelay" if delay else "same")
    print("# kernel", os.uname().release, flush=True)
    for name, desc, env in (DELAYED2 if os.environ.get("DELAY") == "2"
                            else DELAYED if delay else PLAIN):
        e = dict(os.environ, ONLY=name, **env)
        try:
            r = subprocess.run([sys.executable, HERE + "/legacy/u_same.py"],
                               env=e, capture_output=True, text=True,
                               timeout=600)
            lines = [l for l in (r.stdout + r.stderr).splitlines()
                     if l.strip()][1:]
        except subprocess.TimeoutExpired:
            lines = ["TEST ERROR: timeout"]
        lines = [l for l in lines if not l.startswith("kernel BUG")]
        if not lines:
            lines = ["TEST ERROR: no output"]
        for i, l in enumerate(lines):
            bad = [b.pattern for b in BAD if b.search(l)]
            res.line(not bad, "%s%s" % (name, "/%d" % i if len(lines) > 1
                                        else ""), desc,
                     "nothing partial on the tun port",
                     re.sub(r"\s+", " ", l)[:600])
        sh("ip -all netns del; for d in t0 b0 t1 b1 n0 tdly0 mv0 e0 tunT hold0; do ip link "
           "del $d; done")
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
