#!/usr/bin/env python3
# 2026-12-11.  A frame validated under one device type and sent under
# another (Sashiko v12 p4, v13 p4 and p5).  The scenarios are those of
# legacy/u_race.py, written for the v13 review; this stage runs them one
# by one and judges each printed line:
#
#   fail  a frame is still CHECKSUM_PARTIAL on the tun port (it was
#         validated as Ethernet, the port carries L3)
#   fail  a frame is CHECKSUM_PARTIAL on the Ethernet port with its
#         network header at 0 (it was validated as L3)
#   fail  a GSO burst left frames that are not well-formed pieces
#
# Without arguments: the scenarios that need no kernel change (a plug
# qdisc holds frames, the send buffer parks senders, and loops that
# change the type while two senders run).
# With DELAY=1: the scenarios that need legacy dbg-delay.diff in the
# kernel (a team named tdly*, a bond named bdly*, frames with mark
# 0xdead0001 sleep at chosen points).  Optional: the patch is test-only.
import subprocess
from vlib import *

HERE = os.path.dirname(os.path.abspath(__file__))
PLAIN = [("qdisc", "v13-p4/p5 qdisc holds frames across a team type "
          "change", {}),
         ("parkbond", "v13-p4 sender parked across a bond type change", {}),
         ("tunsetlink", "v13-p4 sender parked across TUNSETLINK", {}),
         ("trans-team", "v13-p4 senders during a team port add", {}),
         ("trans-bond", "v13-p4 senders during a bond slave add", {}),
         ("trans-gso", "v13-p5 GSO during a team port add", {}),
         ("str-team", "v13-p5 frame between validation and xmit, team", {}),
         ("str-bond-eth", "v13-p5 bond_ether_setup()", {}),
         ("str-bond-tun", "v13-p5 bond_setup_by_slave()",
          {"T_ENSLAVE": "0.50"}),
         ("nat-team", "v12-p4 team type changes under two senders",
          {"SECS": os.environ.get("SECS", "15")}),
         ("nat-bond", "v12-p4 bond type changes under two senders",
          {"SECS": os.environ.get("SECS", "15")}),
         ("nat-team-gre", "v13-p5 team, p2p gre and veth ports",
          {"SECS": os.environ.get("SECS", "15")}),
         ("nat-bond-gre", "v13-p5 bond, p2p gre and veth slaves",
          {"SECS": os.environ.get("SECS", "15")})]
DELAYED = [("trans-team-dly", "v13-p4 hard_header_len read in the window "
            "of a team port add (150 ms)", {}),
           ("trans-bond-dly", "v13-p4 the same for a bond", {}),
           ("trans-gso-dly", "v13-p5 GSO across that window", {}),
           ("str-bond-eth-dly", "v13-p5 bond_ether_setup(), two delays",
            {}),
           ("str-bond-tun-dly", "v13-p4/p5 bond_setup_by_slave(), woken "
            "while the bond is closed", {"T_ENSLAVE": "0.50"})]

BAD = (re.compile(r"on tunT[^;\[]*?:[^;\[]*PARTIAL"),
       re.compile(r"on e0[^;\[]*?:.*PARTIAL csum_start=\d+, network header "
                  r"at 0"),
       re.compile(r"crafted, csum \d+ .*PARTIAL"),
       re.compile(r"(?<![0-9])[1-9]\d* other frames"),
       re.compile(r"still partial: (?!none)"),
       re.compile(r"or network header at 0: (?!none)"),
       re.compile(r"TEST ERROR"))


def main():
    delay = os.environ.get("DELAY") == "1"
    res = Results("racedelay" if delay else "race")
    print("# kernel", os.uname().release, flush=True)
    for name, desc, env in (DELAYED if delay else PLAIN):
        e = dict(os.environ, ONLY=name, **env)
        try:
            r = subprocess.run([sys.executable, HERE + "/legacy/u_race.py"],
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
                     "nothing partial under the wrong reading",
                     re.sub(r"\s+", " ", l)[:600])
        sh("ip -all netns del; for d in t0 b0 n0 tdly0 bdly0 e0 tunL tunT "
           "g0 hold0; do ip link del $d; done")
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
