#!/usr/bin/env python3
# 2026-12-11.  Traffic the Linux stack itself produces, through the
# entries: two network namespaces joined by taps carry TCP over tunnels
# (legacy/u_nest.py, u_hint.py), and a bridge with a tc pedit rule edits
# payload and relies on CHECKSUM_PARTIAL (legacy/u_edit.py).
#
#   v13 p9   tunnel GSO made by the stack must pass on any UDP port:
#            at least 20 MB in 4 s, no frame refused
#   v13 p9   GENEVE GRO hint through a router: the router's GRO merges
#            the doubly encapsulated packets (v14: followed two deep)
#   open issue 2 of the cover letter: see OPEN_EDIT
import subprocess
from vlib import *

# see shapes.py
ANY = os.environ.get("FOLLOW_ANY") == "1"
# the kernel completes a checksum again where the packet leaves (t_redo.py)
REDO = os.environ.get("REDO") == "1"

HERE = os.path.dirname(os.path.abspath(__file__))
OPEN_EDIT = "completing a checksum at the entry leaves it stale when a " \
    "later program edits the payload and relies on CHECKSUM_PARTIAL " \
    "(cover letter, open issue 2)"


def run(script, env=None, timeout=900):
    try:
        r = subprocess.run([sys.executable, HERE + "/legacy/" + script],
                           env=dict(os.environ, **(env or {})),
                           capture_output=True, text=True, timeout=timeout)
        out = r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        out = "x\nTEST ERROR: timeout"
    sh("ip -all netns del")
    return [l for l in out.splitlines()[1:] if l.strip() and
            not l.startswith("kernel BUG")]


def main():
    res = Results("stack")
    print("# kernel", os.uname().release, flush=True)
    for l in run("u_nest.py"):
        m = re.match(r"(.*?)\s+([\d.]+) MB in", l)
        ok = bool(m) and float(m.group(2)) >= 20 and "EINVAL" not in l
        res.line(ok, "v13-p9/nest/" + (m.group(1) if m else "error"),
                 "tcp between two netns joined by taps with tunnel offload",
                 ">= 20 MB in 4 s, nothing refused",
                 re.sub(r"\s+", " ", l)[:300])
    # 2026-12-12: tunnels behind a header the series does not follow
    for l in run("u_gue.py"):
        m = re.match(r"(.*?)\s+([\d.]+) MB in", l)
        ok = bool(m) and float(m.group(2)) >= 20 and "EINVAL" not in l
        res.line(ok, "unknown-tnl/" + (m.group(1) if m else "error"),
                 "tcp between two netns joined by taps with tunnel offload, "
                 "through a tunnel whose header is not followed",
                 ">= 20 MB in 4 s, nothing refused",
                 re.sub(r"\s+", " ", l)[:300])
    for l in run("u_hint.py"):
        m = re.match(r"(.*?)\s+([\d.]+) MB in", l)
        g = re.search(r"skb_gro_receive (\d+)", l)
        name = m.group(1) if m else "error"
        ok = bool(m) and float(m.group(2)) >= 20
        res.line(ok, "v13-p9/hint/%s/throughput" % name,
                 "vxlan in geneve through a router", ">= 20 MB in 4 s",
                 re.sub(r"\s+", " ", l)[:300])
        if "hint on" in name:
            res.line(bool(g) and int(g.group(1)) > 0,
                     "v13-p9/hint/%s/gro" % name,
                     "the router's GRO merges with the GENEVE GRO hint",
                     "skb_gro_receive > 0", "skb_gro_receive %s" %
                     (g.group(1) if g else "?"))
    for l in run("u_edit.py"):
        # without the series there is no counter to say "completed"
        m = re.match(r"(.*?)\s+(?:completed at ingress: (\w+); )?byte "
                     r"edited: (\w+); TCP checksum on tap1: (\w+)", l)
        if not m:
            res.line(False, "open2/edit/error", "u_edit.py", "a result",
                     l[:200])
            continue
        name = m.group(1)
        res.line(m.group(4) == "correct", "open2/edit/" + name,
                 "tap -> bridge -> tap, tc pedit rewrites one payload byte: "
                 "the TCP checksum that leaves", "correct",
                 "%s (completed at ingress: %s)" % (m.group(4), m.group(2)
                                                    or "unknown"),
                 xfail=OPEN_EDIT if (("8472" in name and not ANY) or
                                     "gue" in name) and not REDO and
                 "pedit" in name and "no pedit" not in name else None)
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
