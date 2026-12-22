#!/usr/bin/env python3
# 2026-12-11.  tools/testing/selftests/net/tun, built from the branch
# (tun-selftest-new next to this file; see README for how it is built).
# Every test of the binary becomes one line here.
import subprocess
from vlib import *

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    res = Results("kselftest")
    print("# kernel", os.uname().release, flush=True)
    b = os.path.join(HERE, os.environ.get("BIN", "tun-selftest-new"))
    if not os.path.exists(b):
        res.skipped("tun", "selftests/net/tun", "no binary %s" % b)
        return res.done()
    os.chmod(b, 0o755)
    try:
        r = subprocess.run([b], capture_output=True, text=True, timeout=1500)
        out = r.stdout + r.stderr
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"").decode() + "\nnot ok 0 timeout"
    if os.environ.get("OUT"):
        with open(os.path.join(os.environ["OUT"], "kselftest-raw.txt"),
                  "w") as fp:
            fp.write(out)
    why = {}
    last = []
    for l in out.splitlines():
        m = re.match(r"(not ok|ok) \d+ (\S+)(.*)", l)
        if not m:
            if "Expected" in l or "SKIP" in l or "Failed" in l:
                last.append(l.lstrip("# ").strip())
            continue
        name, rest = m.group(2), m.group(3)
        if "# SKIP" in rest:
            res.skipped("tun/" + name, name, rest.strip()[:150])
        else:
            res.line(m.group(1) == "ok", "tun/" + name,
                     "selftests/net/tun " + name, "ok",
                     m.group(1) + (" (" + "; ".join(last[:2])[:300] + ")"
                                   if m.group(1) != "ok" and last else ""))
        last = []
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
