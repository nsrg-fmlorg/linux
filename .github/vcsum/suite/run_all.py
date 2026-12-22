#!/usr/bin/env python3
# 2026-12-11.  Every stage of the suite, one after the other, in this
# machine.  Prints one line per case (ok / not ok / xfail / skip) and a
# summary; exits non-zero if anything failed.
#
#   sudo python3 run_all.py                 the standard stages
#   sudo python3 run_all.py t_tnl t_psock   only those
#   DELAY=1 sudo python3 run_all.py t_race  the scenarios that need the
#                                           test-only delays in the kernel
#   sudo python3 run_all.py t_kcsan t_cnt   on kernels built for them
import os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
STD = ["t_matrix", "t_tnl", "t_psock", "t_sashiko", "t_sysctl", "t_race",
       "t_stack", "t_exit", "t_kselftest", "t_fuzz"]


def main():
    stages = sys.argv[1:] or STD
    tot = []
    for st in stages:
        p = subprocess.Popen([sys.executable, "-u",
                              os.path.join(HERE, st + ".py")],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True)
        last = ""
        for l in p.stdout:
            sys.stdout.write(l)
            sys.stdout.flush()
            if l.startswith("# ") and " run, " in l:
                last = l[2:].strip()
        p.wait()
        tot.append(last or "%s: no summary (crashed?)" % st)
        subprocess.run("ip -all netns del 2>/dev/null", shell=True)
    print("# ===== summary =====")
    bad = 0
    for t in tot:
        print("#", t)
        if "no summary" in t or " 0 failed" not in t:
            bad = 1
    print("# RESULT:", "FAIL" if bad else "PASS")
    return bad


if __name__ == "__main__":
    sys.exit(main())
