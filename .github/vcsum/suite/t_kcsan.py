#!/usr/bin/env python3
# 2026-12-11.  Optional stage, for a kernel built with CONFIG_KCSAN.
#
#   v13 p1   rx_csum_sw is read while it is written (legacy/u_stat.py):
#            no KCSAN report may name tun_get_ethtool_stats, the counter
#            is exact and never goes back
#   v11 p4 / v12 p4  the device type and hard_header_len are read by
#            af_packet while team changes them (legacy/u_kc2.py)
#   the fuzzer, 20 s per entry
#
# A report counts when it names a function of the code the series
# touches; KCSAN also reports races that are in the tree without it
# (tun_flow_update, the dcache), and those are listed but not judged.
import subprocess
from vlib import *

HERE = os.path.dirname(os.path.abspath(__file__))
OURS = re.compile(r"tun_get_ethtool_stats|tun_get_user|tun_xdp_one|"
                  r"virtio_net_hdr|virtio_net_csum|virtio_net_tnl|"
                  r"packet_snd|tpacket_snd|packet_vnet|packet_sendmsg|"
                  r"team_setup_by_port|team_port_add|team_dev_type|"
                  r"bond_setup_by_slave|bond_ether_setup|bond_enslave|"
                  r"tap_get_user|net_skb_observed")


def reports():
    rc, o = sh("dmesg | grep 'BUG: KCSAN'")
    return [re.sub(r"^\[[^\]]*\]\s*", "", l) for l in o.splitlines()]


def run(script, env):
    try:
        r = subprocess.run([sys.executable, HERE + "/legacy/" + script],
                           env=dict(os.environ, **env), capture_output=True,
                           text=True, timeout=900)
        return r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        return "TEST ERROR: timeout"


def judge_new(res, cid, desc, before):
    new = reports()[len(before):]
    ours = sorted(set(l for l in new if OURS.search(l)))
    other = sorted(set(re.sub(r"\+0x\S+", "", l) for l in new
                       if not OURS.search(l)))
    res.line(not ours, cid, desc, "no KCSAN report in the series' code",
             "%d reports, %d in the series' code%s%s" % (
                 len(new), len([l for l in new if OURS.search(l)]),
                 ": " + "; ".join(ours)[:300] if ours else "",
                 " (elsewhere: %s)" % "; ".join(other)[:200] if other
                 else ""))


def main():
    res = Results("kcsan")
    print("# kernel", os.uname().release, flush=True)
    sh("mount -t debugfs none /sys/kernel/debug 2>/dev/null")
    if not os.path.exists("/sys/kernel/debug/kcsan"):
        res.skipped("all", "KCSAN", "this kernel has no CONFIG_KCSAN")
        return res.done()
    b = reports()
    out = run("u_stat.py", {"SECS": os.environ.get("SECS", "30")})
    m = re.search(r"(\d+) frames written, final value (\d+), (\d+) reads, "
                  r"went backwards (\d+) times", out)
    if m:
        res.line(m.group(1) == m.group(2) and m.group(4) == "0",
                 "stat/value", "rx_csum_sw under 3 writers and a reader",
                 "final value = frames written, never backwards",
                 m.group(0))
    else:
        res.line(False, "stat/value", "legacy/u_stat.py", "a result",
                 out.strip()[-200:])
    judge_new(res, "stat/race", "v13 p1: rx_csum_sw read while written", b)
    b = reports()
    out = run("u_kc2.py", {})
    m = re.search(r"(\d+) port changes, (\d+) frames sent", out)
    res.line(bool(m), "hard_header_len/ran", "team port changes under a "
             "packet socket sender", "ran", m.group(0) if m else
             out.strip()[-200:])
    judge_new(res, "hard_header_len/race", "v11 p4 / v12 p4: device type "
              "read by af_packet while team changes it", b)
    b = reports()
    out = run("../t_fuzz.py", {"FUZZ_SECS": os.environ.get("FUZZ_SECS",
                                                           "20")})
    for l in out.splitlines():
        if l.startswith(("ok", "not ok")) and "dmesg" not in l:
            print(l.replace(" fuzz:", " kcsan:", 1), flush=True)
            res.n += 1
            res.bad += l.startswith("not ok")
    judge_new(res, "fuzz/race", "the fuzzer under KCSAN", b)
    return res.done()


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
