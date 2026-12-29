#!/bin/sh
# Runs inside the virtme-ng guest as root.  $OUT is a directory the host reads.
cd "$(dirname "$0")/suite" || exit 1
dmesg -C
dmesg -w > "$OUT/dmesg-live.txt" 2>&1 &
# A stage that hangs would only show as the job's time limit.  Ask the
# kernel who holds what and who is blocked, then power off.
(
	sleep "${WATCHDOG_SECS:-1200}"
	echo 1 > /proc/sys/kernel/sysrq
	for k in d w l t; do echo $k > /proc/sysrq-trigger; sleep 3; done
	echo "# RESULT: HANG" >> "$OUT/result.txt"
	sync; sleep 2
	echo o > /proc/sysrq-trigger
) &
REDO=1 FUZZ_SECS=30 python3 -u run_all.py $STAGES > "$OUT/result.txt" 2>&1
rc=$?
dmesg > "$OUT/dmesg.txt"
tail -20 "$OUT/result.txt"
echo "SUITE-EXIT $rc"
