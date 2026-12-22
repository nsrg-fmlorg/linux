#!/bin/sh
# Runs inside the virtme-ng guest as root.  $OUT is a directory the host reads.
cd "$(dirname "$0")/suite" || exit 1
dmesg -C
REDO=1 FUZZ_SECS=30 python3 -u run_all.py $STAGES > "$OUT/result.txt" 2>&1
rc=$?
dmesg > "$OUT/dmesg.txt"
tail -20 "$OUT/result.txt"
echo "SUITE-EXIT $rc"
