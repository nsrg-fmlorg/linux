#!/bin/sh
# Run one test and then look at everything the kernel said meanwhile.
# SRSO: a boot message about the host's CPU, not about the kernel.
dmesg -w 2>/dev/null | grep --line-buffered -v 'Speculative Return Stack Overflow' > /run/dmesg.all &
w=$!
sh "$1"
sleep 2
kill $w
[ -s /run/dmesg.all ] || echo "FAIL: no kernel log was taken"
if grep -E 'WARNING:|BUG:|KASAN|Oops|suspicious RCU|INFO: task|refcount_t|general protection' /run/dmesg.all; then
	grep -E -A40 'WARNING:|BUG:|KASAN|Oops|suspicious RCU|general protection' /run/dmesg.all | head -120
	echo "FAIL: the kernel complained"
else
	echo "PASS: no kernel complaint"
fi
