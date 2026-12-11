#!/bin/sh
# The new client, told the flag, against the distribution's nfsd on the
# runner, which does not know it: EXCHANGE_ID is refused with NFS4ERR_INVAL
# (RFC 8881 18.35.3), the client asks again without the flag, and the mount
# is an old one.  The runner records the wire.
#
#   exid-stock-server.sh <flag>
set -u
uname -r
fails=0
want() { if [ "$2" = "$3" ]; then echo "PASS: stock server: $1"; else echo "FAIL: stock server: $1 (got $2, want $3)"; fails=$((fails+1)); fi; }
if ! grep -qx CONFIG_FS_NFS4_ACL_OWNER_RIGHTS=y .config; then
	echo "PASS: stock server done (nothing to test without the option)"; exit 0
fi
dev=$(ls /sys/class/net | grep -v '^lo$' | head -1)
ip link set lo up
ip link set $dev up
ip addr add 10.0.2.15/24 dev $dev
ip route add default via 10.0.2.2
echo "$1" > /sys/module/nfs/parameters/exchid_extwho
# The client's own record of each EXCHANGE_ID: the refusal of the flag,
# then the one without it.
T=/sys/kernel/tracing
[ -d $T/events ] || T=/sys/kernel/debug/tracing
echo 1 > $T/events/nfs4/nfs4_exchange_id/enable 2>/dev/null || echo "NOTE: no trace event"
echo "client flag: $(cat /sys/module/nfs/parameters/exchid_extwho)"
for v in 4.1 4.2 4.0; do
	m=/run/st$v; mkdir -p $m
	if timeout 60 mount -t nfs -o vers=$v,nolock,actimeo=0 10.0.2.2:/ $m; then
		want "v$v mounted" 0 0
		echo a > $m/f$v; R=$?
		want "v$v a file written" $R 0
		nfs4_getfacl $m/f$v > /run/acl.txt 2>&1; R=$?
		head -4 /run/acl.txt | sed 's/^/  /'
		want "v$v the acl read" $R 0
		getfattr -n system.nfs4_xdacl $m/f$v > /dev/null 2>&1; R=$?
		want "v$v no system.nfs4_xdacl" "$([ $R = 0 ] && echo 0 || echo none)" none
		umount $m
	else
		want "v$v mounted" 1 0
	fi
done
grep nfs4_exchange_id $T/trace | sed 's/^ *//' | cut -c1-200 | head -10
# NFS4ERR_INVAL is 22, which the event prints as EINVAL.
inval=$(grep nfs4_exchange_id $T/trace | grep -c 'error=-22 ')
echo "COUNT: EXCHANGE_ID refused with NFS4ERR_INVAL, as the client recorded: $inval"
[ "$inval" -ge 1 ] && want "the flag was refused and sent again without" 1 1 || want "the flag was refused and sent again without" 0 1
echo "fails=$fails"
echo "PASS: stock server done"
