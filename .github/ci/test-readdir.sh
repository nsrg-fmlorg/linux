#!/bin/sh
# Which user does READDIR ask the servers underneath as?  The parent is an
# NFSv3 mount and the child in it an NFSv4.1 one, so the versions tell them
# apart on the wire.  The client uses NFSv4.2 and is root.
set -u
uname -r
B=/run/rd
(	# If it stops, say where.
	sleep "${STUCK:-1500}"
	for p in /proc/[0-9]*; do
		case "$(cat $p/comm 2>/dev/null)" in
		nfsd|rpc.mountd|mount.nfs*|ls|umount*|exportfs|tcpdump|tshark)
			echo "STUCK: $p $(cat $p/comm) $(awk '/^State/ { print $2 }' $p/status)"
			cat $p/stack 2>/dev/null ;;
		esac
	done
) &
mount -t debugfs d /sys/kernel/debug 2>/dev/null
mkdir -p $B
mount -t tmpfs t $B
mkdir $B/exp $B/cl
# A server of its own underneath: mountd looks at the mounts it exports, so one
# that is mounted from itself waits for its own answer.
unshare -n -m sh "$(dirname "$0")/lower.sh" &
low=$!
sleep 2
ip link add v0 type veth peer name v1 netns $low || echo "FAIL: veth"
ip addr add 10.9.9.1/24 dev v0
ip link set v0 up
ip link set lo up
mount -t tmpfs v /var/lib/nfs
mkdir -p /var/lib/nfs/rpc_pipefs /var/lib/nfs/v4recovery /var/lib/nfs/sm
touch /var/lib/nfs/etab /var/lib/nfs/rmtab
mount -t rpc_pipefs sunrpc /var/lib/nfs/rpc_pipefs
mount -t nfsd nfsd /proc/fs/nfsd
rpcbind -w 2>/dev/null || true
o=rw,insecure,no_subtree_check
exportfs -i -o $o,no_root_squash,fsid=0 127.0.0.1:$B
rpc.mountd
echo 10 > /proc/fs/nfsd/nfsv4leasetime
echo 10 > /proc/fs/nfsd/nfsv4gracetime
rpc.nfsd 8
sleep 15
mount -t nfs -o vers=3,nolock,noac,noacl 10.9.9.2:/mnt/parent $B/exp || { echo "FAIL: mount parent"; exit 1; }
mount -t nfs -o vers=4.1,noac 10.9.9.2:/child $B/exp/m || { echo "FAIL: mount child"; exit 1; }

uids() {
	tshark -r /run/p -Y "rpc.msgtyp==0 && $1" -T fields -e rpc.auth.uid 2>/dev/null | sort -u | tr '\n' ' '
}
run() {	# options of the parent and of the child, and the user of each
	umount $B/cl 2>/dev/null
	exportfs -u 127.0.0.1:$B/exp 2>/dev/null
	exportfs -u 127.0.0.1:$B/exp/m 2>/dev/null
	exportfs -i -o $o,$1,fsid=22 127.0.0.1:$B/exp
	exportfs -i -o $o,$2,fsid=33 127.0.0.1:$B/exp/m
	exportfs -f
	mount -t nfs -o vers=4.2,noac 127.0.0.1:/exp $B/cl || { echo "FAIL: mount"; return; }
	# mountd looks at the mounts as root.  Let it finish before the capture.
	ls -f $B/cl > /dev/null
	sleep 1
	echo 3 > /proc/sys/vm/drop_caches
	tcpdump -U -Z root -i any -s 0 -w /run/p port 2049 2>/dev/null &
	t=$!
	sleep 2
	n=$(ls -f $B/cl | grep -vc '^\.')
	sleep 1
	kill $t; wait $t 2>/dev/null
	[ "$n" = 5 ] && echo "PASS: $1/$2: five entries" || echo "FAIL: $1/$2: $n entries"
	u=$(uids "nfs.minorversion==1 && nfs.opcode==9")
	[ "$u" = "$4 " ] && echo "PASS: $1/$2: the child is asked as $u" || echo "FAIL: $1/$2: the child is asked as $u, not $4"
	tshark -r /run/p -Y "rpc.msgtyp==0 && rpc.program==100003 && rpc.programversion==3" -T fields \
		-e tcp.srcport -e rpc.auth.uid -e nfs.procedure_v3 2>/dev/null | uniq -c | sed 's/^/PARENT (count port uid procedure): /'
	u=$(uids "rpc.program==100003 && rpc.programversion==3")
	[ "$u" = "$3 " ] && echo "PASS: $1/$2: the parent is asked as $u" || echo "FAIL: $1/$2: the parent is asked as $u, not $3"
}
run no_root_squash no_root_squash 0 0
run no_root_squash root_squash 0 65534
run root_squash no_root_squash 65534 0
run root_squash all_squash,anonuid=7 65534 7
# The same squash options, and the same but for the anonymous user
run root_squash root_squash 65534 65534
run all_squash,anonuid=7 all_squash,anonuid=7 7 7
run all_squash,anonuid=7 all_squash,anonuid=9 7 9
run root_squash,anonuid=9 root_squash,anonuid=7 9 7
# Options of the flavor in use, not those of the export
run no_root_squash sec=krb5,no_root_squash,sec=sys,root_squash 0 65534
run sec=sys,no_root_squash,sec=krb5,root_squash sec=sys,no_root_squash 0 0

creds() { echo 3 > /proc/sys/vm/drop_caches; sleep 2; awk '$1 == "cred_jar" || $1 == "cred" { print $2 }' /proc/slabinfo; }
crossings() { i=0; while [ $i -lt $1 ]; do ls -f $B/cl > /dev/null; i=$((i+1)); done; }
crossings 50
c0=$(creds)
for n in 1 2 3; do
	crossings 3000
	c1=$(creds)
	echo "MEASURE: creds before $c0, after $((n * 3000)) listings $c1"
done
# KASAN holds freed objects back, so the count says nothing there.  kmemleak
# finds what nothing points to any more.
if [ -w /sys/kernel/debug/kmemleak ]; then
	sleep 10
	echo scan > /sys/kernel/debug/kmemleak
	sleep 10
	echo scan > /sys/kernel/debug/kmemleak
	k=$(grep -cE 'prepare_creds|prepare_kernel_cred|cred_alloc' /sys/kernel/debug/kmemleak)
	echo "MEASURE: kmemleak: $(grep -c '^unreferenced' /sys/kernel/debug/kmemleak) objects, $k of them creds"
	head -60 /sys/kernel/debug/kmemleak
	[ "$k" = 0 ] && echo "PASS: no cred leaks" || echo "FAIL: $k creds leaked"
else
	[ -n "$c0" ] && [ $((c1 - c0)) -lt 500 ] && echo "PASS: no cred leaks" || echo "FAIL: creds went from $c0 to $c1"
fi
umount $B/cl
exportfs -ua
rpc.nfsd 0
umount $B/exp/m $B/exp
kill $low
