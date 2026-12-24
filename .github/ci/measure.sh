#!/bin/sh
# What does a READDIR that crosses 200 mount points cost?  $1: base or not.
set -u
T=/sys/kernel/debug/tracing
mount -t debugfs d /sys/kernel/debug 2>/dev/null
mount -t tracefs t $T 2>/dev/null
B=/run/many
mkdir -p $B; mount -t tmpfs t $B; mkdir $B/exp $B/cl
mount -t tmpfs v /var/lib/nfs
mkdir -p /var/lib/nfs/rpc_pipefs /var/lib/nfs/v4recovery /var/lib/nfs/sm
touch /var/lib/nfs/etab /var/lib/nfs/rmtab
mount -t rpc_pipefs sunrpc /var/lib/nfs/rpc_pipefs
modprobe nfsd 2>/dev/null
mount -t nfsd nfsd /proc/fs/nfsd
ip link set lo up
rpcbind -w 2>/dev/null || true
o=rw,insecure,no_subtree_check
mount -t tmpfs p $B/exp
i=0
while [ $i -lt 200 ]; do
	mkdir $B/exp/$i; mount -t tmpfs c $B/exp/$i; i=$((i+1))
done
rpc.mountd
echo 10 > /proc/fs/nfsd/nfsv4leasetime
echo 10 > /proc/fs/nfsd/nfsv4gracetime
rpc.nfsd 4
sleep 12
total() { cat $T/trace_stat/function* | awk -v f=$1 '$1 == f { h += $2; t += $3 } END { printf "%d %.0f\n", h, t }'; }
for q in no_root_squash root_squash; do
	exportfs -ua
	{ echo "$B/exp 127.0.0.1($o,$q,fsid=0)"
	  i=0; while [ $i -lt 200 ]; do echo "$B/exp/$i 127.0.0.1($o,$q,fsid=$((1000+i)))"; i=$((i+1)); done; } > /etc/exports.many
	mount --bind /etc/exports.many /etc/exports
	exportfs -ra; umount /etc/exports
	mount -t nfs -o vers=4.2,noac,rdirplus=force 127.0.0.1:/ $B/cl || { echo "FAIL: mount"; exit 1; }
	i=0; while [ $i -lt 3 ]; do echo 2 > /proc/sys/vm/drop_caches; ls -f $B/cl > /dev/null; i=$((i+1)); done
	r=0
	while [ $r -lt 5 ]; do
		printf 'nfsd_setuser\nnfsd_cross_mnt\nnfsd4_encode_readdir\n' > $T/set_ftrace_filter
		echo 0 > $T/function_profile_enabled; echo 1 > $T/function_profile_enabled
		i=0
		while [ $i -lt 40 ]; do echo 2 > /proc/sys/vm/drop_caches; ls -f $B/cl > /dev/null; i=$((i+1)); done
		echo 0 > $T/function_profile_enabled
		set -- $(total nfsd4_encode_readdir) $(total nfsd_cross_mnt) $(total nfsd_setuser)
		echo "MEASURE: $q: 40 listings: encode_readdir calls $1 us $2; cross_mnt calls $3 us $4; setuser calls $5 us $6"
		r=$((r+1))
	done
	umount $B/cl
done
n=$(ls -f $B/exp | grep -vc '^\.'); [ "$n" = 200 ] && echo "PASS: 200 mounts" || echo "FAIL: $n mounts"
exportfs -ua; rpc.nfsd 0
