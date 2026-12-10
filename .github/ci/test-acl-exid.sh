#!/bin/sh
# The EXCHANGE_ID flag of a client that knows OWNER_RIGHTS@, on the tmpfs the
# CI patch has given NFSv4 ACLs: on the server itself, over each NFSv4 minor
# version and through a re-export, with the flag known to both sides, to one,
# to neither, and with the export overruling the client.
set -u
uname -r
# exportfs and rpc.mountd from the nfs-utils that knows extwho=; the rest,
# rpc.nfsd among them, as distributed.
NU=${NU:-$PWD/.nfsutils/usr}
mkdir -p /run/nubin
for t in exportfs rpc.mountd; do ln -sf $NU/sbin/$t /run/nubin/$t; done
PATH=/run/nubin:$PATH
export PATH
. .github/ci/ownerrights-lib.sh
. .github/ci/exid-lib.sh
if ! grep -qx CONFIG_FS_NFS4_ACL_OWNER_RIGHTS=y .config; then
	echo "PASS: nothing to test without the option"; exit 0
fi
EXPECT=1
prep
[ -x $XT/nfs4_getfacl ] || echo "FAIL: no nfs4-acl-tools with --xdacl in $XT"
command -v exportfs | grep -q "^/run/nubin" || echo "FAIL: exportfs is not the one that knows extwho="

B=/run/xd
mkdir -p $B
mount -t tmpfs tmpfs $B
mkdir $B/srv $B/lo $B/up $B/m4.0 $B/m4.1 $B/m4.2
echo 2 > /sys/module/kernel/parameters/shmem_nfs4acl
mount -t tmpfs -o mode=0777 tmpfs $B/srv
echo 0 > /sys/module/kernel/parameters/shmem_nfs4acl
S=$B/srv
nfsd_up $B $S 1
EX=srv

# What is stuck, if anything is, while the suite runs.
( sleep 1500; echo "WATCHDOG: 25 minutes"; for p in /proc/[0-9]*; do
	st=$(awk '/^State:/ {print $2}' $p/status 2>/dev/null)
	[ "$st" = D ] || [ "$(cat $p/comm 2>/dev/null)" = nfs4_getfacl ] || continue
	echo "WATCHDOG: $(cat $p/comm) $st $(tr '\0' ' ' < $p/cmdline)"; sed 's/^/WATCHDOG:   /' $p/stack 2>/dev/null
done; dmesg | tail -40 | sed 's/^/WATCHDOG: dmesg /' ) &
WD=$!
nfs_suite
kill $WD 2>/dev/null
echo "fails=$fails"
echo "PASS: the exid tables were printed"
