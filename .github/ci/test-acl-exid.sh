#!/bin/sh
# The EXCHANGE_ID flag of a client that knows OWNER_RIGHTS@, on the tmpfs the
# CI patch has given NFSv4 ACLs: on the server itself, over each NFSv4 minor
# version and through a re-export, with the flag known to both sides, to one,
# to neither, and with the export overruling the client.
set -u
uname -r
NU=${NU:-$PWD/.nfsutils}
PATH=$NU/sbin:$NU/usr/sbin:$PATH
export PATH
. .github/ci/ownerrights-lib.sh
. .github/ci/exid-lib.sh
if ! grep -qx CONFIG_FS_NFS4_ACL_OWNER_RIGHTS=y .config; then
	echo "PASS: nothing to test without the option"; exit 0
fi
EXPECT=1
prep
[ -x $XT/nfs4_getfacl ] || echo "FAIL: no nfs4-acl-tools with --xdacl in $XT"
command -v exportfs | grep -q "^$NU" || echo "FAIL: exportfs is not the one that knows extwho="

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

nfs_suite
echo "fails=$fails"
echo "PASS: the exid tables were printed"
