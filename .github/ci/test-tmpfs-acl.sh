#!/bin/sh
# A tmpfs with NFSv4 ACLs that the VFS evaluates: local access, and nfsd.
set -u
uname -r
C=$PWD/.github/ci
B=/run/nfs4acl
mkdir -p $B
mount -t tmpfs tmpfs $B
mkdir $B/t $B/n $B/p
mount -t tmpfs -o mode=0777,nfs4acl tmpfs $B/t || { echo "FAIL: mount"; exit 1; }
grep " $B/t " /proc/mounts | grep -q nfs4acl && echo "PASS: option shown" || echo "FAIL: option not shown"
mount -o remount,size=512m $B/t && echo "PASS: remount" || echo "FAIL: remount"
mount -t tmpfs tmpfs $B/p
mount -o remount,nfs4acl $B/p 2>/dev/null && echo "FAIL: ACLs changed on remount" || echo "PASS: no change on remount"
gcc -O1 -Wall -o $B/full $C/full.c || echo "FAIL: full.c"
$B/full $B/t || echo "FAIL: full"
python3 $C/tmpfsacl.py $B/t || echo "FAIL: tmpfsacl.py"

: > $B/t/tool
chown 2101:3100 $B/t/tool
nfs4_setfacl -a A::2106:rwa $B/t/tool && nfs4_getfacl $B/t/tool | grep -q 'A::2106:rwa' &&
	echo "PASS: nfs4_setfacl and nfs4_getfacl" || { echo "FAIL: tools"; nfs4_getfacl $B/t/tool; }

mount -t tmpfs tmpfs /var/lib/nfs
mkdir -p /var/lib/nfs/rpc_pipefs /var/lib/nfs/v4recovery
touch /var/lib/nfs/etab /var/lib/nfs/rmtab
mount -t rpc_pipefs sunrpc /var/lib/nfs/rpc_pipefs
modprobe nfsd 2>/dev/null
mount -t nfsd nfsd /proc/fs/nfsd
rpcbind -w 2>/dev/null || true
exportfs -o rw,sync,no_root_squash,insecure,no_subtree_check,fsid=0 127.0.0.1:$B/t
rpc.mountd
echo 10 > /proc/fs/nfsd/nfsv4leasetime
echo 10 > /proc/fs/nfsd/nfsv4gracetime
rpc.nfsd 4
sleep 12
if mount -t nfs4 -o vers=4.2,noac,sec=sys 127.0.0.1:/ $B/n; then
	python3 $C/tmpfsacl.py $B/t $B/n || echo "FAIL: tmpfsacl.py over NFS"
	umount $B/n
else
	echo "FAIL: NFS mount"
fi
rpc.nfsd 0
exportfs -ua
umount $B/t || echo "FAIL: umount"
