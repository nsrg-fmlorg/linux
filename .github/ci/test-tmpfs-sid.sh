#!/bin/sh
# Windows SIDs in the NFSv4 ACLs of a tmpfs: local access, and nfsd.
set -u
C=$PWD/.github/ci
B=/run/sid
mkdir -p $B
mount -t tmpfs tmpfs $B
mkdir $B/t $B/n
mount -t tmpfs -o mode=0777,nfs4acl tmpfs $B/t || { echo "FAIL: mount"; exit 1; }
python3 $C/sidacl.py $B/t || echo "FAIL: sidacl.py"
[ -n "${LOCAL-}" ] && exit 0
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
	python3 $C/sidacl.py $B/t $B/n || echo "FAIL: sidacl.py over NFS"
	umount $B/n
else
	echo "FAIL: NFS mount"
fi
rpc.nfsd 0
exportfs -ua
umount $B/t || echo "FAIL: umount"
