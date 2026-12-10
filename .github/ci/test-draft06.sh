#!/bin/sh
# draft-ietf-nfsv4-acls-update-06 at nfsd, on the tmpfs the CI patch has
# given NFSv4 ACLs: mode_set_masked, the who that are refused, and that
# ACL_Choice is not offered for a filesystem that does not give it.  ZFS's
# side is measured in zakinko/zfs.
set -u
uname -r
if ! grep -qx CONFIG_FS_NFS4_ACL_OWNER_RIGHTS=y .config; then
	echo "PASS: nothing to test without the option"; exit 0
fi
[ -d .pynfs/nfs4.1 ] || { echo "FAIL: pynfs was not fetched"; exit 0; }
B=/run/d6
mkdir -p $B
mount -t tmpfs tmpfs $B
mkdir $B/srv
echo 2 > /sys/module/kernel/parameters/shmem_nfs4acl
mount -t tmpfs -o mode=0777 tmpfs $B/srv
echo 0 > /sys/module/kernel/parameters/shmem_nfs4acl
mkdir -m 777 $B/srv/py
mount -t tmpfs tmpfs /var/lib/nfs
mkdir -p /var/lib/nfs/rpc_pipefs /var/lib/nfs/v4recovery
touch /var/lib/nfs/etab /var/lib/nfs/rmtab
mount -t rpc_pipefs sunrpc /var/lib/nfs/rpc_pipefs
mount -t nfsd nfsd /proc/fs/nfsd
rpcbind -w 2>/dev/null || true
opts=rw,sync,no_root_squash,insecure,no_subtree_check
exportfs -o $opts,fsid=0,crossmnt 127.0.0.1:$B
exportfs -o $opts,fsid=1 127.0.0.1:$B/srv
rpc.mountd
echo 10 > /proc/fs/nfsd/nfsv4leasetime
echo 10 > /proc/fs/nfsd/nfsv4gracetime
P=/sys/module/nfsd/parameters
echo Y > $P/acl_choice; echo 0x800 > $P/exchid_extwho
rpc.nfsd 8
sleep 15
O=$B/d6.txt
(cd .pynfs/nfs4.1 && D6_FS=tmpfs D6_CHOICE=1 D6_EXTWHO=0x800 timeout 300 \
    ./testserver.py 127.0.0.1:/srv/py --maketree --nocleanup --minorversion=1 \
    D6CH1 D6S1 D6W1) > $O 2>&1
grep -E '^D6[A-Z0-9]+ ' -A1 $O | grep -v '^--' | paste - - | cut -c1-200
n=$(grep -c ': PASS$' $O); x=$(grep -Ec ': (FAILURE|WARNING)$' $O)
if [ "$n" = 3 ] && [ "$x" = 0 ]; then
	echo "PASS: draft06 at nfsd on tmpfs: $n passed"
else
	echo "FAIL: draft06 at nfsd on tmpfs: $n passed, $x did not"
	tail -30 $O
fi
# The client: no ACL_Choice from a filesystem that has none.
mkdir $B/m
mount -t nfs -o vers=4.2,nolock 127.0.0.1:/srv $B/m
if getfattr -n system.nfs4_acl_choice $B/m >/dev/null 2>&1; then
	echo "FAIL: ACL_Choice for tmpfs"
else
	echo "PASS: no ACL_Choice for tmpfs"
fi
umount $B/m
