#!/bin/sh
# NFSv4.2 re-export: an ACL of 500 ACEs fits in one SETATTR, so setting it
# through the re-exporting server must work, and must not trip nfsd's
# warning about an errno it has no NFS error for.
set -u
uname -r

B=/run/nfst
mkdir -p $B
mount -t tmpfs tmpfs $B
mkdir $B/srv $B/a $B/b
mount -t tmpfs -o mode=0777 tmpfs $B/srv
: > $B/srv/f
: > $B/srv/ga
: > $B/srv/gb
chmod 0640 $B/srv/f $B/srv/ga $B/srv/gb
setfacl -m u:1234:rwx $B/srv/f

mount -t tmpfs tmpfs /var/lib/nfs
mkdir -p /var/lib/nfs/rpc_pipefs /var/lib/nfs/v4recovery
touch /var/lib/nfs/etab /var/lib/nfs/rmtab
mount -t rpc_pipefs sunrpc /var/lib/nfs/rpc_pipefs
mount -t nfsd nfsd /proc/fs/nfsd
rpcbind -w 2>/dev/null || true

# The guest's / is virtiofs, which cannot be exported, so make $B the NFSv4
# root rather than letting mountd build a pseudo root from /.
opts=rw,sync,no_root_squash,no_subtree_check
exportfs -o $opts,fsid=0,crossmnt 127.0.0.1:$B
exportfs -o $opts,fsid=1 127.0.0.1:$B/srv
rpc.mountd
rpc.nfsd 4
mount -t nfs -o vers=4.2,nolock 127.0.0.1:/srv $B/a || { echo "FAIL: mount a"; exit 1; }
exportfs -o $opts,fsid=2 127.0.0.1:$B/a
mount -t nfs -o vers=4.2,nolock 127.0.0.1:/a $B/b || { echo "FAIL: mount b"; exit 1; }

dmesg -c > /dev/null
: > $B/srv/m
chmod 0640 $B/srv/m
i=0
{ while [ $i -lt 500 ]; do echo "A::OWNER@:r"; i=$((i+1)); done; } > $B/many.acl
nfs4_setfacl -S $B/many.acl $B/b/m
rc=$?
echo "rc=$rc"
if [ $rc = 0 ]; then
	echo "PASS: 500 ACEs set through the re-export"
else
	echo "FAIL: 500 ACEs refused through the re-export"
fi
if dmesg | grep -q 'non-standard errno'; then
	dmesg | grep -A3 'non-standard errno'
	echo "FAIL: nfsd warned about a non-standard errno"
else
	echo "PASS: no non-standard errno"
fi

exportfs -u 127.0.0.1:$B/a
umount $B/b
umount $B/a
