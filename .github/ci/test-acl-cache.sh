#!/bin/sh
# NFSv4.2 re-export: an ACL that nfsd reads for one of its clients must not
# be left in the client's per-inode ACL cache, from which getxattr(2) would
# give it to any local user without asking the server.  The count of GETACL
# calls on the re-exporting mount shows whether the local read asked.
set -u
uname -r

B=/run/nfsc
mkdir -p $B
mount -t tmpfs tmpfs $B
mkdir $B/srv $B/a $B/b
mount -t tmpfs -o mode=0777 tmpfs $B/srv
: > $B/srv/f
chmod 0640 $B/srv/f
setfacl -m u:1234:rwx $B/srv/f

mount -t tmpfs tmpfs /var/lib/nfs
mkdir -p /var/lib/nfs/rpc_pipefs /var/lib/nfs/v4recovery
touch /var/lib/nfs/etab /var/lib/nfs/rmtab
mount -t rpc_pipefs sunrpc /var/lib/nfs/rpc_pipefs
mount -t nfsd nfsd /proc/fs/nfsd
rpcbind -w 2>/dev/null || true
opts=rw,sync,no_root_squash,no_subtree_check
exportfs -o $opts,fsid=0,crossmnt 127.0.0.1:$B
exportfs -o $opts,fsid=1 127.0.0.1:$B/srv
rpc.mountd
rpc.nfsd 4
mount -t nfs -o vers=4.2,nolock 127.0.0.1:/srv $B/a || { echo "FAIL: mount a"; exit 1; }
exportfs -o $opts,fsid=2 127.0.0.1:$B/a
mount -t nfs -o vers=4.2,nolock 127.0.0.1:/a $B/b || { echo "FAIL: mount b"; exit 1; }

getacl() {
	awk -v m=" $B/a " '
		/^device / { on = index($0, m) > 0 }
		on && $1 == "GETACL:" { print $2; exit }' /proc/self/mountstats
}

nfs4_getfacl $B/b/f > /dev/null || echo "FAIL: read through b"
n0=$(getacl)
nfs4_getfacl $B/a/f | grep 1234
n1=$(getacl)
echo "MEASURE: GETACL on a: $n0 after the read through b, $n1 after a local read"
if [ "$n1" -gt "$n0" ]; then
	echo "PASS: the local read asked the server"
else
	echo "FAIL: the local read was served from what nfsd read"
fi
# The local read fills the cache, as it always has; a second one uses it.
nfs4_getfacl $B/a/f > /dev/null
n2=$(getacl)
[ "$n2" = "$n1" ] && echo "PASS: the local cache still works" ||
	echo "FAIL: the local cache is not used ($n1, $n2)"

exportfs -u 127.0.0.1:$B/a
umount $B/b
umount $B/a
