#!/bin/sh
# The client module comes and goes under a running nfsd.
set -u
uname -r
P=$PWD/.pynfs
B=/run/mod
mkdir -p $B
mount -t tmpfs tmpfs $B
mkdir $B/a $B/b $B/srv
mount -t tmpfs -o mode=0777 tmpfs $B/srv
: > $B/srv/f
setfacl -m u:1234:rw $B/srv/f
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
rpc.nfsd 4
lsmod | grep nfs

updown() {
	mount -t nfs -o vers=4.2,nolock 127.0.0.1:/srv $B/a || { echo "FAIL: mount a"; exit 1; }
	exportfs -o $opts,fsid=2 127.0.0.1:$B/a
	mount -t nfs -o vers=4.2,nolock 127.0.0.1:/a $B/b || { echo "FAIL: mount b"; exit 1; }
	nfs4_getfacl $B/b/f | grep -q ':1234:' && echo "PASS: $1: the ACL shows through the re-export" ||
		echo "FAIL: $1: no ACL through the re-export"
	(i=0; while [ $i -lt 200 ]; do nfs4_getfacl $B/b/f; i=$((i+1)); done > /dev/null) &
	rmmod nfsv4 2>/dev/null && echo "FAIL: $1: nfsv4 unloaded while in use" ||
		echo "PASS: $1: nfsv4 stays while in use"
	wait $!
	umount $B/b
	exportfs -u 127.0.0.1:$B/a
	# nfsd may keep a file of the export open for a moment.
	i=0
	until umount $B/a 2>/dev/null; do i=$((i+1)); [ $i -lt 30 ] || { echo "FAIL: $1: umount a"; break; }; sleep 1; done
}
updown first
rmmod nfs_layout_nfsv41_files nfs_layout_flexfiles blocklayoutdriver 2>/dev/null
rmmod nfsv4 && echo "PASS: nfsv4 unloads" || echo "FAIL: nfsv4 does not unload"
cat > /run/g.py <<'PY'
import os, sys
sys.path.insert(0, os.getcwd())
import use_local, nfs4lib, nfs4client, nfs_ops
from rpc.security import AuthSys
op = nfs_ops.NFS4ops()
c = nfs4client.NFS4Client('127.0.0.1', 2049, minorversion=1)
c.set_cred(AuthSys().init_cred(uid=0, gid=0, name=b'ci'))
s = c.new_client_session(b'mod')
r = s.compound([op.putrootfh(), op.lookup(b'srv'), op.lookup(b'f'), op.getattr(1 << 0 | 1 << 12 | 1 << 13)])
print('PASS: nfsd serves ACLs without the client' if r.status == 0 and
      len(r.resarray[-1].obj_attributes[12]) > 3 else 'FAIL: status %d' % r.status)
PY
(cd $P/nfs4.1 && python3 /run/g.py)
lsmod | grep '^nfsv4 ' && echo "FAIL: nfsv4 came back by itself"
updown second
rpc.nfsd 0
exportfs -ua
