#!/bin/sh
# What setting an ACL through the VFS brings: a watcher on the exporting host is
# told, and a filesystem that offers no NFSv4 ACLs is not taken for one that does.
set -u
uname -r
P=$PWD/.pynfs
C=$PWD/.github/ci
B=/run/vfs
mkdir -p $B
mount -t tmpfs tmpfs $B
mkdir $B/srv $B/ov $B/up
echo 1 > /sys/module/kernel/parameters/shmem_nfs4acl
mount -t tmpfs -o mode=0777 tmpfs $B/srv
echo 0 > /sys/module/kernel/parameters/shmem_nfs4acl
: > $B/srv/f
mount -t tmpfs tmpfs $B/up
mkdir $B/up/u $B/up/w $B/srv/low
: > $B/srv/low/f
mount -t overlay -o lowerdir=$B/srv/low,upperdir=$B/up/u,workdir=$B/up/w,nfs_export=on,index=on ov $B/ov ||
	{ echo "FAIL: overlay"; exit 1; }
mount -t tmpfs tmpfs /var/lib/nfs
mkdir -p /var/lib/nfs/rpc_pipefs /var/lib/nfs/v4recovery
touch /var/lib/nfs/etab /var/lib/nfs/rmtab
mount -t rpc_pipefs sunrpc /var/lib/nfs/rpc_pipefs
mount -t nfsd nfsd /proc/fs/nfsd
rpcbind -w 2>/dev/null || true
opts=rw,sync,no_root_squash,insecure,no_subtree_check
exportfs -o $opts,fsid=0,crossmnt 127.0.0.1:$B
exportfs -o $opts,fsid=1 127.0.0.1:$B/srv
exportfs -o $opts,fsid=2 127.0.0.1:$B/ov
rpc.mountd
echo 10 > /proc/fs/nfsd/nfsv4leasetime
echo 10 > /proc/fs/nfsd/nfsv4gracetime
rpc.nfsd 4
cat > /run/vfs.py <<'PY'
import ctypes, os, struct, sys
sys.path.insert(1, sys.argv[1])
from pyn import *
B = sys.argv[2]
libc = ctypes.CDLL(None, use_errno=True)
fd = libc.inotify_init1(os.O_NONBLOCK)
if libc.inotify_add_watch(fd, (B + '/srv/f').encode(), 4) < 0:
    print('FAIL: inotify')
def events():
    try:
        return len(os.read(fd, 4096)) // 16
    except BlockingIOError:
        return 0
s = session(b'vfs')
want('set an acl', setattr_(s, [b'srv', b'f'], {ACL: [nfsace4(0, 0, 7, b'1234')]}), NFS4_OK)
n = events()
print('PASS: the watcher was told' if n else 'FAIL: the watcher was not told')
want('overlayfs offers no NFSv4 ACLs',
     setattr_(s, [b'ov', b'f'], {ACL: [nfsace4(0, 0, 7, b'SYSTEM@')]}), NFS4ERR_BADOWNER)
PY
(cd $P/nfs4.1 && python3 /run/vfs.py $C $B 2>&1 | grep -v '^INFO')
rpc.nfsd 0
exportfs -ua
