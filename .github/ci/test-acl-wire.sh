#!/bin/sh
# What the Linux client cannot send or show, asked of nfsd with pynfs: the
# attributes together in one request, on a re-export and on a filesystem with
# POSIX ACLs.
set -u
uname -r
P=$PWD/.pynfs
[ -d "$P/nfs4.1" ] || { echo "FAIL: pynfs not fetched"; exit 1; }

B=/run/wire
mkdir -p $B
mount -t tmpfs tmpfs $B
mkdir $B/a $B/srv $B/p
echo 1 > /sys/module/kernel/parameters/shmem_nfs4acl
mount -t tmpfs -o mode=0777 tmpfs $B/srv
echo 0 > /sys/module/kernel/parameters/shmem_nfs4acl
mount -t tmpfs -o mode=0777 tmpfs $B/p
: > $B/srv/f
echo data > $B/srv/h
: > $B/p/f

mount -t tmpfs tmpfs /var/lib/nfs
mkdir -p /var/lib/nfs/rpc_pipefs /var/lib/nfs/v4recovery
touch /var/lib/nfs/etab /var/lib/nfs/rmtab
mount -t rpc_pipefs sunrpc /var/lib/nfs/rpc_pipefs
mount -t nfsd nfsd /proc/fs/nfsd
rpcbind -w 2>/dev/null || true
opts=rw,sync,no_root_squash,insecure,no_subtree_check
exportfs -o $opts,fsid=0,crossmnt 127.0.0.1:$B
exportfs -o $opts,fsid=1 127.0.0.1:$B/srv
exportfs -o $opts,fsid=3 127.0.0.1:$B/p
rpc.mountd
echo 10 > /proc/fs/nfsd/nfsv4leasetime
echo 10 > /proc/fs/nfsd/nfsv4gracetime
modprobe -q lockd 2>/dev/null
# No delegation is granted while lockd is in grace either.
echo 10 > /proc/sys/fs/nfs/nlm_grace_period
rpc.nfsd 4
sleep 25
mount -t nfs -o vers=4.2,nolock 127.0.0.1:/srv $B/a || { echo "FAIL: mount a"; exit 1; }
exportfs -o $opts,fsid=2 127.0.0.1:$B/a
# An application on the re-exporting host with a delegation on h.
python3 $PWD/.github/ci/holder.py $B/a/h &
sleep 3
grep -h 'type: deleg' /proc/fs/nfsd/clients/*/states | sed 's/^/STATE: /'
T=$PWD/.github/ci/wire.py
cd $P/nfs4.1 && python3 $T || echo "FAIL: wire.py"
wait
umount $B/a 2>/dev/null
exit 0
