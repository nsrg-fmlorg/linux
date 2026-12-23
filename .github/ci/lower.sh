#!/bin/sh
# The server underneath, with a network and /run of its own.
set -u
mount -t tmpfs r /run
mkdir -p /run/rpcbind
until ip link show v1 > /dev/null 2>&1; do sleep 1; done
ip link set lo up
ip addr add 10.9.9.2/24 dev v1
ip link set v1 up
mount -t tmpfs t /mnt
mkdir /mnt/child /mnt/parent
mount -t tmpfs c /mnt/child
mount -t tmpfs p /mnt/parent
mkdir /mnt/parent/m
for f in a b y z; do : > /mnt/parent/$f; done
mount -t tmpfs v /var/lib/nfs
mkdir -p /var/lib/nfs/rpc_pipefs /var/lib/nfs/v4recovery /var/lib/nfs/sm
touch /var/lib/nfs/etab /var/lib/nfs/rmtab
mount -t rpc_pipefs sunrpc /var/lib/nfs/rpc_pipefs
mount -t nfsd nfsd /proc/fs/nfsd
rpcbind -w || rpcbind
o=rw,insecure,no_subtree_check,no_root_squash
exportfs -i -o $o,fsid=0 10.9.9.1:/mnt
exportfs -i -o $o,fsid=11 10.9.9.1:/mnt/child
exportfs -i -o $o,fsid=12 10.9.9.1:/mnt/parent
rpc.mountd
echo 10 > /proc/fs/nfsd/nfsv4leasetime
echo 10 > /proc/fs/nfsd/nfsv4gracetime
rpc.nfsd 8
echo "lower server is up"
exec sleep 100000
