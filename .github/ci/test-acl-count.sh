#!/bin/sh
# A SETATTR whose ACL has as many ACEs as fit in the request.  Decoded, each
# ACE is larger than on the wire, and nfsd must refuse the count rather than
# ask kmalloc() for more than KMALLOC_MAX_SIZE, which warns.
set -u
uname -r
B=/run/cnt
mkdir -p $B
mount -t tmpfs tmpfs $B
mkdir $B/srv
mount -t tmpfs tmpfs /var/lib/nfs
mkdir -p /var/lib/nfs/rpc_pipefs /var/lib/nfs/v4recovery
touch /var/lib/nfs/etab /var/lib/nfs/rmtab
mount -t rpc_pipefs sunrpc /var/lib/nfs/rpc_pipefs
mount -t nfsd nfsd /proc/fs/nfsd
rpcbind -w 2>/dev/null || true
opts=rw,sync,no_root_squash,insecure,no_subtree_check
exportfs -o $opts,fsid=0,crossmnt 127.0.0.1:$B
rpc.mountd
# The largest the administrator may set; requests can then be this big.
echo 4194304 > /proc/fs/nfsd/max_block_size
cat /proc/fs/nfsd/max_block_size
rpc.nfsd 4
dmesg -c > /dev/null
# 140000 ACEs: 2.8 MB on the wire, 4.5 MB decoded.
python3 $(dirname $0)/nfs4count.py 127.0.0.1 140000
# A count that fits must still decode.
python3 $(dirname $0)/nfs4count.py 127.0.0.1 1000
dmesg | grep -B2 -A12 'WARNING' | head -40
if dmesg | grep -q 'WARNING'; then
	echo "FAIL: decoding a large ACL warned"
else
	echo "PASS: no warning for a large ACL"
fi
