#!/bin/sh
# Whose is a file when the server says that its owner is 4294967296?  nfsd
# cannot say that, so a proxy changes the reply.
set -u
uname -r
B=/run/id
mkdir -p $B
mount -t tmpfs t $B
mkdir $B/s $B/c
: > $B/s/f; chown 1234567890:1234567890 $B/s/f
: > $B/s/max; chown 4294967294:4294967294 $B/s/max
: > $B/s/plain; chown 1000:1000 $B/s/plain
mount -t tmpfs v /var/lib/nfs
mkdir -p /var/lib/nfs/rpc_pipefs /var/lib/nfs/v4recovery /var/lib/nfs/sm
touch /var/lib/nfs/etab /var/lib/nfs/rmtab
mount -t rpc_pipefs sunrpc /var/lib/nfs/rpc_pipefs
mount -t nfsd nfsd /proc/fs/nfsd
rpcbind -w 2>/dev/null || true
exportfs -i -o rw,insecure,no_subtree_check,no_root_squash,fsid=0 127.0.0.1:$B/s
rpc.mountd
echo 10 > /proc/fs/nfsd/nfsv4leasetime
echo 10 > /proc/fs/nfsd/nfsv4gracetime
rpc.nfsd 4
python3 "$(dirname "$0")/rewrite.py" 1234567890 4294967296 &
p=$!
sleep 2
is() { [ "$2" = "$3" ] && echo "PASS: $1 is $2" || echo "FAIL: $1 is $2, not $3"; }
timeout 60 mount -t nfs -o vers=4.2,noac 127.0.0.1:/ $B/c || echo "FAIL: mount"
is "without the proxy, f" "$(timeout 30 stat -c %u:%g $B/c/f)" 1234567890:1234567890
umount $B/c
timeout 60 mount -t nfs -o vers=4.2,noac,port=2050 127.0.0.1:/ $B/c || echo "FAIL: mount through the proxy"
u=$(timeout 60 stat -c %u:%g $B/c/f)
echo "MEASURE: 4294967296 is shown as $u"
case "$u" in 0:*|*:0|'') echo "FAIL: 4294967296 became $u";; *) echo "PASS: 4294967296 is not root";; esac
is "a small id" "$(timeout 30 stat -c %u:%g $B/c/plain)" 1000:1000
is "the largest id" "$(timeout 30 stat -c %u:%g $B/c/max)" 4294967294:4294967294
umount $B/c
kill $p
exportfs -ua
rpc.nfsd 0
