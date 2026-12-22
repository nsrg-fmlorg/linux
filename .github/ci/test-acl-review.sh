#!/bin/sh
# How one request, or one ordinary user, can cost more than it should.
set -u
uname -r
C=$PWD/.github/ci
P=$PWD/.pynfs
series=${SERIES:-v3}
[ -e /sys/module/kernel/parameters/shmem_nfs4acl ] || series=base
B=/run/rv
mkdir -p $B
mount -t tmpfs tmpfs $B
mkdir $B/d; mkdir $B/a $B/ap $B/d/sq $B/srv $B/p $B/ext4 $B/own $B/ns $B/ro $B/as
[ $series = base ] || echo 1 > /sys/module/kernel/parameters/shmem_nfs4acl
mount -t tmpfs -o mode=0777 tmpfs $B/srv
[ $series = base ] || echo 0 > /sys/module/kernel/parameters/shmem_nfs4acl
mount -t tmpfs -o mode=0777 tmpfs $B/p
truncate -s 64M $B/ext4.img; mkfs.ext4 -q $B/ext4.img; mount -o loop $B/ext4.img $B/ext4
for f in srv/f srv/i srv/o srv/m srv/big p/m p/f p/o ext4/f; do : > $B/$f; done
chown 1:1 $B/p/o

mount -t tmpfs tmpfs /var/lib/nfs
mkdir -p /var/lib/nfs/rpc_pipefs /var/lib/nfs/v4recovery
touch /var/lib/nfs/etab /var/lib/nfs/rmtab
mount -t rpc_pipefs sunrpc /var/lib/nfs/rpc_pipefs
mount -t nfsd nfsd /proc/fs/nfsd
printf '[General]\nDomain = ci.invalid\nPipefs-Directory = /var/lib/nfs/rpc_pipefs\n[Mapping]\nNobody-User = nobody\nNobody-Group = nogroup\n' > /run/idmapd.conf
mount --bind /run/idmapd.conf /etc/idmapd.conf
rpcbind -w 2>/dev/null || true
opts=rw,sync,no_root_squash,insecure,no_subtree_check
exportfs -o $opts,fsid=0,crossmnt 127.0.0.1:$B
exportfs -o $opts,fsid=1 127.0.0.1:$B/srv
exportfs -o $opts,fsid=2 127.0.0.1:$B/p
exportfs -o $opts,fsid=3 127.0.0.1:$B/ext4
rpc.mountd
echo 10 > /proc/fs/nfsd/nfsv4leasetime
echo 10 > /proc/fs/nfsd/nfsv4gracetime
rpc.nfsd 8
mkdir -p /run/rpc_pipefs
mount -t rpc_pipefs sunrpc /run/rpc_pipefs
printf '[general]\npipefs-directory = /run/rpc_pipefs\n[nfsd]\n[mapping]\nDomain = ci.invalid\n' > /run/nfs.conf
mount --bind /run/nfs.conf /etc/nfs.conf
rpc.idmapd -f -vvv > /run/idmapd.log 2>&1 &
sleep 15
for c in nametoid idtoname; do date +%s > /proc/net/rpc/nfs4.$c/flush; done

if [ $series != base ]; then
	# The only NFSv4 mount now, so that it shares its client with no other.
	echo "== an id that the namespace of the mount does not have"
	cat > /run/ns.py <<'PY'
import sys
sys.path.insert(1, sys.argv[1])
from pyn import *
s = session(b'ns')
for who, code in ((b'999', NFS4_OK), (b'4242', NFS4ERR_BADOWNER)):
    for flag in (0, 0x40):
        want('who %s, flag %x' % (who.decode(), flag),
             setattr_(s, [b'ns', b'o'], {ACL: [nfsace4(0, flag, 7, who)]}), code)
PY
	python3 $C/nsmount.py 127.0.0.1:/srv $B/ns
	exportfs -o $opts,fsid=9 127.0.0.1:$B/ns
	(cd $P/nfs4.1 && python3 /run/ns.py $C 2>&1 | grep -E '^(PASS|FAIL)' || echo "FAIL: ns.py")
	exportfs -u 127.0.0.1:$B/ns
	i=0; until umount $B/ns 2>/dev/null; do i=$((i+1)); [ $i -lt 30 ] || { echo "FAIL: umount ns"; break; }; sleep 1; done
fi

echo "== may an ordinary user turn the idmapper of a mount back on?"
echo N > /sys/module/nfsd/parameters/nfs4_disable_idmapping
cat > /run/own.py <<'PY'
import sys
sys.path.insert(1, sys.argv[1])
from pyn import *
s = session(b'own', 1, 1)
if sys.argv[2] == 'ghost':
    r = setattr_(s, [b'ap', b'o'], {ACL: [nfsace4(0, 0, 0x120081, b'ghost@ci.invalid')]})
    want('an id with no name on the server below', r, NFS4ERR_BADOWNER)
elif sys.argv[2] == 'owner':
    r = setattr_(s, [b'ap', b'o'], {OWNER: b'daemon@ci.invalid'})
else:
    r = setattr_(s, [b'ap', b'o'], {ACL: [nfsace4(0, 0, 0x120081, b'daemon@ci.invalid')]})
print('remote', sys.argv[2], st(r))
PY
try() {
	mount -t nfs -o vers=4.2,nolock,nosharecache 127.0.0.1:/p $B/ap || { echo "FAIL: mount ap"; return; }
	exportfs -o $opts,fsid=6 127.0.0.1:$B/ap
	dmesg -c > /dev/null
	what=$1; shift
	"$@"; echo "rc $?"
	if dmesg | grep -q 'Reenabling the idmapper'; then r=yes; else r=no; fi
	echo "MEASURE: $what turns the idmapper on: $r"
	exportfs -u 127.0.0.1:$B/ap
	i=0; until umount $B/ap 2>/dev/null; do i=$((i+1)); [ $i -lt 30 ] || { echo "FAIL: umount ap"; break; }; sleep 1; done
}
u="setpriv --reuid 1 --regid 1 --clear-groups"
try "local, uid 1, chown of its own file to itself" $u chown 1 $B/ap/o
try "local, uid 1, chgrp of its own file to its group" $u chgrp 1 $B/ap/o
try "local, uid 1, nfs4_setfacl with an unknown name" $u nfs4_setfacl -a A::nosuch@nowhere:r $B/ap/o
cd $P/nfs4.1
try "remote, uid 1, SETATTR of owner to itself" python3 /run/own.py $C owner
try "remote, uid 1, SETATTR of an acl" python3 /run/own.py $C acl
if [ $series != base ]; then
	# nfsd maps this name to an id that the server below then refuses.
	cat /proc/net/rpc/nfs4.nametoid/content
	d=$(awk '$2 == "user" { print $1; exit }' /proc/net/rpc/nfs4.nametoid/content)
	echo "$d user ghost@ci.invalid $(($(date +%s) + 600)) 4242" > /proc/net/rpc/nfs4.nametoid/channel
	try "remote, uid 1, an id with no name" python3 /run/own.py $C ghost
fi
echo Y > /sys/module/nfsd/parameters/nfs4_disable_idmapping

mount -t nfs -o vers=4.2,nolock,nosharecache 127.0.0.1:/p $B/ap
mount -t nfs -o vers=4.2,nolock,nosharecache 127.0.0.1:/srv $B/a
mount -t nfs -o vers=4.2,nolock,nosharecache 127.0.0.1:/srv $B/d/sq
exportfs -o $opts,fsid=6 127.0.0.1:$B/ap
exportfs -o $opts,fsid=7 127.0.0.1:$B/a
exportfs -o rw,sync,root_squash,insecure,no_subtree_check,fsid=8 127.0.0.1:$B/d/sq
mount -t nfs -o vers=4.2,nolock,nosharecache 127.0.0.1:/p $B/ro
mount -t nfs -o vers=4.2,nolock,nosharecache 127.0.0.1:/p $B/as
exportfs -o ro,sync,no_root_squash,insecure,no_subtree_check,fsid=10 127.0.0.1:$B/ro
exportfs -o rw,sync,all_squash,anonuid=1,anongid=1,insecure,no_subtree_check,fsid=11 127.0.0.1:$B/as
python3 $C/review.py $series 2>&1 | grep -v '^INFO' || echo "FAIL: review.py"
grep -c nosuch /run/idmapd.log
umount $B/ap $B/a $B/ro $B/as $B/d/sq 2>/dev/null
echo "PASS: review ran"
exit 0
