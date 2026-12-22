#!/bin/sh
# ACLs over exports of filesystems that are not NFS mounts.  Each line tagged
# LOCALFS is compared with the same line from the kernel without the series.
set -u
uname -r
B=/run/lfs
mkdir -p $B
mount -t tmpfs tmpfs $B
mkdir $B/ext4 $B/xfs $B/tmpfs $B/c
truncate -s 64M $B/ext4.img; mkfs.ext4 -q $B/ext4.img && mount -o loop $B/ext4.img $B/ext4 || echo "FAIL: ext4"
truncate -s 320M $B/xfs.img; mkfs.xfs -q $B/xfs.img && mount -o loop $B/xfs.img $B/xfs || echo "FAIL: xfs"
mount -t tmpfs tmpfs $B/tmpfs

mount -t tmpfs tmpfs /var/lib/nfs
mkdir -p /var/lib/nfs/rpc_pipefs /var/lib/nfs/v4recovery
touch /var/lib/nfs/etab /var/lib/nfs/rmtab
mount -t rpc_pipefs sunrpc /var/lib/nfs/rpc_pipefs
mount -t nfsd nfsd /proc/fs/nfsd
rpcbind -w 2>/dev/null || true
opts=rw,sync,no_root_squash,insecure,no_subtree_check
exportfs -o $opts,fsid=0,crossmnt 127.0.0.1:$B
n=1
for fs in ext4 xfs tmpfs; do
	chmod 777 $B/$fs
	exportfs -o $opts,fsid=$n 127.0.0.1:$B/$fs
	n=$((n + 1))
done
rpc.mountd
echo 10 > /proc/fs/nfsd/nfsv4leasetime
echo 10 > /proc/fs/nfsd/nfsv4gracetime
rpc.nfsd 4
sleep 15

cat > /run/x.py <<'PY'
import errno, os, struct, sys
f, tag = sys.argv[1], sys.argv[2]
def ace(t, fl, m, who):
    w = who.encode()
    return struct.pack('>4I', t, fl, m, len(w)) + w + b'\0' * (-len(w) % 4)
def acl(*a):
    return struct.pack('>I', len(a)) + b''.join(a)
def run(what, fn):
    try:
        r = fn()
    except OSError as e:
        r = errno.errorcode[e.errno]
    print('LOCALFS:', tag, what, r.hex() if isinstance(r, bytes) else r)
X = 'system.nfs4_acl'
base = [ace(0, 0, 0x16019f, 'OWNER@'), ace(0, 0x40, 0x120081, 'GROUP@'), ace(0, 0, 0x120081, 'EVERYONE@')]
run('list', lambda: sorted(os.listxattr(f)))
run('get', lambda: os.getxattr(f, X))
for name, v in (
    ('named', acl(ace(0, 0, 7, '1234'), *base)),
    ('group', acl(ace(0, 0x40, 1, '1235'), *base)),
    ('unknown', acl(ace(0, 0, 7, 'nosuch@nowhere'), *base)),
    ('unknowngroup', acl(ace(0, 0x40, 7, 'nosuch@nowhere'), *base)),
    ('special', acl(ace(0, 0, 7, 'OWNER_RIGHTS@'), *base)),
    ('groupflag', acl(ace(0, 0x40, 7, 'EVERYONE@'))),
    ('inherited', acl(ace(0, 0x80, 7, '1234'), *base)),
    ('audit', acl(ace(2, 0, 7, '1234'), *base)),
    ('retention', acl(ace(0, 0, 0x607, '1234'), *base)),
    ('deny', acl(ace(1, 0, 2, '1234'), *base)),
    ('inherit', acl(ace(0, 3, 7, '1234'), *base)),
    ('empty', acl()),
    ('dup', acl(*[ace(0, 0, 1, str(3000 + i)) for i in range(20)], *base)),
):
    run('set ' + name, lambda: os.setxattr(f, X, v))
    run('get after ' + name, lambda: os.getxattr(f, X))
for x in ('dacl', 'sacl'):
    run('get ' + x, lambda: os.getxattr(f, 'system.nfs4_' + x))
    run('set ' + x, lambda: os.setxattr(f, 'system.nfs4_' + x, b'\0\0\0\0' + acl(*base)))
PY

for fs in ext4 xfs tmpfs; do
	for v in 4.0 4.1 4.2; do
		mount -t nfs -o vers=$v,nolock,noac 127.0.0.1:/$fs $B/c || { echo "FAIL: mount $fs $v"; continue; }
		: > $B/$fs/f$v
		mkdir $B/$fs/d$v
		ln -s f$v $B/$fs/l$v
		awk -v m=" $B/c " '/^device / { on = index($0, m) > 0 }
			on && $1 == "nfsv4:" { sub(/,sessions.*|,lease.*/, ""); print }' /proc/self/mountstats |
			sed "s/^/LOCALFS: $fs $v /"
		python3 /run/x.py $B/c/f$v "$fs $v file"
		python3 /run/x.py $B/c/d$v "$fs $v dir"
		(umask 027; : > $B/c/d$v/new; mkdir $B/c/d$v/newdir)
		for x in f$v d$v d$v/new d$v/newdir; do
			stat -c '%a' $B/$fs/$x
			getfacl -cn $B/$fs/$x
		done | sed "s/^/LOCALFS: $fs $v server /"
		umount $B/c
	done
	mount -t nfs -o vers=3,nolock,noac 127.0.0.1:$B/$fs $B/c || { echo "FAIL: mount $fs 3"; continue; }
	: > $B/c/f3
	setfacl -m u:1234:rw $B/c/f3; echo "LOCALFS: $fs 3 rc $?"
	getfacl -cn $B/c/f3 | sed "s/^/LOCALFS: $fs 3 /"
	getfacl -cn $B/$fs/f3 | sed "s/^/LOCALFS: $fs 3 server /"
	umount $B/c
done
echo "PASS: localfs ran"
