#!/bin/sh
# OWNER_RIGHTS@ on the tmpfs the CI patch has given NFSv4 ACLs: on the server
# itself, over each NFSv4 minor version, and through an NFSv4.2 re-export.
set -u
uname -r
. .github/ci/ownerrights-lib.sh
EXPECT=0
grep -qx CONFIG_FS_NFS4_ACL_OWNER_RIGHTS=y .config && EXPECT=1
# These tables are the ones from before the old ports hid the entry: have
# them carry it, as RFC 8881 would.  test-acl-xdacl.sh has the default.
s=/proc/sys/fs/nfs4_acl_legacy_extended
[ ! -e $s ] || echo 1 > $s
echo "EXPECT=$EXPECT"
prep

B=/run/or
mkdir -p $B
mount -t tmpfs tmpfs $B
mkdir $B/srv $B/lo $B/up
echo 2 > /sys/module/kernel/parameters/shmem_nfs4acl
mount -t tmpfs -o mode=0777 tmpfs $B/srv
echo 0 > /sys/module/kernel/parameters/shmem_nfs4acl
nfsd_up $B $B/srv 1

area "tmpfs local or" $B/srv/or $B/srv/or or
area "tmpfs local full" $B/srv/full $B/srv/full full
area "tmpfs local stock" $B/srv/stock $B/srv/stock stock

for v in 4.0 4.1 4.2; do
	m=$B/m$v; mkdir $m
	if ! timeout 30 mount -t nfs -o vers=$v,nolock,actimeo=0 127.0.0.1:/srv $m; then
		echo "FAIL: mount v$v"; continue
	fi
	area "tmpfs v$v or" $B/srv/or$v $m/or$v or
	[ $v != 4.2 ] || {
		area "tmpfs v$v full" $B/srv/full$v $m/full$v full
		area "tmpfs v$v stock" $B/srv/stock$v $m/stock$v stock
	}
done

# The NFSv4.2 client mount, exported again.
mount -t nfs -o vers=4.2,nolock,actimeo=0 127.0.0.1:/srv $B/lo || echo "FAIL: mount lower"
exportfs -o rw,sync,no_root_squash,insecure,no_subtree_check,fsid=9 127.0.0.1:$B/lo
if timeout 30 mount -t nfs -o vers=4.2,nolock,actimeo=0 127.0.0.1:/lo $B/up; then
	area "tmpfs reexport or" $B/srv/orre $B/up/orre or
	area "tmpfs reexport stock" $B/srv/stockre $B/up/stockre stock
else
	echo "FAIL: mount of the re-export"
fi

# RFC 8881 6.2.1.5: "xxxx@" is the form of a special identifier.  One that
# nfsd does not know is refused; a name of another domain is kept.
LABEL="unknown who"
u=$B/m4.2/who; : > $B/srv/who
as root "nfs4_setfacl -a A::INTERACTIVE@:r $u"
want "a special identifier nfsd does not know" "$(nz $R)" refused
as root "nfs4_setfacl -a D::NOSUCH@:r $u"
want "and in a deny entry" "$(nz $R)" refused
want "nothing of it was stored" "$(nfs4_getfacl $B/srv/who | grep -c '@:')" 0
as root "nfs4_setfacl -a A::alice@nowhere.example:r $u"
want "a name of another domain" "$(nz $R)" 0
want "is stored as it came" "$(nfs4_getfacl $B/srv/who | grep -c 'alice@nowhere.example')" 1
as root "nfs4_setfacl -a A::EVERYONE@:r $u"
want "a special identifier nfsd knows" "$(nz $R)" 0

# A filesystem that does not honour the entry refuses it.
mkdir $B/plain $B/store
mount -t tmpfs -o mode=0777 tmpfs $B/plain
echo 1 > /sys/module/kernel/parameters/shmem_nfs4acl
mount -t tmpfs -o mode=0777 tmpfs $B/store
echo 0 > /sys/module/kernel/parameters/shmem_nfs4acl
LABEL="other filesystems"
: > $B/store/f
as root "nfs4_setfacl -a A::2003:r $B/store/f"
want "a filesystem that only stores ACLs takes a user entry" "$(nz $R)" 0
as root "nfs4_setfacl -a A::OWNER_RIGHTS@:c $B/store/f"
want "a filesystem that only stores ACLs refuses the entry" "$(nz $R)" refused
exportfs -o rw,sync,no_root_squash,insecure,no_subtree_check,fsid=8 127.0.0.1:$B/plain
mkdir $B/pm; : > $B/plain/f
if timeout 30 mount -t nfs -o vers=4.2,nolock,actimeo=0 127.0.0.1:/plain $B/pm; then
	as root "nfs4_setfacl -a A::OWNER_RIGHTS@:c $B/pm/f"
	want "nfsd refuses the entry on a POSIX ACL filesystem" "$(nz $R)" refused
	as root "nfs4_setfacl -a A::2003:r $B/pm/f"
	want "nfsd still takes a user entry there" "$(nz $R)" 0
fi

echo "fails=$fails"
echo "PASS: the OWNER_RIGHTS@ tables were printed"
