#!/bin/sh
# The old ports and the new one on the tmpfs the CI patch has given NFSv4
# ACLs: on the server itself, over each NFSv4 minor version and through a
# re-export, with each setting of the two switches; then what a create with
# an ACL does in a directory that hands OWNER_RIGHTS@ down.
set -u
uname -r
. .github/ci/ownerrights-lib.sh
. .github/ci/xdacl-lib.sh
if ! grep -qx CONFIG_FS_NFS4_ACL_OWNER_RIGHTS=y .config; then
	echo "PASS: nothing to test without the option"; exit 0
fi
EXPECT=1
prep
[ -x $XT/nfs4_getfacl ] || echo "FAIL: no nfs4-acl-tools with --xdacl in $XT"

B=/run/xd
mkdir -p $B
mount -t tmpfs tmpfs $B
mkdir $B/srv $B/lo $B/up $B/m4.0 $B/m4.1 $B/m4.2
echo 2 > /sys/module/kernel/parameters/shmem_nfs4acl
mount -t tmpfs -o mode=0777 tmpfs $B/srv
echo 0 > /sys/module/kernel/parameters/shmem_nfs4acl
S=$B/srv
nfsd_up $B $S 1
O=rw,sync,no_root_squash,insecure,no_subtree_check

mounts() {
	for v in 4.0 4.1 4.2; do
		timeout 30 mount -t nfs -o vers=$v,nolock,actimeo=0 127.0.0.1:/srv $B/m$v ||
			echo "FAIL: mount v$v"
	done
	mount -t nfs -o vers=4.2,nolock,actimeo=0 127.0.0.1:/srv $B/lo || echo "FAIL: mount lower"
	exportfs -o $O,fsid=9 127.0.0.1:$B/lo
	timeout 30 mount -t nfs -o vers=4.2,nolock,actimeo=0 127.0.0.1:/lo $B/up ||
		echo "FAIL: mount of the re-export"
}
umounts() {
	umount $B/up; exportfs -u 127.0.0.1:$B/lo
	umount $B/lo $B/m4.0 $B/m4.1 $B/m4.2
}

# pynfs <flag> <directory under /srv> <minor version> [testserver options]
pynfs() {
	[ -d .pynfs/nfs4.1/server41tests ] || { echo "FAIL: pynfs was not fetched"; return; }
	f=$1; d=$2; mv=$3; shift 3
	(cd .pynfs/nfs4.1 && timeout 300 ./testserver.py 127.0.0.1:/srv/$d \
	    --nocleanup --minorversion=$mv "$@" $f) > $W/pynfs.txt 2>&1
	grep -E '^(XD|XC)[0-9]+ ' -A1 $W/pynfs.txt | grep -v '^--' | paste - - | cut -c1-170 |
	    sed "s/^/  $LABEL v4.$mv: /"
	n=$(grep -c ': PASS$' $W/pynfs.txt); x=$(grep -Ec ': (FAILURE|WARNING)$' $W/pynfs.txt)
	want "pynfs $f v4.$mv: tests that did not pass" "$x" "${PYWARN:-0}"
	[ "$n" != 0 ] || { echo "FAIL: $LABEL: pynfs $f v4.$mv ran nothing"; tail -5 $W/pynfs.txt; }
}

# wire <xdacl> <legacy_extended>: what goes over the wire, and the client
# that drops what it cannot read.
wire() {
	LABEL="wire a=$1 b=$2"
	rm -rf $S/wire; mkdir -m 777 $S/wire $S/wire/tmp
	for p in acl dacl; do
		echo a > $S/wire/drop-$p; $XS -s "$(shape mid)" $S/wire/drop-$p
	done
	R0=$(raw $S/wire/drop-acl)
	# Not offered, XD3, 4, 6 and 7 have nothing to do; offered, XD2.
	if [ $1 = 1 ]; then PYWARN=1; else PYWARN=4; fi
	XD_A=$1 XD_B=$2 pynfs xdacl wire 1
	XD_A=$1 XD_B=$2 pynfs xdacl wire 2
	PYWARN=0
	for p in acl dacl; do
		n=$(full $S/wire/drop-$p | count)
		if [ $2 = 0 ]; then
			want "dropping client, $p: the entry is still there" "$n" 1
			want "dropping client, $p: nothing changed" "$(raw $S/wire/drop-$p)" "$R0"
		else
			want "dropping client, $p: the entry is lost" "$n" 0
		fi
	done
}

echo "### the default: not offered, the old ports hide"
LABEL="default"
want "xdacl is off" "$(cat /sys/module/nfsd/parameters/xdacl)" N
want "legacy_extended is 0" "$(cat /proc/sys/fs/nfs4_acl_legacy_extended)" 0
mounts
for sh in first mid last two; do oldport "local" $S/l $S/l $sh; done
olddacl "local" $S/l $S/l
newport "local" $S/l $S/l
for v in 4.0 4.1 4.2; do
	for sh in first mid last; do oldport "v$v" $S/n$v $B/m$v/n$v $sh; done
	echo a > $S/n$v/nx; $XS -s "$(shape mid)" $S/n$v/nx
	noxdacl "v$v, not offered" $B/m$v/n$v/nx
done
olddacl "v4.2" $S/n4.2 $B/m4.2/n4.2
oldport "reexport" $S/re $B/up/re mid
area "default: tmpfs v4.2 stock" $S/st $B/m4.2/st stock
wire 0 0
umounts

echo "### offered, the old ports hide: the design"
switches 1 0
mounts
for v in 4.1 4.2; do
	oldport "a=1 v$v" $S/n$v $B/m$v/n$v mid
	newport "a=1 v$v" $S/x$v $B/m$v/x$v
done
olddacl "a=1 v4.2" $S/n4.2 $B/m4.2/n4.2
oldport "a=1 reexport" $S/re $B/up/re mid
newport "a=1 reexport" $S/rex $B/up/rex
echo a > $S/n4.0/nx; $XS -s "$(shape mid)" $S/n4.0/nx
noxdacl "a=1 v4.0" $B/m4.0/n4.0/nx
oldport "a=1 v4.0" $S/n4.0 $B/m4.0/n4.0 mid
wire 1 0
LABEL="a=1 v4.0"
mkdir -m 777 $S/p40
(cd .pynfs/nfs4.0 2>/dev/null && timeout 300 ./testserver.py 127.0.0.1:/srv/p40 \
    --maketree GATT6d) > $W/p40.txt 2>&1
grep -A1 '^GATT6d' $W/p40.txt | paste - - | cut -c1-150
want "NFSv4.0 lists no attribute past its own" "$(grep -c ': PASS$' $W/p40.txt)" 1
copies "a=1 local" $S/cp
copies "a=1 v4.2" $B/m4.2/cp
umounts

echo "### another number"
switches 1 0 93
mounts
newport "number 93 v4.2" $S/x93 $B/m4.2/x93
oldport "number 93 v4.2" $S/n93 $B/m4.2/n93 mid
umounts
if [ -d .pynfs/nfs4.1 ]; then
	sed -i 's/^const FATTR4_XDACL  *= 95;/const FATTR4_XDACL              = 93;/' \
	    .pynfs/nfs4.1/xdrdef/nfs4.x
	(cd .pynfs && ./setup.py build) >/dev/null 2>&1
	LABEL="number 93"; PYWARN=1; XD_A=1 XD_B=0 pynfs xdacl wire 1; PYWARN=0
	sed -i 's/^const FATTR4_XDACL  *= 93;/const FATTR4_XDACL              = 95;/' \
	    .pynfs/nfs4.1/xdrdef/nfs4.x
	(cd .pynfs && ./setup.py build) >/dev/null 2>&1
fi

echo "### offered, the old ports carry them too"
switches 1 1
mounts
LABEL="a=1 b=1"
echo a > $S/both; $XS -s "$(shape mid)" $S/both
want "the old port shows it" "$(old $B/m4.2/both | count)" 1
old $B/m4.2/both > $W/t.txt; nfs4_setfacl -S $W/t.txt $B/m4.2/both
want "and writes it back" "$(full $S/both | count)" 1
nfs4_setfacl -s "$A1" $B/m4.2/both
want "and can remove it" "$(full $S/both | count)" 0
newport "a=1 b=1 v4.2" $S/xb $B/m4.2/xb
wire 1 1
umounts

echo "### not offered, the old ports carry them: the tree before"
switches 0 1
mounts
LABEL="a=0 b=1"
echo a > $S/both; nfs4_setfacl -s "$(shape mid)" $B/m4.2/both
want "the old port sets it" "$(old $B/m4.2/both | count)" 1
noxdacl "a=0 b=1 v4.2" $B/m4.2/both
wire 0 1
area "a=0 b=1: tmpfs v4.2 or" $S/orb $B/m4.2/orb or
umounts

# A create with an ACL.  m1 is a member of the group the area belongs to.
# crt <label> <directory> <who> <uid> <gid> <create: perm|ok> <setattr: perm|ok>
# The tests work in tmp, which the creator makes so that it inherits.
crt() {
	LABEL=$1
	rm -rf $S/$2/tmp; $(who $3) mkdir $S/$2/tmp
	XD_A=1 XD_B=$(cat /proc/sys/fs/nfs4_acl_legacy_extended) XD_CREATE=$6 \
	    XD_SETATTR=$7 pynfs xdcreate $2 1 --uid=$4 --gid=$5
	for f in $S/$2/tmp/XC*; do
		[ -e "$f" ] || continue
		echo "  $(basename $f | cut -d_ -f1): $(stat -c %a $f) $(full $f | tr '\n' ' ')"
	done
}
has() { full $(ls -d $S/$1/tmp/$2_* | head -1) | count; }
nace() { full $(ls -d $S/$1/tmp/$2_* | head -1) | grep -c .; }

echo "### a create with an ACL"
switches 1 0
for d in area stock; do
	rm -rf $S/$d; mkdir $S/$d; chown 0:3000 $S/$d; chmod 770 $S/$d
done
$XS -s "A::OWNER@:$FULL,A:fdg:3000:$GRP,A:fd:$OR:c" $S/area
nfs4_setfacl -s "A::OWNER@:$FULL,A:fdg:3000:$GRP" $S/stock
want "create_acl_as_given is off" "$(cat /sys/module/nfsd/parameters/create_acl_as_given)" N

crt "create: member, area" area m1 2001 3000 perm perm
want "nothing was left but what had no ACL" "$(ls $S/area/tmp | grep -vc '^XC[67]_')" 0
want "the file made with a mode has the entry" "$(has area XC6)" 1
want "so has the one EXCLUSIVE4 made" "$(has area XC7)" 1
crt "create: member, stock" stock m1 2001 3000 ok ok
want "a file with an acl there has what was given" "$(nace stock XC1)" 2
want "a directory too" "$(nace stock XC4)" 2
crt "create: root, area" area root 0 0 ok ok
want "root's acl keeps the entry handed down" "$(has area XC1)" 1
want "with what root gave" "$(nace area XC1)" 3
want "root's dacl keeps it" "$(has area XC2)" 1
want "root's xdacl is as given" "$(has area XC3)" 0
want "root's directory keeps it" "$(has area XC4)" 1

echo "### a create with an ACL, as RFC 8881 6.4.3 has it"
rpc.nfsd 0; echo 1 > /sys/module/nfsd/parameters/create_acl_as_given; rpc.nfsd 8; sleep 12
crt "as given: member, area" area m1 2001 3000 ok perm
want "the member's acl is set, the entry kept" "$(has area XC1)" 1
want "with what the member gave" "$(nace area XC1)" 3
want "the member's xdacl is as given" "$(has area XC3)" 0
want "EXCLUSIVE4_1 the same" "$(has area XC5)" 1
rpc.nfsd 0; echo 1 > /proc/sys/fs/nfs4_acl_legacy_extended; rpc.nfsd 8; sleep 12
crt "as given, b=1: member, area" area m1 2001 3000 ok perm
want "the member's acl is all there is" "$(nace area XC1)" 2
want "and the entry is not in it" "$(has area XC1)" 0

echo "fails=$fails"
echo "PASS: the xdacl tables were printed"
