# The old ports and the new one: system.nfs4_acl and system.nfs4_dacl do not
# show the ACEs of principals RFC 8881 does not have and keep them on a write;
# system.nfs4_xdacl shows all and sets what it is given.  Sourced after
# ownerrights-lib.sh by the scripts that set up the filesystem and the mounts.
#
# XT is where the nfs4-acl-tools with --xdacl are; the ones in PATH are the
# distribution's and know nothing of it.

XT=${XT:-$PWD/.xdtools/bin}
XG="$XT/nfs4_getfacl --xdacl"
XS="$XT/nfs4_setfacl --xdacl"
XPY=$(dirname "$0")/xdacl.py
OR='OWNER_RIGHTS@'

# The whole ACL as the server holds it: text, and the raw value.
full() { $XG "$1" 2>/dev/null | grep -v '^#'; }
raw() { getfattr -e hex -n system.nfs4_xdacl "$1" 2>/dev/null | sed -n 's/^system.nfs4_xdacl=//p'; }
# What an old port shows through a view.
old() { nfs4_getfacl "$1" 2>/dev/null | grep -v '^#'; }
# The distribution's nfs4-acl-tools (0.3.7) has no --dacl; the ones built
# from master have, and know nothing of the principal either.
oldd() { $XT/nfs4_getfacl --dacl "$1" 2>/dev/null | grep -v '^#'; }
count() { grep -c "$OR" || true; }

# switches <xdacl 0|1> <legacy_extended 0|1> [number]: nfsd is not to be
# told while it runs, and a client reads the number when it mounts, so the
# caller has unmounted and mounts again afterwards.
switches() {
	rpc.nfsd 0
	echo "$1" > /sys/module/nfsd/parameters/xdacl
	echo "$2" > /proc/sys/fs/nfs4_acl_legacy_extended
	echo "${3:-95}" > /sys/module/nfsd/parameters/xdacl_attr
	echo "${3:-95}" > /sys/module/nfs/parameters/xdacl_attr
	rpc.nfsd 8
	sleep 12
	echo "== xdacl=$1 legacy_extended=$2 number=${3:-95}"
}

A1="A::OWNER@:$FULL"; A2="A:g:3000:$GRP"; A3='A::EVERYONE@:rtncy'
E1="A::$OR:c"
shape() {
	case $1 in
	first) echo "$E1,$A1,$A2,$A3" ;;
	mid) echo "$A1,$E1,$A2,$A3" ;;
	last) echo "$A1,$A2,$A3,$E1" ;;
	two) echo "$E1,$A1,$A2,D::$OR:C,$A3" ;;
	esac
}

# kept <description> <server file> <view file> <the whole ACL before>: the
# ACL the server holds now is the one old-client-design 11.3 gives for what
# the old port shows now.
kept() {
	old "$3" > $W/now.txt; full "$2" > $W/after.txt
	want "$1: nothing of it is shown" "$(count < $W/now.txt)" 0
	want "$1: kept in place" "$(python3 $XPY keep "$4" $W/now.txt $W/after.txt)" same
}

# oldport <label> <server dir> <view dir> <shape>: every way an old client
# rewrites an ACL, as root.
oldport() {
	LABEL="$1 $4"; s=$2/f; c=$3/f; shp=$4
	echo; echo "##### $LABEL"
	mkdir -p $2; chmod 777 $2
	reset() { rm -f $s; echo a > $s; $XS -s "$(shape $shp)" $s; full $s > $W/before.txt; R0=$(raw $s); }

	reset; echo "  whole:"; sed 's/^/    /' $W/before.txt
	echo "  old port:"; old $c | sed 's/^/    /'
	want "the old port does not show it" "$(old $c | count)" 0
	want "the old port shows the others" "$(old $c | grep -c .)" 3
	old $c > $W/t.txt; nfs4_setfacl -S $W/t.txt $c; R=$?
	want "text read and written back" $R 0
	want "text copy back changes nothing" "$(raw $s)" "$R0"
	reset
	val=$(getfattr -e hex -n system.nfs4_acl $c 2>/dev/null | sed -n 's/^system.nfs4_acl=//p')
	setfattr -n system.nfs4_acl -v "$val" $c; R=$?
	want "raw value read and written back" $R 0
	want "raw copy back changes nothing" "$(raw $s)" "$R0"
	reset; nfs4_setfacl -a A::2003:r $c; R=$?
	want "an entry added in front" $R 0; kept "added in front" $s $c $W/before.txt
	reset; nfs4_setfacl -a A::2003:r 3 $c; R=$?
	want "an entry added third" $R 0; kept "added third" $s $c $W/before.txt
	reset; nfs4_setfacl -x 1 $c; R=$?
	want "the first entry removed" $R 0; kept "first removed" $s $c $W/before.txt
	reset; nfs4_setfacl -s A::EVERYONE@:r $c; R=$?
	want "replaced by one entry" $R 0; kept "replaced" $s $c $W/before.txt
	reset; setfattr -n system.nfs4_acl -v 0x00000000 $c; R=$?
	want "an empty ACL written" $R 0; kept "emptied" $s $c $W/before.txt
	want "emptied: the entry is all there is" "$(full $s | grep -c .)" "$(count < $W/before.txt)"
	reset; nfs4_setfacl -a "$E1" $c 2>$W/err.txt; R=$?
	echo "  $(head -1 $W/err.txt)"
	want "the old port refuses the principal" "$(nz $R)" refused
	want "and the ACL is as it was" "$(raw $s)" "$R0"
}

# olddacl <label> <server dir> <view dir>: the same by the dacl attribute.
olddacl() {
	LABEL="$1 dacl"; s=$2/fd; c=$3/fd
	echo; echo "##### $LABEL"
	rm -f $s; echo a > $s; $XS -s "$(shape mid)" $s; full $s > $W/before.txt; R0=$(raw $s)
	want "the dacl does not show it" "$(oldd $c | count)" 0
	want "the dacl shows the others" "$(oldd $c | grep -c .)" 3
	val=$(getfattr -e hex -n system.nfs4_dacl $c 2>/dev/null | sed -n 's/^system.nfs4_dacl=//p')
	setfattr -n system.nfs4_dacl -v "$val" $c; R=$?
	want "dacl read and written back" $R 0
	want "dacl copy back changes nothing" "$(raw $s)" "$R0"
	$XT/nfs4_setfacl --dacl -a A::2003:r $c; R=$?
	want "an entry added by the dacl" $R 0
	oldd $c > $W/now.txt; full $s > $W/after.txt
	want "dacl add: kept in place" "$(python3 $XPY keep $W/before.txt $W/now.txt $W/after.txt)" same
	$XT/nfs4_setfacl --dacl -a "$E1" $c 2>/dev/null; R=$?
	want "the dacl refuses the principal" "$(nz $R)" refused
}

# newport <label> <server dir> <view dir>: read, add, move and remove by the
# xdacl.
newport() {
	LABEL="$1 xdacl"; s=$2/fx; c=$3/fx
	echo; echo "##### $LABEL"
	mkdir -p $2; chmod 777 $2
	rm -f $s; echo a > $s; nfs4_setfacl -s "$A1,$A2,$A3" $s
	$XS -i 2 -a "$E1" $c; R=$?
	want "the entry added second" $R 0
	want "it is where it was put" "$(full $s | sed -n 2p | count)" 1
	want "the xdacl shows it" "$($XG $c | count)" 1
	# With legacy_extended set the old port carries it as well.
	lx=$(cat ${SW:-/proc/sys/fs/nfs4_acl_legacy_extended} 2>/dev/null || echo 0)
	want "the old port shows it as legacy_extended says" "$(old $c | count)" "$lx"
	$XS -s "$(shape last)" $c; R=$?
	want "the ACL set with it last" $R 0
	want "is stored with it last" "$(full $s | sed -n 4p | count)" 1
	want "and nothing else of it" "$(full $s | count)" 1
	val=$(getfattr -e hex -n system.nfs4_xdacl $c 2>/dev/null | sed -n 's/^system.nfs4_xdacl=//p')
	want "the view and the server agree" "$val" "$(raw $s)"
	$XS -x "$E1" $c; R=$?
	want "the entry removed" $R 0
	want "it is gone" "$(full $s | count)" 0
	want "the others are there" "$(full $s | grep -c .)" 3
}

# noxdacl <label> <view file>: where the attribute is not offered.
noxdacl() {
	LABEL="$1"
	$XG $2 >$W/out.txt 2>&1; R=$?
	echo "  rc=$R $(head -1 $W/out.txt)"
	want "no xdacl here" "$(grep -c '^[AD]:' $W/out.txt)" 0
}

# copies <label> <dir>: what the tools that copy xattrs make of the names.
# Nothing is judged: the rows are the record.
copies() {
	LABEL="$1"; d=$2
	echo; echo "##### $LABEL: tools that copy xattrs"
	rm -rf $d; mkdir -p $d/dst; echo a > $d/src
	$XS -s "$(shape mid)" $d/src; nfs4_setfacl -a A::2003:r $d/src
	echo "  listxattr: $(getfattr -d -m - $d/src 2>/dev/null | grep -v '^#' | cut -d= -f1 | tr '\n' ' ')"
	t() { # name, command
		rm -rf $d/dst/* $d/x.tar; sh -c "$2" >$W/out.txt 2>&1; R=$?
		f=$(ls $d/dst | head -1)
		echo "NOTE: $LABEL: $1: rc=$R whole=$(full $d/dst/$f | tr '\n' ' ')"
		[ ! -s $W/out.txt ] || head -2 $W/out.txt | sed 's/^/    /'
	}
	t "cp" "cp $d/src $d/dst/f"
	t "cp -p" "cp -p $d/src $d/dst/f"
	t "cp --preserve=xattr" "cp --preserve=xattr $d/src $d/dst/f"
	t "cp -a" "cp -a $d/src $d/dst/f"
	t "rsync -a" "rsync -a $d/src $d/dst/f"
	t "rsync -aX" "rsync -aX $d/src $d/dst/f"
	t "rsync -aAX" "rsync -aAX $d/src $d/dst/f"
	t "tar --xattrs" "tar -C $d --xattrs -cf $d/x.tar src && tar -C $d/dst --xattrs -xf $d/x.tar"
	t "tar --xattrs --xattrs-include=*" "tar -C $d --xattrs --xattrs-include='*' -cf $d/x.tar src && tar -C $d/dst --xattrs --xattrs-include='*' -xf $d/x.tar"
}

# What follows runs against nfsd on this machine.  S is the directory of the
# filesystem under test, exported as /$EX under an fsid=0 root; B has the
# mount points m4.0, m4.1, m4.2, lo and up.  DACL=0 where the filesystem has
# no dacl of its own.
O=rw,sync,no_root_squash,insecure,no_subtree_check
DACL=${DACL:-1}
FS=${FS:-tmpfs}

# area of ownerrights-lib.sh, which takes S for its own.
xarea() { keepS=$S; area "$@"; S=$keepS; }

# local_suite <directory>: the ports on the filesystem itself.
local_suite() {
	for sh in first mid last two; do oldport "local" $1 $1 $sh; done
	[ $DACL = 0 ] || olddacl "local" $1 $1
	newport "local" $1 $1
}

mounts() {
	for v in 4.0 4.1 4.2; do
		timeout 30 mount -t nfs -o vers=$v,nolock,actimeo=0 127.0.0.1:/$EX $B/m$v ||
			echo "FAIL: mount v$v"
	done
	mount -t nfs -o vers=4.2,nolock,actimeo=0 127.0.0.1:/$EX $B/lo || echo "FAIL: mount lower"
	exportfs -o $O,fsid=9 127.0.0.1:$B/lo
	timeout 30 mount -t nfs -o vers=4.2,nolock,actimeo=0 127.0.0.1:/lo $B/up ||
		echo "FAIL: mount of the re-export"
}
umounts() {
	umount $B/up; exportfs -u 127.0.0.1:$B/lo
	umount $B/lo $B/m4.0 $B/m4.1 $B/m4.2
}

# pynfs <flag> <directory of the export> <minor version> [testserver options]
pynfs() {
	[ -d .pynfs/nfs4.1/server41tests ] || { echo "FAIL: pynfs was not fetched"; return; }
	f=$1; d=$2; mv=$3; shift 3
	(cd .pynfs/nfs4.1 && XD_DACL=$DACL timeout 300 ./testserver.py 127.0.0.1:/$EX/$d \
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
	ports=acl; [ $DACL = 0 ] || ports="acl dacl"
	for p in $ports; do
		echo a > $S/wire/drop-$p; $XS -s "$(shape mid)" $S/wire/drop-$p
	done
	R0=$(raw $S/wire/drop-acl)
	# Not offered, XD3, 4, 6 and 7 have nothing to do; offered, XD2.
	if [ $1 = 1 ]; then PYWARN=1; else PYWARN=4; fi
	XD_A=$1 XD_B=$2 pynfs xdacl wire 1
	XD_A=$1 XD_B=$2 pynfs xdacl wire 2
	PYWARN=0
	for p in $ports; do
		n=$(full $S/wire/drop-$p | count)
		if [ $2 = 0 ]; then
			want "dropping client, $p: the entry is still there" "$n" 1
			want "dropping client, $p: nothing changed" "$(raw $S/wire/drop-$p)" "$R0"
		else
			want "dropping client, $p: the entry is lost" "$n" 0
		fi
	done
}

nfs_suite() {
	echo "### the default: not offered, the old ports hide"
	LABEL="default"
	want "xdacl is off" "$(cat /sys/module/nfsd/parameters/xdacl)" N
	want "legacy_extended is 0" "$(cat /proc/sys/fs/nfs4_acl_legacy_extended)" 0
	mounts
	local_suite $S/l
	for v in 4.0 4.1 4.2; do
		for sh in first mid last; do oldport "v$v" $S/n$v $B/m$v/n$v $sh; done
		echo a > $S/n$v/nx; $XS -s "$(shape mid)" $S/n$v/nx
		noxdacl "v$v, not offered" $B/m$v/n$v/nx
	done
	[ $DACL = 0 ] || olddacl "v4.2" $S/n4.2 $B/m4.2/n4.2
	oldport "reexport" $S/re $B/up/re mid
	xarea "default: $FS v4.2 stock" $S/st $B/m4.2/st stock
	wire 0 0
	umounts

	echo "### offered, the old ports hide: the design"
	switches 1 0
	mounts
	for v in 4.1 4.2; do
		oldport "a=1 v$v" $S/n$v $B/m$v/n$v mid
		newport "a=1 v$v" $S/x$v $B/m$v/x$v
	done
	[ $DACL = 0 ] || olddacl "a=1 v4.2" $S/n4.2 $B/m4.2/n4.2
	oldport "a=1 reexport" $S/re $B/up/re mid
	newport "a=1 reexport" $S/rex $B/up/rex
	echo a > $S/n4.0/nx; $XS -s "$(shape mid)" $S/n4.0/nx
	noxdacl "a=1 v4.0" $B/m4.0/n4.0/nx
	oldport "a=1 v4.0" $S/n4.0 $B/m4.0/n4.0 mid
	wire 1 0
	LABEL="a=1 v4.0"
	mkdir -m 777 $S/p40
	(cd .pynfs/nfs4.0 2>/dev/null && timeout 300 ./testserver.py 127.0.0.1:/$EX/p40 \
	    --maketree --rundeps GATT6d) > $W/p40.txt 2>&1
	grep -A1 '^GATT6d' $W/p40.txt | paste - - | cut -c1-150
	want "NFSv4.0 lists no attribute past its own" "$(grep -c '^GATT6d .*: PASS$' $W/p40.txt)" 1
	grep -q '^GATT6d .*: PASS$' $W/p40.txt || tail -5 $W/p40.txt | sed 's/^/  /'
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
	xarea "a=0 b=1: $FS v4.2 or" $S/orb $B/m4.2/orb or
	umounts

	# A create with an ACL.  m1 is a member of the group the area belongs to.
	# crt <label> <directory> <who> <uid> <gid> <create: perm|ok> <setattr: perm|ok>
	# The tests work in tmp, which the creator makes so that it inherits.
	crt() {
		LABEL=$1
		rm -rf $S/$2/tmp; $(who $3) mkdir $S/$2/tmp
		XD_A=1 XD_B=$(cat /proc/sys/fs/nfs4_acl_legacy_extended) XD_CREATE=$6 \
		    XD_SETATTR=$7 \
		    XD_EXCLACL=$(cat /sys/module/nfsd/parameters/excl_create_acl) \
		    pynfs xdcreate $2 1 --uid=$4 --gid=$5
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
	# The owner's SETATTR after the EXCLUSIVE4 sets the mode, not the ACL.
	want "excl_create_acl is off" "$(cat /sys/module/nfsd/parameters/excl_create_acl)" N
	want "so has the one EXCLUSIVE4 made" "$(has area XC7)" 1
	want "whose mode was set" "$(stat -c %a $(ls -d $S/area/tmp/XC7_* | head -1))" 640
	# draft-ietf-nfsv4-acls-update-06 10.10: that SETATTR sets the ACL too,
	# which has no OWNER_RIGHTS@.
	echo Y > /sys/module/nfsd/parameters/excl_create_acl
	crt "excl_create_acl: member, area" area m1 2001 3000 perm perm
	want "the one EXCLUSIVE4 made has the ACL its owner set" "$(has area XC7)" 0
	echo N > /sys/module/nfsd/parameters/excl_create_acl
	crt "create: member, stock" stock m1 2001 3000 ok ok
	want "a file with an acl there has what was given" "$(nace stock XC1)" 2
	want "a directory too" "$(nace stock XC4)" 2
	crt "create: root, area" area root 0 0 ok ok
	want "root's acl keeps the entry handed down" "$(has area XC1)" 1
	want "with what root gave" "$(nace area XC1)" 3
	[ $DACL = 0 ] || want "root's dacl keeps it" "$(has area XC2)" 1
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
}
