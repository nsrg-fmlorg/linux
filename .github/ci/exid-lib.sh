# The EXCHANGE_ID flag of a client that knows the principals RFC 8881 does
# not have.  An old connection (the flag not set, not answered, or NFSv4.0)
# sees system.nfs4_acl and system.nfs4_dacl without them, and they are kept
# on a write; a new one sees and sets them there as they are.  The server's
# own system.nfs4_xdacl shows all.  Sourced after ownerrights-lib.sh.
#
# XT is where the nfs4-acl-tools with --xdacl are; the ones in PATH are the
# distribution's and know nothing of the principal.  NU is where the
# nfs-utils that knows extwho= is installed.

XT=${XT:-$PWD/.xdtools/bin}
XG="$XT/nfs4_getfacl --xdacl"
XS="$XT/nfs4_setfacl --xdacl"
XPY=$(dirname "$0")/xdacl.py
OR='OWNER_RIGHTS@'
FLAG=0x800	# provisional, as the kernel's parameters say

# The whole ACL as the server holds it: text, and the raw value.
full() { $XG "$1" 2>/dev/null | grep -v '^#'; }
raw() { getfattr -e hex -n system.nfs4_xdacl "$1" 2>/dev/null | sed -n 's/^system.nfs4_xdacl=//p'; }
# What an old port shows through a view.
old() { nfs4_getfacl "$1" 2>/dev/null | grep -v '^#'; }
# The distribution's nfs4-acl-tools (0.3.7) has no --dacl; the ones built
# from master have, and know nothing of the principal either.
oldd() { $XT/nfs4_getfacl --dacl "$1" 2>/dev/null | grep -v '^#'; }
count() { grep -c "$OR" || true; }
# The xdacl's value without its flag word: a write by the acl sets
# ACL_PROTECTED on ZFS (draft-ietf-nfsv4-acls-update 8.2.3).
noflag() { [ "${FS:-tmpfs}" = zfs ] && echo "${1#0x????????}" || echo "$1"; }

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
	# A local write keeps by count; nfsd's rule is for NFS clients.
	lk=0; [ "$2" != "$3" ] || lk=1
	want "$1: kept in place" "$(XO_LOCAL=$lk python3 $XPY keep "$4" $W/now.txt $W/after.txt)" same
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
	want "text copy back changes nothing" "$(noflag $(raw $s))" "$(noflag $R0)"
	reset
	val=$(getfattr -e hex -n system.nfs4_acl $c 2>/dev/null | sed -n 's/^system.nfs4_acl=//p')
	setfattr -n system.nfs4_acl -v "$val" $c; R=$?
	want "raw value read and written back" $R 0
	want "raw copy back changes nothing" "$(noflag $(raw $s))" "$(noflag $R0)"
	# decisions 2026-12-11 (b): an entry between the others refuses a
	# change; one at the head or the tail stays there.
	case $shp in mid|two) between=1 ;; *) between=0 ;; esac
	# Only an NFS client's write; a local one keeps by count.
	[ "$2" != "$3" ] || between=0
	changed() { # description, rc
		if [ $between = 1 ]; then
			want "$1: refused" "$(nz $2)" refused
			want "$1: the ACL is as it was" "$(noflag $(raw $s))" "$(noflag $R0)"
		else
			want "$1" $2 0; kept "$1" $s $c $W/before.txt
		fi
	}
	reset; nfs4_setfacl -a A::2003:r $c 2>/dev/null; changed "an entry added in front" $?
	reset; nfs4_setfacl -a A::2003:r 3 $c 2>/dev/null; changed "an entry added third" $?
	reset; nfs4_setfacl -x 1 $c 2>/dev/null; changed "the first entry removed" $?
	reset; nfs4_setfacl -s A::EVERYONE@:r $c 2>/dev/null; changed "replaced by one entry" $?
	reset; setfattr -n system.nfs4_acl -v 0x00000000 $c 2>/dev/null; R=$?
	if [ $between = 1 ]; then
		want "an empty ACL: refused" "$(nz $R)" refused
	else
		want "an empty ACL written" $R 0
		[ "${FS:-tmpfs}" = zfs ] || kept "emptied" $s $c $W/before.txt
	fi
	if [ $between = 1 ]; then
		want "emptied: the ACL is as it was" "$(noflag $(raw $s))" "$(noflag $R0)"
	elif [ "${FS:-tmpfs}" = zfs ]; then
		# draft-ietf-nfsv4-acls-update-06 5.2: the mode's ACEs, and it.
		want "emptied: the mode's ACEs are there" "$(full $s | grep -c EVERYONE@)" 1
	else
		want "emptied: the entry is all there is" "$(full $s | grep -c .)" "$(count < $W/before.txt)"
	fi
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
	$XT/nfs4_setfacl --dacl -a A::2003:r $c 2>/dev/null; R=$?
	if [ "$2" = "$3" ]; then
		# Local: kept by count.
		want "an entry added by the dacl" $R 0
		oldd $c > $W/now.txt; full $s > $W/after.txt
		want "dacl add: kept in place" "$(XO_LOCAL=1 python3 $XPY keep $W/before.txt $W/now.txt $W/after.txt)" same
	else
		# The entry stands between the others: decisions 2026-12-11 (b).
		want "an entry added by the dacl: refused" "$(nz $R)" refused
		want "dacl add: the ACL is as it was" "$(raw $s)" "$R0"
	fi
	$XT/nfs4_setfacl --dacl -a "$E1" $c 2>/dev/null; R=$?
	want "the dacl refuses the principal" "$(nz $R)" refused
}


# switches <server flag> <client flag> <legacy_extended>: what nfsd and the
# client are told the flag is, 0 for none.  A client says it at EXCHANGE_ID
# and nfsd keeps it for the client ID, so the caller has unmounted, and
# mounts again afterwards.
switches() {
	rpc.nfsd 0
	echo "$1" > /sys/module/nfsd/parameters/exchid_extwho
	echo "$2" > /sys/module/nfs/parameters/exchid_extwho
	echo "$3" > /proc/sys/fs/nfs4_acl_legacy_extended
	rpc.nfsd 8
	sleep 12
	SRVF=$1; CLIF=$2
	echo "== server=$1 client=$2 legacy_extended=$3"
}

# newport <label> <server dir> <view dir>: a new connection reads and sets
# the principal in the acl and dacl, with the tools as distributed.
newport() {
	LABEL="$1 new"; s=$2/fe; c=$3/fe
	echo; echo "##### $LABEL"
	mkdir -p $2; chmod 777 $2
	rm -f $s; echo a > $s; $XS -s "$(shape mid)" $s; R0=$(raw $s)
	want "the acl shows it" "$(old $c | count)" 1
	want "where it is" "$(old $c | sed -n 2p | count)" 1
	# The dacl is not in NFSv4.0, and system.nfs4_xdacl is the client's
	# view only where it set the flag; extwho=new shows all to the others.
	xview=$DACL
	[ "${CLIF:-0}" != 0 ] || xview=0
	case $3 in *m4.0*) xview=0 ;; esac
	if [ $xview != 0 ]; then
		want "the dacl shows it" "$(oldd $c | count)" 1
		want "system.nfs4_xdacl shows it" "$($XG $c | count)" 1
	fi
	val=$(getfattr -e hex -n system.nfs4_acl $c 2>/dev/null | sed -n 's/^system.nfs4_acl=//p')
	setfattr -n system.nfs4_acl -v "$val" $c; R=$?
	want "raw value read and written back" $R 0
	want "raw copy back changes nothing" "$(noflag $(raw $s))" "$(noflag $R0)"
	nfs4_setfacl -s "$(shape last)" $c; R=$?
	want "the ACL set with it last" $R 0
	want "is stored with it last" "$(full $s | sed -n 4p | count)" 1
	want "and nothing else of it" "$(full $s | count)" 1
	nfs4_setfacl -x "$E1" $c; R=$?
	want "the entry removed" $R 0
	want "it is gone" "$(full $s | count)" 0
	want "the others are there" "$(full $s | grep -c .)" 3
	nfs4_setfacl -a "$E1" 2 $c; R=$?
	want "the entry added second" $R 0
	want "it is where it was put" "$(full $s | sed -n 2p | count)" 1
	if [ $xview != 0 ]; then
		$XS -s "$(shape first)" $c; R=$?
		want "set by system.nfs4_xdacl" $R 0
		want "first" "$(full $s | sed -n 1p | count)" 1
	fi
}

# noxdacl <label> <view file>: an old connection has no system.nfs4_xdacl.
noxdacl() {
	LABEL="$1"
	$XG $2 >$W/out.txt 2>&1; R=$?
	echo "  rc=$R $(head -1 $W/out.txt)"
	want "no system.nfs4_xdacl here" "$(grep -c '^[AD]:' $W/out.txt)" 0
}

# What follows runs against nfsd on this machine.  S is the directory of the
# filesystem under test, exported as /$EX under an fsid=0 root; B has the
# mount points m4.0, m4.1, m4.2, lo and up.  DACL=0 where the filesystem has
# no dacl of its own.
O=rw,sync,no_root_squash,insecure,no_subtree_check
DACL=${DACL:-1}
FS=${FS:-tmpfs}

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

# area of ownerrights-lib.sh, which takes S for its own.
xarea() { keepS=$S; area "$@"; S=$keepS; }

# localx <directory>: the server's own system.nfs4_xdacl shows all and sets
# what it is given (Samba, cp and bsdtar on the server use it).
localx() {
	LABEL="local xdacl"; s=$1/fx
	echo; echo "##### $LABEL"
	mkdir -p $1; rm -f $s; echo a > $s; nfs4_setfacl -s "$A1,$A2,$A3" $s
	$XS -i 2 -a "$E1" $s; R=$?
	want "the entry added second" $R 0
	want "it is where it was put" "$(full $s | sed -n 2p | count)" 1
	want "system.nfs4_acl does not show it" "$(old $s | count)" 0
	$XS -x "$E1" $s; R=$?
	want "the entry removed" $R 0
	want "it is gone" "$(full $s | count)" 0
}

# local_suite <directory>: the ports on the filesystem itself.
local_suite() {
	for sh in first mid last two; do oldport "local" $1 $1 $sh; done
	[ $DACL = 0 ] || olddacl "local" $1 $1
	localx $1
}

# export_opts <extra options>: the export of S again, with these.
export_opts() {
	exportfs -o $O,fsid=1${1:+,$1} 127.0.0.1:$S
	exportfs -f
	echo "== export of $S: $(exportfs -v | grep -A1 " *$S" | tr -s ' \n\t' ' ' | cut -c1-200)"
}

mounts() {	# [options of the re-export]
	for v in 4.0 4.1 4.2; do
		timeout 30 mount -t nfs -o vers=$v,nolock,actimeo=0 127.0.0.1:/$EX $B/m$v ||
			echo "FAIL: mount v$v"
	done
	mount -t nfs -o vers=4.2,nolock,actimeo=0 127.0.0.1:/$EX $B/lo || echo "FAIL: mount lower"
	exportfs -o $O,fsid=9${1:+,$1} 127.0.0.1:$B/lo
	timeout 30 mount -t nfs -o vers=4.2,nolock,actimeo=0 127.0.0.1:/lo $B/up ||
		echo "FAIL: mount of the re-export"
}
umounts() {
	umount $B/up; exportfs -u 127.0.0.1:$B/lo; exportfs -f
	# nfsd lets go of the re-exported mount a moment after.
	for i in 1 2 3 4 5 6 7 8 9 10; do umount $B/lo 2>/dev/null && break; sleep 2; done
	mountpoint -q $B/lo && echo "FAIL: $B/lo stays mounted"
	umount $B/m4.0 $B/m4.1 $B/m4.2
}

# pynfs <directory of the export> <minor version>, with EX_* in the
# environment as st_exid.py has them.
pynfs() {
	[ -d .pynfs/nfs4.1/server41tests ] || { echo "FAIL: pynfs was not fetched"; return; }
	d=$1; mv=$2; shift 2
	mkdir -p $S/$d; chmod 777 $S/$d
	(cd .pynfs/nfs4.1 && EX_DACL=$DACL EX_FLAG=$FLAG timeout 300 ./testserver.py \
	    127.0.0.1:/$EX/$d --maketree --nocleanup --minorversion=$mv "$@" exid) > $W/pynfs.txt 2>&1
	grep -E '^EX[0-9]+ ' -A1 $W/pynfs.txt | grep -v '^--' | paste - - | cut -c1-170 |
	    sed "s/^/  $LABEL v4.$mv: /"
	n=$(grep -c ': PASS$' $W/pynfs.txt); x=$(grep -Ec ': FAILURE$' $W/pynfs.txt)
	want "pynfs exid v4.$mv: failures" "$x" 0
	[ "$n" != 0 ] || { echo "FAIL: $LABEL: pynfs exid v4.$mv ran nothing"; tail -5 $W/pynfs.txt; }
	echo "COUNT: $LABEL v4.$mv pynfs pass=$n fail=$x warn=$(grep -c ': WARNING$' $W/pynfs.txt)"
}

nfs_suite() {
	echo "### the default: no flag on either side"
	LABEL="default"
	want "nfsd's flag is 0" "$(cat /sys/module/nfsd/parameters/exchid_extwho)" 0
	want "the client's flag is 0" "$(cat /sys/module/nfs/parameters/exchid_extwho)" 0
	want "legacy_extended is 0" "$(cat /proc/sys/fs/nfs4_acl_legacy_extended)" 0
	mounts
	local_suite $S/l
	for v in 4.0 4.1 4.2; do
		for sh in first mid last; do oldport "default v$v" $S/n$v $B/m$v/n$v $sh; done
		echo a > $S/n$v/nx; $XS -s "$(shape mid)" $S/n$v/nx
		noxdacl "default v$v" $B/m$v/n$v/nx
	done
	[ $DACL = 0 ] || olddacl "default v4.2" $S/n4.2 $B/m4.2/n4.2
	oldport "default reexport" $S/re $B/up/re mid
	xarea "default: $FS v4.2 stock" $S/st $B/m4.2/st stock
	EX_SRV=0 pynfs p0 1; EX_SRV=0 pynfs p0 2
	umounts

	echo "### both know the flag: the design"
	switches $FLAG $FLAG 0
	mounts
	LABEL="both"
	for v in 4.1 4.2; do newport "both v$v" $S/x$v $B/m$v/x$v; done
	oldport "both v4.0" $S/o4.0 $B/m4.0/o4.0 mid
	echo a > $S/o4.0/nx; $XS -s "$(shape mid)" $S/o4.0/nx
	noxdacl "both v4.0" $B/m4.0/o4.0/nx
	newport "both reexport" $S/rex $B/up/rex
	EX_SRV=1 pynfs p1 1; EX_SRV=1 pynfs p1 2
	copies "both v4.2" $B/m4.2/cp
	umounts
	# nfsd of the re-export serves a client that is told it is old: the
	# client of the lower mount hides and keeps for it.
	mounts extwho=old
	oldport "both, reexport extwho=old" $S/reo $B/up/reo mid
	umounts

	echo "### the client knows the flag, the server does not"
	switches 0 $FLAG 0
	mounts
	for v in 4.0 4.1 4.2; do
		oldport "client only v$v" $S/c$v $B/m$v/c$v mid
		echo a > $S/c$v/nx; $XS -s "$(shape mid)" $S/c$v/nx
		noxdacl "client only v$v" $B/m$v/c$v/nx
	done
	LABEL="client only"
	want "the mounts came up after NFS4ERR_INVAL" "$(grep -c " $B/m4.[12] nfs4" /proc/mounts)" 2
	umounts

	echo "### the server knows the flag, the client does not"
	switches $FLAG 0 0
	mounts
	for v in 4.1 4.2; do
		oldport "server only v$v" $S/s$v $B/m$v/s$v mid
		echo a > $S/s$v/nx; $XS -s "$(shape mid)" $S/s$v/nx
		noxdacl "server only v$v" $B/m$v/s$v/nx
	done
	umounts

	echo "### the export says old"
	switches $FLAG $FLAG 0
	export_opts extwho=old
	mounts
	for v in 4.0 4.1 4.2; do oldport "extwho=old v$v" $S/eo$v $B/m$v/eo$v mid; done
	LABEL="extwho=old"; EX_SRV=1 EX_EXPORT=old pynfs peo 2
	umounts

	echo "### the export says new"
	switches $FLAG 0 0
	export_opts extwho=new
	mounts
	for v in 4.0 4.2; do newport "extwho=new v$v" $S/en$v $B/m$v/en$v; done
	LABEL="extwho=new"; EX_SRV=1 EX_EXPORT=new pynfs pen 2
	umounts
	export_opts

	echo "### the old ports carry them for everyone"
	switches $FLAG 0 1
	mounts
	LABEL="legacy"
	echo a > $S/both; $XS -s "$(shape mid)" $S/both
	want "the old connection shows it" "$(old $B/m4.2/both | count)" 1
	old $B/m4.2/both > $W/t.txt; nfs4_setfacl -S $W/t.txt $B/m4.2/both
	want "and writes it back" "$(full $S/both | count)" 1
	nfs4_setfacl -s "$A1" $B/m4.2/both
	want "and can remove it" "$(full $S/both | count)" 0
	EX_SRV=1 EX_LEGACY=1 pynfs pl 2
	xarea "legacy: $FS v4.2 or" $S/orb $B/m4.2/orb or
	umounts
	switches 0 0 0
}
