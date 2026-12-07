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
oldd() { nfs4_getfacl --dacl "$1" 2>/dev/null | grep -v '^#'; }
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
	v=$(getfattr -e hex -n system.nfs4_acl $c 2>/dev/null | sed -n 's/^system.nfs4_acl=//p')
	setfattr -n system.nfs4_acl -v "$v" $c; R=$?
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
	v=$(getfattr -e hex -n system.nfs4_dacl $c 2>/dev/null | sed -n 's/^system.nfs4_dacl=//p')
	setfattr -n system.nfs4_dacl -v "$v" $c; R=$?
	want "dacl read and written back" $R 0
	want "dacl copy back changes nothing" "$(raw $s)" "$R0"
	nfs4_setfacl --dacl -a A::2003:r $c; R=$?
	want "an entry added by the dacl" $R 0
	oldd $c > $W/now.txt; full $s > $W/after.txt
	want "dacl add: kept in place" "$(python3 $XPY keep $W/before.txt $W/now.txt $W/after.txt)" same
	nfs4_setfacl --dacl -a "$E1" $c 2>/dev/null; R=$?
	want "the dacl refuses the principal" "$(nz $R)" refused
}

# newport <label> <server dir> <view dir>: read, add, move and remove by the
# xdacl.
newport() {
	LABEL="$1 xdacl"; s=$2/fx; c=$3/fx
	echo; echo "##### $LABEL"
	mkdir -p $2; chmod 777 $2
	rm -f $s; echo a > $s; nfs4_setfacl -s "$A1,$A2,$A3" $s
	$XS -a "$E1" 2 $c; R=$?
	want "the entry added second" $R 0
	want "it is where it was put" "$(full $s | sed -n 2p | count)" 1
	want "the xdacl shows it" "$($XG $c | count)" 1
	want "the old port still does not" "$(old $c | count)" 0
	$XS -s "$(shape last)" $c; R=$?
	want "the ACL set with it last" $R 0
	want "is stored with it last" "$(full $s | sed -n 4p | count)" 1
	want "and nothing else of it" "$(full $s | count)" 1
	v=$(getfattr -e hex -n system.nfs4_xdacl $c 2>/dev/null | sed -n 's/^system.nfs4_xdacl=//p')
	want "the view and the server agree" "$v" "$(raw $s)"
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
