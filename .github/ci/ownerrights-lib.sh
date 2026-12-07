# OWNER_RIGHTS@ (draft-ietf-nfsv4-acls-update-06 8.4.3) in a group area.
# Sourced by the scripts that set up the filesystem and the mounts.
#
# A directory root:3000 770 whose ACL gives group 3000 everything but
# write_acl and write_owner, inherited, with or without OWNER_RIGHTS@.  m1
# and m2 are members, out is not.  For each action on a file m1 created: the
# exit status, the mode, who can still read and write, and how many entries
# for the group and for OWNER_RIGHTS@ the server holds.
#
# EXPECT=1 judges the rows; otherwise they are only printed, which is what a
# kernel without the principal gets.

GRP='rwaDdxtTnNcy'		# all but write_acl (C) and write_owner (o)
FULL='rwaDdxtTnNcCoy'
W=/run/orw
fails=0

who() {
	case $1 in
	m1) echo "setpriv --reuid 2001 --regid 2001 --groups 2001,3000,3001" ;;
	m2) echo "setpriv --reuid 2002 --regid 2002 --groups 2002,3000" ;;
	out) echo "setpriv --reuid 2003 --regid 2003 --groups 2003" ;;
	root) echo "env" ;;
	esac
}

# as <user> <command>: R is the exit status.
as() {
	out=$(HOME=/run timeout 60 $(who $1) sh -c "$2" 2>&1 </dev/null); R=$?
	echo "  rc=$R $1: $2" | cut -c1-140
	[ -z "$out" ] || echo "$out" | head -3 | sed 's/^/    out: /' | cut -c1-150
}

# reads <user> <file>: nfs4_getfacl exits 0 even when it could not read, so
# R is whether it printed an entry.
reads() {
	as "$1" "nfs4_getfacl $2"
	if echo "$out" | grep -q '^[AD]:'; then R=0; else R=1; fi
}

nproj() { nfs4_getfacl "$1" 2>/dev/null | grep -c ':3000:'; }
nori() { nfs4_getfacl "$1" 2>/dev/null | grep -c 'OWNER_RIGHTS@'; }

# state <server path>
state() {
	if ! [ -e "$1" ]; then echo "  gone"; ST=gone; return; fi
	ST=$(stat -c '%a %u:%g' "$1")
	rw=
	for mem in m1 m2 out; do
		$(who $mem) cat "$1" >/dev/null 2>&1 && r=r || r=-
		$(who $mem) sh -c ": >> '$1'" >/dev/null 2>&1 && w=w || w=-
		rw="$rw $mem:$r$w"
	done
	NP=$(nproj "$1"); NO=$(nori "$1")
	echo "  mode $ST$rw named=$NP owner_rights=$NO content=$(tr '\n' '|' < "$1" | cut -c1-30)"
}

want() { # description, got, wanted
	[ "${EXPECT:-0}" = 1 ] || return 0
	if [ "$2" = "$3" ]; then echo "PASS: $LABEL: $1"
	else echo "FAIL: $LABEL: $1 (got $2, want $3)"; fails=$((fails + 1)); fi
}
# nfsd gives ACEs their INHERITED flag in the acl attribute and refuses it
# coming back (RFC 8881 6.2.1.4.1), so on a filesystem that sets the flag a
# raw value read over NFS cannot be written again, and nfs4_setfacl -a and -x
# work on the raw value.  RAWBACK=0 prints those rows without judging them.
wantraw() { [ "${RAWBACK:-1}" = 1 ] && want "$@" || echo "NOTE: $LABEL: $1: got $2 (not judged)"; }
nz() { [ "$1" = 0 ] && echo 0 || echo refused; }

fresh() { rm -f "$1"; $(who m1) sh -c "umask 022; echo a > '$1'"; }

# try <user> <command>: on a fresh f, through the view; the state as the
# server has it.
try() { fresh $C/f; M0=$(stat -c %a $S/f); as "$1" "$2"; state $S/f; }

# area <label> <server dir> <the same dir through the view> <kind>
area() {
	LABEL=$1; S=$2; C=$3; kind=$4
	echo; echo "##### $LABEL"
	rm -rf $S; mkdir -p $S; chown 0:3000 $S; chmod 770 $S
	aces="A::OWNER@:$FULL,A:fdg:3000:$GRP"
	case $kind in
	or) aces="$aces,A:fd:OWNER_RIGHTS@:c" ;;
	full) aces="A::OWNER@:$FULL,A:fdg:3000:$FULL,A:fd:OWNER_RIGHTS@:c" ;;
	esac
	# Set through the view, so that the who crosses whatever is in between.
	nfs4_setfacl -s "$aces" $C; echo "  nfs4_setfacl rc=$?"
	echo "  through the view:"; nfs4_getfacl $C | sed 's/^/    /'
	echo "  on the server:"; nfs4_getfacl $S | sed 's/^/    /'
	[ $kind = stock ] || want "the directory holds OWNER_RIGHTS@" "$(nori $S)" 1
	f=$C/f
	echo "--- f as created by m1"; fresh $f
	nfs4_getfacl $S/f | sed 's/^/    /'; state $S/f
	[ $kind = stock ] || want "a new file inherits OWNER_RIGHTS@" "$NO" 1
	o=refused; [ $kind = or ] || o=0

	try m1 "chmod 600 $f"; want "owner chmod 600" "$(nz $R)" $o
	[ $kind != or ] || want "the mode is unchanged" "${ST%% *}" "$M0"
	try m1 "chmod 666 $f"; want "owner chmod 666" "$(nz $R)" $o
	try m1 "chmod 777 $f"; want "owner chmod 777" "$(nz $R)" $o
	# A chmod by someone other than the owner, on the strength of an ACE,
	# takes a kernel that asks the filesystem (NONOWNER_CHMOD=refused if not).
	a=refused; [ $kind != full ] || a=${NONOWNER_CHMOD:-0}
	try m2 "chmod 666 $f"; want "member, not the owner, chmod" "$(nz $R)" $a
	try m1 "nfs4_setfacl -a A::2003:rw $f"
	if [ $kind = or ]; then want "owner adds an ACE" "$(nz $R)" $o
	else wantraw "owner adds an ACE" "$(nz $R)" $o; fi
	try m1 "nfs4_setfacl -s A::OWNER@:rwatTnNcCy,A::GROUP@:rtncy,A::EVERYONE@:rtncy $f"
	want "owner replaces the ACL" "$(nz $R)" $o
	[ $kind != or ] || want "the group entry is still there" "$NP" 1
	fresh $f; reads m1 $f; want "owner reads the ACL" "$(nz $R)" 0
	reads m2 $f; want "the other member reads the ACL" "$(nz $R)" 0
	try m1 "chgrp 3001 $f"; want "owner chgrp to a group of theirs" "$(nz $R)" 0
	try m1 "echo 1 >> $f"
	try m1 "cp $W/src $f"
	try m1 "cp -p $W/src $f"
	try m1 "install -m 640 $W/src $f"
	try m1 "tar -xpf $W/t.tar -C $C"
	try m1 "tar -xf $W/t.tar -C $C"
	try m1 "rsync -a $W/src $f"
	try m1 "rsync -rlt $W/src $f"
	try m1 "vi -u NONE -es -c 'normal Ax' -c wq $f"
	try m1 "sed -i s/a/b/ $f"
	try m1 "echo new > $C/t && mv $C/t $f"
	try m2 "echo new > $C/t && mv $C/t $f"
	[ $kind = stock ] || want "OWNER_RIGHTS@ on the file a member moved in" "$NO" 1

	echo "--- inheritance"
	rm -rf $S/n $S/sub
	as m1 "umask 022; echo n > $C/n; mkdir $C/sub"
	as m2 "umask 022; echo s > $C/sub/s"
	for x in n sub sub/s; do
		echo "  $x"; nfs4_getfacl $S/$x | sed 's/^/    /'
		[ -d $S/$x ] || state $S/$x
	done
	[ $kind = stock ] || want "inherited two levels down" "$NO" 1
	[ $kind != or ] || { as m2 "chmod 600 $C/sub/s"
		want "chmod by the owner two levels down" "$(nz $R)" refused; }

	echo "--- root copies the ACL back as text"
	fresh $f; nfs4_getfacl $f > $W/acl.txt
	nfs4_setfacl -S $W/acl.txt $f; R=$?; echo "  rc=$R"
	nfs4_getfacl $S/f | sed 's/^/    /'; state $S/f
	want "text copy back" $R 0
	[ $kind = stock ] || want "OWNER_RIGHTS@ after the text copy back" "$NO" 1
	echo "--- root writes the raw xattr back"
	fresh $f
	raw=$(getfattr -e hex -n system.nfs4_acl $f 2>/dev/null |
	    sed -n 's/^system.nfs4_acl=//p')
	echo "  $(echo "$raw" | cut -c1-70)..."
	setfattr -n system.nfs4_acl -v "$raw" $f; R=$?; echo "  rc=$R"
	nfs4_getfacl $S/f | sed 's/^/    /'; state $S/f
	wantraw "raw copy back" $R 0
	[ $kind = stock ] || want "OWNER_RIGHTS@ after the raw copy back" "$NO" 1
	echo "--- root: chmod 660, then an ACE"
	fresh $f; as root "chmod 660 $f"; state $S/f
	want "root chmod" $R 0
	[ $kind = stock ] || want "OWNER_RIGHTS@ after root's chmod" "$NO" 1
	as root "nfs4_setfacl -a A::2003:r $f"; state $S/f
	wantraw "root adds an ACE" $R 0
	as root "nfs4_setfacl -x 1 $f"; state $S/f
	wantraw "root removes it by index" $R 0

	# NFSv4.0 has only EXCLUSIVE4 for this, and sets the mode afterwards.
	echo "--- a create with O_EXCL"
	rm -f $S/x; as m1 "python3 $W/excl.py $C/x"; state $S/x
	want "O_EXCL create" "$(nz $R)" 0
	want "the mode asked for" "${ST%% *}" 640
	[ $kind = stock ] || want "OWNER_RIGHTS@ on the file" "$NO" 1
	want "the group entry on the file" "$NP" 1
	as m1 "chmod 600 $C/x"; state $S/x
	want "the owner's chmod after it" "$(nz $R)" $o
}

# The members exist by number only.  rpc.mountd looks the groups of a uid up
# on the server where it is told to manage them, so give it entries to find.
members() {
	grep -q '^m1:' /etc/passwd && return
	cp /etc/passwd /run/or.passwd; cp /etc/group /run/or.group
	cat >> /run/or.passwd <<'P'
m1:x:2001:2001::/run:/bin/sh
m2:x:2002:2002::/run:/bin/sh
out:x:2003:2003::/run:/bin/sh
P
	cat >> /run/or.group <<'G'
m1:x:2001:
m2:x:2002:
out:x:2003:
proj:x:3000:m1,m2
solo:x:3001:m1
G
	mount --bind /run/or.passwd /etc/passwd
	mount --bind /run/or.group /etc/group
}

prep() {
	rm -rf $W; mkdir -p $W; chmod 777 $W
	printf 'xx\n' > $W/src; chmod 644 $W/src; touch -d 2026-01-01 $W/src
	(cd $W && mkdir tt && cp -p src tt/f && tar cf t.tar -C tt f)
	cat > $W/excl.py <<'P'
import os, sys
os.umask(0o022)
os.close(os.open(sys.argv[1], os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o640))
P
	for t in nfs4_setfacl getfattr rsync vi tar setpriv; do
		command -v $t >/dev/null || echo "MISSING: $t"
	done
}

nfsd_up() { # export root, then "path fsid" pairs
	members
	mount -t tmpfs tmpfs /var/lib/nfs
	mkdir -p /var/lib/nfs/rpc_pipefs /var/lib/nfs/v4recovery
	touch /var/lib/nfs/etab /var/lib/nfs/rmtab
	mount -t rpc_pipefs sunrpc /var/lib/nfs/rpc_pipefs
	mount -t nfsd nfsd /proc/fs/nfsd
	rpcbind -w 2>/dev/null || true
	opts=rw,sync,no_root_squash,insecure,no_subtree_check
	c=${NFSCLIENT:-127.0.0.1}
	exportfs -o $opts,fsid=0,crossmnt "$c:$1"
	shift
	while [ $# -gt 1 ]; do exportfs -o $opts,fsid=$2 "$c:$1"; shift 2; done
	rpc.mountd
	echo 10 > /proc/fs/nfsd/nfsv4leasetime
	echo 10 > /proc/fs/nfsd/nfsv4gracetime
	rpc.nfsd 8
	sleep 15
}
