#!/bin/sh
# A FreeBSD client of the server on the runner.  An old one (a release) is
# not shown OWNER_RIGHTS@, keeps it, and cannot write it; a new one, told
# the flag, is shown it and sets it.
#
#   exid-fbsd-client.sh <dir> <port> old|new [flag]
D=$1; PORT=$2; KIND=$3; FLAG=${4:-0x800}; T=/var/tmp/exid
uname -a
fails=0
want() { if [ "$2" = "$3" ]; then echo "PASS: fbsd $D: $1"; else echo "FAIL: fbsd $D: $1 (got $2, want $3)"; fails=$((fails+1)); fi; }
sysctl vfs.nfs.enable_uidtostring=1
if [ $KIND = new ]; then
	# The kernel and the tools of the work, from its release.
	export LD_LIBRARY_PATH=/var/tmp/or/lib
	PATH=/var/tmp/or/bin:$PATH
	sysctl vfs.nfs.exchid_extwho=$FLAG
fi
m=/mnt/x; mkdir -p $m
mount -t nfs -o nfsv4,minorversion=1,port=$PORT,tcp 127.0.0.1:/srv $m || { echo "FAIL: mount"; exit 1; }
d=$m/$D
n() { getfacl -q "$1" 2>/dev/null | grep -c owner_rights@; }
getfacl $d/f1
if [ $KIND = old ]; then
	want "the entry is not shown" "$(n $d/f1)" 0
	getfacl -q $d/f1 > $T.a; setfacl -b -M $T.a $d/f1; want "written back" $? 0
	setfacl -m u:2003:r::allow $d/f2; want "an entry added" $? 0
	setfacl -x 0 $d/f3; want "an entry removed" $? 0
	setfacl -m owner_rights@:C::allow $d/f4 2>/dev/null; r=$?
	want "writing it is refused" "$([ $r = 0 ] && echo 0 || echo refused)" refused
else
	want "the entry is shown" "$(n $d/f1)" 1
	getfacl -q $d/f2 | grep -v owner_rights@ > $T.b; setfacl -b -M $T.b $d/f2
	want "removed from f2" "$(n $d/f2)" 0
	getfacl -q $d/f3 | grep -v owner_rights@ > $T.c; echo 'owner_rights@:C::allow' >> $T.c
	setfacl -b -M $T.c $d/f3; want "set in f3" $? 0
fi
echo "COUNT: fbsd $D fails=$fails"
umount $m
