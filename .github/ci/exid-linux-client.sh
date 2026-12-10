#!/bin/sh
# The runner's own kernel, which knows nothing of the flag, as a client of
# the server in the VM: OWNER_RIGHTS@ is not shown, is kept when the ACL is
# written back or changed, and cannot be written.
#
#   exid-linux-client.sh <minor version> <port> <flag dir>
set -u
V=$1; PORT=$2; F=$3; T=/var/tmp/exid$V
uname -r
m=/mnt/x$V; mkdir -p $m
mount -t nfs -o vers=$V,port=$PORT,nolock,actimeo=0 127.0.0.1:/srv $m || { echo "FAIL: mount $V"; exit 1; }
d=$m/linux$V
fails=0
want() { if [ "$2" = "$3" ]; then echo "PASS: stock $V: $1"; else echo "FAIL: stock $V: $1 (got $2, want $3)"; fails=$((fails+1)); fi; }
n() { nfs4_getfacl "$1" 2>/dev/null | grep -c 'OWNER_RIGHTS@'; }
want "the entry is not shown" "$(n $d/f1)" 0
want "the others are" "$(nfs4_getfacl $d/f1 | grep -c '^A')" 3
nfs4_getfacl $d/f1 > $T; nfs4_setfacl -S $T $d/f1; want "written back" $? 0
nfs4_setfacl -a A::2003:r $d/f2; want "an entry added" $? 0
nfs4_setfacl -x 1 $d/f3; want "an entry removed" $? 0
nfs4_setfacl -a A::OWNER_RIGHTS@:c $d/f4 2>/dev/null; r=$?
want "writing it is refused" "$([ $r = 0 ] && echo 0 || echo refused)" refused
echo "COUNT: stock linux $V fails=$fails"
umount $m
: > $F/linux$V
