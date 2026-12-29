#!/bin/sh
# A DENY for a group in the NFSv4 ACLs of a tmpfs, in all modes.
set -u
uname -r
C=$PWD/.github/ci
B=/run/grp
mkdir -p $B
mount -t tmpfs -o mode=0777,nfs4acl tmpfs $B || { echo "FAIL: mount"; exit 1; }
python3 $C/grpdeny.py $B || echo "FAIL: grpdeny.py"
python3 $C/grpdeny.py $B control > /run/control
grep -v '^FAIL' /run/control | sed 's/^/control: /'
grep -q '^FAIL' /run/control && echo "PASS: control noticed" || echo "FAIL: control not noticed"
umount $B || echo "FAIL: umount"
