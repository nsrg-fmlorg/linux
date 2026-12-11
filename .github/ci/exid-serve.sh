#!/bin/sh
# The server for the clients outside the VM: the runner's own kernel and
# FreeBSD releases, which know nothing of the flag, and a FreeBSD client
# that does.  nfsd knows the flag.  Each client works in a directory of its
# own, made here with OWNER_RIGHTS@ in the files' ACL; once the runner says
# it is done, what the server holds is judged.
#
#   exid-serve.sh <flag dir>
set -u
F=$1
# exportfs and rpc.mountd from the nfs-utils that knows extwho=; the rest,
# rpc.nfsd among them, as distributed.
NU=${NU:-$PWD/.nfsutils/usr}
mkdir -p /run/nubin
for t in exportfs rpc.mountd; do ln -sf $NU/sbin/$t /run/nubin/$t; done
PATH=/run/nubin:$PATH
export PATH
. .github/ci/ownerrights-lib.sh
. .github/ci/exid-lib.sh
EXPECT=1
prep
B=/run/sv
mkdir -p $B; mount -t tmpfs tmpfs $B; mkdir $B/srv
echo 2 > /sys/module/kernel/parameters/shmem_nfs4acl
mount -t tmpfs -o mode=0777 tmpfs $B/srv
echo 0 > /sys/module/kernel/parameters/shmem_nfs4acl
S=$B/srv
# The runner reaches port 2049 through qemu's user network.
for n in $(ls /sys/class/net | grep -v '^lo$'); do
	ip link set $n up
	ip addr add 10.0.2.15/24 dev $n
done
ip route add default via 10.0.2.2
ip -br addr
echo $FLAG > /sys/module/nfsd/parameters/exchid_extwho
NFSCLIENT='*' nfsd_up $B $S 1
for c in linux4.0 linux4.1 linux4.2 fbsd150 fbsd151 fbsdnew; do
	mkdir -m 777 $S/$c
	for f in f1 f2 f3 f4; do
		echo a > $S/$c/$f; $XS -s "$(shape first)" $S/$c/$f
	done
done
: > $F/ready
for i in $(seq 360); do [ -e $F/done ] && break; sleep 5; done
LABEL=served
for c in linux4.0 linux4.1 linux4.2 fbsd150 fbsd151; do
	[ -e $F/$c ] || { echo "NOTE: $c did not run"; continue; }
	for f in f1 f2 f3 f4; do
		echo "  $c/$f: $(full $S/$c/$f | tr '\n' ' ')"
		want "$c $f still has the entry" "$(full $S/$c/$f | count)" 1
	done
done
if [ -e $F/fbsdnew ]; then
	for f in f1 f2 f3; do echo "  fbsdnew/$f: $(full $S/fbsdnew/$f | tr '\n' ' ')"; done
	want "the new FreeBSD client removed it from f2" "$(full $S/fbsdnew/f2 | count)" 0
	want "and set it in f3" "$(full $S/fbsdnew/f3 | count)" 1
fi
echo "fails=$fails"
echo "PASS: served"
