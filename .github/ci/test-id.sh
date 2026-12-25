#!/bin/sh
# Whose is a file when the server says that its owner is 4294967296?  nfsd
# cannot say that, so a proxy changes the reply.
set -u
uname -r
B=/run/id
mkdir -p $B
mount -t tmpfs t $B
mkdir $B/s $B/c
: > $B/s/f; chown 1234567890:1234567890 $B/s/f
: > $B/s/max; chown 4294967294:4294967294 $B/s/max
: > $B/s/plain; chown 1000:1000 $B/s/plain
mount -t tmpfs v /var/lib/nfs
mkdir -p /var/lib/nfs/rpc_pipefs /var/lib/nfs/v4recovery /var/lib/nfs/sm
touch /var/lib/nfs/etab /var/lib/nfs/rmtab
mount -t rpc_pipefs sunrpc /var/lib/nfs/rpc_pipefs
mount -t nfsd nfsd /proc/fs/nfsd
rpcbind -w 2>/dev/null || true
exportfs -i -o rw,insecure,no_subtree_check,no_root_squash,fsid=0 127.0.0.1:$B/s
rpc.mountd
echo 10 > /proc/fs/nfsd/nfsv4leasetime
echo 10 > /proc/fs/nfsd/nfsv4gracetime
rpc.nfsd 4
is() { [ "$2" = "$3" ] && echo "PASS: $1 is $2" || echo "FAIL: $1 is $2, not $3"; }
timeout 60 mount -t nfs -o vers=4.2,noac 127.0.0.1:/ $B/c || echo "FAIL: mount"
is "without the proxy, f" "$(timeout 30 stat -c %u:%g $B/c/f)" 1234567890:1234567890
umount $B/c

port=2050
sent() {	# what the server says, and what the client is to make of it
	python3 "$(dirname "$0")/rewrite.py" $port 1234567890 "$1" &
	p=$!
	sleep 1
	timeout 60 mount -t nfs -o vers=4.2,noac,port=$port 127.0.0.1:/ $B/c || echo "FAIL: mount through the proxy"
	is "$1" "$(timeout 30 stat -c %u:%g $B/c/f)" $2:$2
	is "beside $1, a small id" "$(timeout 30 stat -c %u:%g $B/c/plain)" 1000:1000
	is "beside $1, the largest id" "$(timeout 30 stat -c %u:%g $B/c/max)" 4294967294:4294967294
	umount $B/c
	kill $p
	port=$((port + 1))
}
nobody=4294967294	# (uid_t)-2: the client has no id for this owner
sent 4294967296 $nobody
sent 4294968296 $nobody
sent 04294967296 $nobody
sent -4294967296 $nobody
sent -1 $nobody
sent 0000004294967296 $nobody
sent 99999999999999999999999999999999999999994294967296 $nobody
sent 18446744073709551616 $nobody
sent 4294967295 $nobody
sent 0 0
sent 7 7
sent 01000 1000
sent 00000000000000001000 1000
sent 4294967293 4294967293
# What strtol() in nfsidmap takes for a number as well.
sent '4294967296\0' $nobody
sent '4294967296\0x@y' $nobody
sent '+4294967296' $nobody
sent ' 4294967296' $nobody
sent '\t -4294967296' $nobody
sent '4294967296\n' $nobody
sent '4294967296x' $nobody
sent '4294968296.5' $nobody
sent '-4294967295x' $nobody
sent ':4294967296' $nobody
sent '1000\0' 1000
sent '+1000' 1000
sent ' 1000' 1000
sent '1000\n' 1000
sent root@localdomain 0
sent nosuchuser 65534	# from nfsidmap

# The owner changes while the client knows the file.
changed() {	# what the server says from then on, and what to make of it
	python3 "$(dirname "$0")/rewrite.py" $port 1234567890 "$1" &
	p=$!
	sleep 1
	: > $B/s/g; chown 1000:1000 $B/s/g
	timeout 60 mount -t nfs -o vers=4.2,noac,port=$port 127.0.0.1:/ $B/c || echo "FAIL: mount through the proxy"
	exec 9< $B/c/g	# keep the inode
	is "before the change to $1" "$(timeout 30 stat -c %u:%g $B/c/g)" 1000:1000
	chown 1234567890:1234567890 $B/s/g
	is "after the change to $1" "$(timeout 30 stat -c %u:%g $B/c/g)" $2:$2
	chown 7:7 $B/s/g
	is "after the change from $1 to 7" "$(timeout 30 stat -c %u:%g $B/c/g)" 7:7
	exec 9<&-
	umount $B/c
	kill $p
	port=$((port + 1))
}
changed 4294967296 $nobody
changed ' 4294967296' $nobody
changed -1 $nobody
changed 4294967295 $nobody
changed 1001 1001
changed nosuchuser 65534

# The flexfiles layout has the ids for the data server as strings too.  nfsd
# is its own data server there, over NFSv3 and past the proxy.
exportfs -ua
exportfs -i -o rw,insecure,no_subtree_check,no_root_squash,fsid=0,pnfs 127.0.0.1:$B/s
ff() {	# what stands in for the id, and whether to use the data server
	python3 "$(dirname "$0")/rewrite.py" $port 1234567890 "$1" &
	p=$!
	sleep 1
	chmod 666 $B/s/f
	timeout 60 mount -t nfs -o vers=4.2,port=$port 127.0.0.1:/ $B/c || echo "FAIL: mount pnfs"
	w0=$(awk '$1 == "proc3" { print $10 }' /proc/net/rpc/nfsd)
	date +%s%N > /run/want; timeout 90 sh -c "cat /run/want > $B/c/f && sync $B/c/f" || echo "FAIL: write with $1"
	w1=$(awk '$1 == "proc3" { print $10 }' /proc/net/rpc/nfsd)
	awk '/LAYOUTGET:/ { print "MEASURE: LAYOUTGET ops", $2 }' /proc/self/mountstats
	cmp -s /run/want $B/s/f && echo "PASS: layout with $1: the data is there" || echo "FAIL: layout with $1: other data"
	[ $((w1 - w0)) -gt 0 ] && d=yes || d=no
	is "layout with $1: written through the data server" $d $2
	umount $B/c
	kill $p
	port=$((port + 1))
}
ff 1234567890 yes
ff 4294967296 no
ff ' 4294967296' no
exportfs -ua
rpc.nfsd 0
