#!/bin/sh
# STAGE=first: a new filesystem, everything.  off: a boot without the module.
# last: with the module again.
set -u
uname -r; cat /sys/kernel/security/lsm 2>/dev/null || { mount -t securityfs s /sys/kernel/security; cat /sys/kernel/security/lsm; }; echo
D=$PWD/.github/ci/deny.py; B=/run/deny; mkdir -p $B $B.i $B.n
case $STAGE in
first) grep -q nfs4deny /sys/kernel/security/lsm || { echo "FAIL: no module"; exit 1; }
	case $FS in ext4) mkfs.ext4 -qF /dev/vda;; xfs) mkfs.xfs -qf /dev/vda;; esac ;;
off) grep -q nfs4deny /sys/kernel/security/lsm && { echo "FAIL: the module is there"; exit 1; } ;;
esac
case $FS in tmpfs) mount -t tmpfs tmpfs $B;; *) mount /dev/vda $B;; esac || { echo "FAIL: mount"; exit 1; }
chmod 777 $B
t() { python3 $D "$@" 2>&1 || echo "FAIL: $1"; }
case $STAGE in
first)
	for i in owner fuzz inherit order race $MODES put kept; do t $i $B; done
	[ $FS = tmpfs ] && exit
	umount $B && mount /dev/vda $B; t kept $B
	mount --bind -o X-mount.idmap=b:0:10000:10000 $B $B.i && t idmapped $B.i || echo "FAIL: idmapped mount"
	umount $B.i
	mkdir -p /run/nfs && mount -t tmpfs tmpfs /var/lib/nfs; mkdir -p /var/lib/nfs/rpc_pipefs /var/lib/nfs/v4recovery
	touch /var/lib/nfs/etab /var/lib/nfs/rmtab; mount -t nfsd nfsd /proc/fs/nfsd; ip link set lo up
	rpcbind 2>/dev/null; rpc.mountd; exportfs -o rw,no_root_squash,insecure,fsid=0 127.0.0.1:$B
	rpc.nfsd 4 || echo "FAIL: nfsd"
	for v in 4.2 3; do
		[ $v = 3 ] && p=$B || p=/
		mount -t nfs -o vers=$v,nolock,noac,sec=sys 127.0.0.1:$p $B.n && { echo "NFS $v"; t nfs $B.n; umount $B.n; } || echo "FAIL: NFS $v"
	done
	rpc.nfsd 0; exportfs -ua ;;
off)	t off $B; t plant $B ;;
last)	t kept $B; t broken $B ;;
esac
umount $B || echo "FAIL: umount"
case $FS in ext4) e2fsck -fn /dev/vda >/run/fsck 2>&1;; xfs) xfs_repair -n /dev/vda >/run/fsck 2>&1;; esac && echo "PASS: fsck" || { cat /run/fsck; echo "FAIL: fsck"; }
