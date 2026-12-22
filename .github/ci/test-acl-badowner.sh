#!/bin/sh
# NFSv4.2 re-export, AUTH_SYS.  The re-exporting client sends ids as numbers
# (NFS_CAP_UIDGID_NOMAP) until the server refuses one with NFS4ERR_BADOWNER;
# then it must turn the idmapper back on and send the names, for an ACL it
# encodes as for an owner.  nfsd refuses numbers once idmapping is enabled.
set -u
uname -r

B=/run/nfsbo
mkdir -p $B
mount -t tmpfs tmpfs $B
mkdir $B/srv $B/a $B/b
mount -t tmpfs -o mode=0777 tmpfs $B/srv
: > $B/srv/g
chmod 0640 $B/srv/g

mount -t tmpfs tmpfs /var/lib/nfs
mkdir -p /var/lib/nfs/rpc_pipefs /var/lib/nfs/v4recovery
touch /var/lib/nfs/etab /var/lib/nfs/rmtab
mount -t rpc_pipefs sunrpc /var/lib/nfs/rpc_pipefs
mount -t nfsd nfsd /proc/fs/nfsd
echo N > /sys/module/nfsd/parameters/nfs4_disable_idmapping
cat /sys/module/nfsd/parameters/nfs4_disable_idmapping
cat /sys/module/nfs/parameters/nfs4_disable_idmapping
# One domain for nfsd, rpc.idmapd and the client's nfsidmap.
printf '[General]\nDomain = ci.invalid\nPipefs-Directory = /var/lib/nfs/rpc_pipefs\n[Mapping]\nNobody-User = nobody\nNobody-Group = nogroup\n' > /run/idmapd.conf
mount --bind /run/idmapd.conf /etc/idmapd.conf || echo "no /etc/idmapd.conf"
ls /var/lib/nfs/rpc_pipefs; command -v rpc.idmapd
ls /etc/request-key.d/ 2>&1
rpcbind -w 2>/dev/null || true
opts=rw,sync,no_root_squash,no_subtree_check
exportfs -o $opts,fsid=0,crossmnt 127.0.0.1:$B
exportfs -o $opts,fsid=1 127.0.0.1:$B/srv
rpc.mountd
rpc.nfsd 4
# After nfsd, whose nametoid and idtoname channels idmapd opens at start.
# Ubuntu's rpc.idmapd takes the pipefs path from nfs.conf, which defaults
# to /run/rpc_pipefs, so mount it there too and say so in nfs.conf.
mkdir -p /run/rpc_pipefs
mount -t rpc_pipefs sunrpc /run/rpc_pipefs
printf '[general]\npipefs-directory = /run/rpc_pipefs\n[nfsd]\n[mapping]\nDomain = ci.invalid\n' > /run/nfs.conf
mount --bind /run/nfs.conf /etc/nfs.conf || echo "no /etc/nfs.conf"
rpc.idmapd -f -vvv > /run/idmapd.log 2>&1 &
sleep 2
cat /run/idmapd.log
# Drop anything nfsd cached before idmapd was there.
for c in nametoid idtoname; do date +%s > /proc/net/rpc/nfs4.$c/flush; done
mount -t nfs -o vers=4.2,nolock,sec=sys 127.0.0.1:/srv $B/a || { echo "FAIL: mount a"; exit 1; }
exportfs -o $opts,fsid=2 127.0.0.1:$B/a
mount -t nfs -o vers=4.2,nolock,sec=sys 127.0.0.1:/a $B/b || { echo "FAIL: mount b"; exit 1; }

# daemon is uid 1 in every Debian-derived passwd.
getent passwd daemon
echo "--- nfsd maps a name: chown through a by name"
: > $B/srv/o
nfs4_setfacl -a A::daemon@ci.invalid:r $B/a/g && echo "direct set through a: ok" || echo "direct set through a: refused"
cat /proc/net/rpc/nfs4.nametoid/content
sleep 1
echo "--- idmapd log after the first lookup"
cat /run/idmapd.log
grep -q 'daemon@ci.invalid 1$' /proc/net/rpc/nfs4.nametoid/content &&
	echo "PASS: idmapd answers nfsd" || echo "FAIL: idmapd does not answer nfsd"
nfsidmap -d 2>/dev/null
ls -l $B/a/g $B/b/g
dmesg -c > /dev/null
# A name nfsd cannot map reaches the server as the client sent it.  Its
# refusal must not change how the re-exporting mount sends ids.
if nfs4_setfacl -a A::nosuch@nowhere.invalid:r $B/b/g; then
	echo "FAIL: an unknown name was accepted"
else
	echo "PASS: an unknown name is refused"
fi
if dmesg | grep -q 'Reenabling the idmapper'; then
	echo "FAIL: a client's unknown name turned the idmapper back on"
else
	echo "PASS: a client's unknown name left the mount as it was"
fi
dmesg -c > /dev/null
nfs4_setfacl -a A::daemon@ci.invalid:r $B/b/g
rc=$?
echo "rc=$rc"
dmesg | grep -i 'idmapper'
echo "--- server nametoid/idtoname caches"
cat /proc/net/rpc/nfs4.nametoid/content /proc/net/rpc/nfs4.idtoname/content
echo "--- client id_resolver keys"
grep -i id_resolver /proc/keys
cat /etc/request-key.d/id_resolver.conf
echo "--- caps of the mounts"
grep -E '^device|caps:' /proc/self/mountstats
dmesg | tail -20
getfacl -n $B/srv/g
if getfacl -n $B/srv/g | grep -q '^user:1:r'; then
	echo "PASS: the ACE set through the re-export reached the server"
else
	echo "FAIL: the ACE set through the re-export did not reach the server"
fi
if dmesg | grep -q 'Reenabling the idmapper'; then
	echo "PASS: BADOWNER turned the idmapper back on"
else
	echo "FAIL: BADOWNER did not turn the idmapper back on"
fi

cat /run/idmapd.log
exportfs -u 127.0.0.1:$B/a
umount $B/b
umount $B/a
