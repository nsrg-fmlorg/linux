# chmod with cifsacl on shares with the POSIX ACL mapping.
PATH=/opt/$2/bin:/opt/$2/sbin:$PATH; export PATH; smbd -V
uname -r; ip link set lo up; B=/run/c; H=$1
mkdir -p $B; mount -t tmpfs tmpfs $B; mkdir -p $B/share $B/m $B/p; for d in l s c pid n; do mkdir $B/$d; done
truncate -s 64M $B/img; mkfs.ext4 -q $B/img; mount -o loop $B/img $B/share; chmod 777 $B/share
cat > $B/smb.conf <<C
[global]
	server role = standalone server
	passdb backend = tdbsam:$B/p/passdb.tdb
	private dir = $B/p
	lock directory = $B/l
	state directory = $B/s
	cache directory = $B/c
	pid directory = $B/pid
	ncalrpc dir = $B/n
	log file = $B/log
	interfaces = lo
	bind interfaces only = yes
	smb ports = 445
	disable netbios = yes
	load printers = no
	printcap name = /dev/null
[share]
	path = $B/share
	read only = no
	vfs objects = acl_xattr
	acl_xattr:ignore system acls = yes
	create mask = 0777
	directory mask = 0777
[xattr]
	path = $B/share/xattr
	read only = no
	vfs objects = acl_xattr
[posix]
	path = $B/share/posix
	read only = no
	create mask = 0777
	directory mask = 0777
C
mkdir $B/share/xattr $B/share/posix; chmod 777 $B/share/xattr $B/share/posix
for u in root own gm bob; do printf 'pw\npw\n' | smbpasswd -c $B/smb.conf -a -s $u; done
smbd -s $B/smb.conf -D; for i in $(seq 50); do smbclient -s $B/smb.conf -N -L 127.0.0.1 >/dev/null 2>&1 && break; sleep 0.2; done
modprobe cifs

cat > $B/t.py <<'P'
import os, subprocess, sys
srv, mnt, name = sys.argv[1:4]
p, q = srv + '/d', mnt + '/d'
os.mkdir(q)
gid = os.stat(p).st_gid
bits = lambda s: sum(v for c, v in zip(s, (4, 2, 1)) if c != '-')
n = err = none = 0
more, less, back = [], [], []
for m in range(0o1000):
    os.chmod(p, 0)
    subprocess.run(['setfacl', '-b', p], check=True)
    n += 1
    try: os.chmod(q, m)
    except OSError as e: err += 1; first = e; continue
    acl = subprocess.run(['getfacl', '-cEn', p], capture_output=True, text=True).stdout.split()
    d = {l.rsplit(':', 1)[0]: bits(l.rsplit(':', 1)[1]) for l in acl if not l.startswith('default')}
    mask = d.get('mask:', 7)
    got = (d['user:'], max([d['group:'] & mask, d.get('group:%d' % gid, 0) & mask]), d['other:'])
    if m and got == (0, 0, 0): none += 1; continue
    want = (m >> 6 & 7, m >> 3 & 7, m & 7)
    # Samba always leaves the owner what he needs
    for w, g, c in zip(want, got, 'ugo'):
        if g & ~w: more.append((c, m, g))
        if w & ~g: less.append((c, m, g))
    r = os.stat(q).st_mode & 0o777
    if r != m: back.append((m, r))
f = lambda l: '%d %s' % (len(l), ' '.join('%s:%04o:%o' % x for x in l[:12]))
print('RESULT %s: %d modes, chmod failed %d, did nothing %d' % (name, n, err, none))
for c in 'ugo':
    print('RESULT %s: %s more than the mode in %s; less in %s' % (name, c, f([x for x in more if x[0] == c]), f([x for x in less if x[0] == c])))
print('RESULT %s: read back different %d %s' % (name, len(back), ' '.join('%04o:%04o' % x for x in back[:12])))
P
for s in xattr posix; do
	mkdir $B/m$s; mount -t cifs //127.0.0.1/$s $B/m$s -o username=own,password=pw,uid=3000,gid=4000,vers=3.1.1,cifsacl,actimeo=0,closetimeo=0,nosharesock || echo FAIL $s
	timeout 250 python3 $B/t.py $B/share/$s $B/m$s $s
	for m in 0402 0705 0604 0755; do chmod $m $B/m$s/d; echo "-- $s $m"; smbcacls -s $B/smb.conf //127.0.0.1/$s d -U own%pw --numeric | grep ^ACL; getfacl -cEn $B/share/$s/d | tr '\n' ' '; echo; done
	mkdir -p $B/share/$s/i; chmod 777 $B/share/$s/i
	for a in \
	    "ACL:own:ALLOWED/0x3/0x001f01ff,ACL:S-1-22-2-4000:DENIED/0x3/0x00000002,ACL:gm:ALLOWED/0x3/0x001201bf,ACL:S-1-1-0:ALLOWED/0x3/0x001201bf" \
	    "ACL:S-1-1-0:ALLOWED/0x0/0x00120089,ACL:S-1-1-0:DENIED/0x0/0x001f01ff,ACL:own:ALLOWED/0x0/0x001f01ff" \
	    "ACL:gm:ALLOWED/0x0/0x00120089,ACL:S-1-22-2-4000:DENIED/0x0/0x00000003,ACL:gm:ALLOWED/0x0/0x00000002,ACL:S-1-1-0:ALLOWED/0x0/0x00120089"; do
		smbcacls -s $B/smb.conf //127.0.0.1/$s i -U root%pw --set "$a"; echo "RESULT $s smbcacls rc $?: $(getfacl -cEn $B/share/$s/i | tr '\n' ' ')"
	done
done
echo "RESULT splats: $(dmesg | grep -v Speculative | grep -cE 'BUG|KASAN:|UBSAN:|WARNING:|refcount_t'), smbd: $(grep -ciE 'panic|INTERNAL ERROR|talloc.*(bad|free)' $B/log)"
