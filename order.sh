# What smbd answers to a DACL with a deny ACE after an allow ACE
B=/run/o; mkdir -p $B; for d in p l s c pid n share share/posix share/xattr; do mkdir -p $B/$d; done; chmod 777 $B/share $B/share/*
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
	log level = 10
	max log size = 0
	interfaces = lo
	bind interfaces only = yes
	smb ports = 4450
	disable netbios = yes
	load printers = no
[posix]
	path = $B/share/posix
	read only = no
[xattr]
	path = $B/share/xattr
	read only = no
	vfs objects = acl_xattr
C
for u in own gm; do printf 'pw\npw\n' | smbpasswd -c $B/smb.conf -a -s $u; done >/dev/null 2>&1
smbd -s $B/smb.conf -D; sleep 2; smbd -V
A="ACL:own:ALLOWED/0x0/0x001f01ff"; D="ACL:S-1-22-2-4000:DENIED/0x0/0x00000009"; E="ACL:S-1-1-0:ALLOWED/0x0/0x001200a9"
for s in posix xattr; do
	for o in "$D,$A,$E" "$A,$D,$E"; do
		f=f$((i=i+1)); echo a > $B/share/$s/$f; chown own:smbg $B/share/$s/$f; chmod 600 $B/share/$s/$f; l=$(wc -l < $B/log)
		echo "=== $s $o"; smbcacls -p 4450 -s $B/smb.conf //127.0.0.1/$s $f -U own%pw --set "$o"; echo "RESULT $s $f: smbcacls rc $?, mode $(stat -c %a $B/share/$s/$f)"
		smbcacls -p 4450 -s $B/smb.conf //127.0.0.1/$s $f -U own%pw --numeric
		tail -n +$l $B/log | grep -aE 'malformed|cannot set|set_nt_acl|status\[NT_STATUS|SMB2_OP_SETINFO|NT_STATUS_ACCESS|unpack_canon|fset_nt_acl' | cut -c1-200 | uniq -c | head -40
	done
done
