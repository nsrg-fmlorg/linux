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
	smb ports = 445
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
for s in posix xattr; do for o in DAE ADE; do
	f=f$((i=i+1)); echo a > $B/share/$s/$f; chown own:smbg $B/share/$s/$f; chmod 600 $B/share/$s/$f; l=$(wc -l < $B/log)
	python3 order.py $B/smb.conf $s $f $o; echo "  on disk $(stat -c %a $B/share/$s/$f) $(getfacl -cEn $B/share/$s/$f | tr '\n' ' ')"
	tail -n +$l $B/log | grep -aE 'malformed|cannot set|set_nt_acl|smb2_setinfo|storing' | cut -c1-200
done; done
