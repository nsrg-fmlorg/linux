# wire.sh name: run /opt/<name>/sbin/smbd and set ACLs as the user own
B=/run/w$1; O=/opt/$1; mkdir -p $B/share; chmod 777 $B/share; for d in p l s c pid n; do mkdir -p $B/$d; done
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
	disable netbios = yes
	smb ports = 445
	load printers = no
	printcap name = /dev/null
[posix]
	path = $B/share
	read only = no
C
printf 'pw\npw\n' | $O/bin/smbpasswd -c $B/smb.conf -a -s own
$O/sbin/smbd -s $B/smb.conf -D; sleep 2
printf '[global]\n\tworkgroup = WORKGROUP\n\tclient min protocol = SMB2\n' > $B/client.conf
smbclient -s $B/client.conf //127.0.0.1/posix -U own%pw -c ls | head -3
python3 wire.py $1 $B/share $B/client.conf || tail -n 20 $B/log
kill $(cat $B/pid/smbd.pid); sleep 1; grep -aiE 'panic|INTERNAL ERROR' $B/log | head -3
