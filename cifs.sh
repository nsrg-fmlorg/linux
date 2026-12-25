# cifs with cifsacl against Samba: files, directories, the sticky bit, modefromsid.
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
C
mkdir $B/share/xattr $B/share/posix; chmod 777 $B/share/xattr $B/share/posix
for u in own gm bob; do printf 'pw\npw\n' | smbpasswd -c $B/smb.conf -a -s $u; done
smbd -s $B/smb.conf -D; for i in $(seq 50); do smbclient -s $B/smb.conf -N -L 127.0.0.1 >/dev/null 2>&1 && break; sleep 0.2; done
modprobe cifs
SH=//127.0.0.1/share; M=$B/m
mount -t cifs $SH $M -o username=own,password=pw,uid=3000,gid=4000,vers=3.1.1,cifsacl,actimeo=0,closetimeo=0 || { echo FAIL mount; tail -30 $B/log; dmesg | tail; exit 1; }
cacl() { smbcacls -s $B/smb.conf $SH "$@"; }
for u in own gm bob; do mkdir $B/w$u; mount -t cifs $SH $B/w$u -o username=$u,password=pw,vers=3.1.1,noperm,actimeo=0,cache=none,closetimeo=0,nosharesock || echo FAIL $u; done
mkdir $M/t; chmod 1777 $M/t; echo a > $M/t/f; mkdir $M/t/d
timeout 500 python3 $H/acc.py $B/smb.conf $M ${STEP:-3} 2>&1 || echo "FAIL acc.py"

echo "== who can really delete a file of own in a directory"
n=0; more=0; less=0; mkdir $M/t/r
for m in 0700 0755 0750 0775 0757 0777 0733 0711 0555 0577 1700 1755 1750 1775 1757 1777; do for u in gm bob; do
	chmod 0777 $M/t/r; echo a > $M/t/r/v; chmod 0600 $M/t/r/v; chmod $m $M/t/r
	o=$((0$m)); [ $u = gm ] && c=$((o >> 3 & 2)) || c=$((o & 2)); [ $((o & 512)) != 0 ] && c=0
	rm -f $B/w$u/t/r/v 2>/dev/null; n=$((n+1))
	if [ -e $B/share/t/r/v ]; then [ $c = 0 ] || { less=$((less+1)); echo "  $m $u cannot delete"; }
	else [ $c != 0 ] || { more=$((more+1)); echo "  $m $u deletes"; }; fi
done; done
echo "RESULT delete: $n tries, more than the mode $more, less $less"
chmod 1777 $M/t/r; rm -f $M/t/r/*
echo b > $B/wbob/t/r/b && rm $B/wbob/t/r/b && echo "RESULT sticky: bob deletes his own file: yes" || echo "RESULT sticky: bob deletes his own file: NO"
echo b > $B/wbob/t/r/b; rm $M/t/r/b && echo "RESULT sticky: the owner of the directory deletes it: yes" || echo "RESULT sticky: the owner of the directory deletes it: NO"

echo "== what the owner of a directory can delete there: a file of bob"
n=0; more=0; less=0; mkdir -p $B/bc; mount -t cifs $SH $B/bc -o username=bob,password=pw,uid=3002,gid=4001,vers=3.1.1,cifsacl,actimeo=0,closetimeo=0,nosharesock || echo FAIL bc
for u in 0 1 2 3 4 5 6 7; do for g in 0 2 5 7; do for z in 0 2 5 7; do for a in 0 1; do
	m=$a$u$g$z; chmod 0777 $M/t/r; echo b > $B/bc/t/r/o$n; chmod 0600 $B/bc/t/r/o$n; chmod $m $M/t/r
	c=$((u & 2)); [ $a = 0 ] || [ $(((g | z) & 2)) = 0 ] || c=2 # a sticky bit needs it
	rm -f $B/wown/t/r/o$n 2>/dev/null; :
	if [ -e $B/share/t/r/o$n ]; then [ $c = 0 ] || { less=$((less+1)); echo "  $m cannot delete"; }; else [ $c != 0 ] || { more=$((more+1)); [ $more -gt 5 ] || echo "  $m deletes"; }; fi
	n=$((n+1))
done; done; done; done
echo "RESULT owner deletes a file of bob: $n tries, more than the mode $more, less $less"; chmod 0777 $M/t/r; rm -f $B/bc/t/r/o*; umount $B/bc
echo "== chmod after sticky"
chmod 1755 $M/t/r; chmod g+w $M/t/r; echo "RESULT 1755 then g+w: $(stat -c %a $M/t/r)"
for m in 0755 1755 1777; do chmod $m $M/t/r; echo "-- $m"; cacl t/r -U own%pw --numeric | grep ^ACL; done
echo "== a directory as Windows makes it: owner full, everyone read"
chmod 0700 $M/t/r; cacl t/r -U own%pw --set "ACL:own:ALLOWED/0x0/0x001f01ff,ACL:S-1-1-0:ALLOWED/0x0/0x001200a9"; echo "RESULT full + read: $(stat -c %a $M/t/r)"
echo "== the DACL of an unpatched client"
cacl t/r -U own%pw --set "ACL:own:ALLOWED/0x0/0x001f01ff,ACL:S-1-1-0:ALLOWED/0x0/0x001f01f9"; echo "RESULT old 0755: $(stat -c %a $M/t/r)"

echo "== an inherited ACE keeps its rights"
for o in 0755 1755 1750; do
	chmod 0777 $M/t/r; cacl t/r -U own%pw --add "ACL:gm:ALLOWED/0x13/0x001f01ff" >/dev/null; echo a > $M/t/r/v; chmod 0600 $M/t/r/v; chmod $o $M/t/r
	rm -f $B/wgm/t/r/v 2>/dev/null; [ -e $B/share/t/r/v ] && x=NO || x=yes; echo "RESULT inherited full control, $o: deletes: $x, reads back $(stat -c %a $M/t/r)"
done
cacl t/r -U own%pw --numeric | grep ^ACL; rm -f $M/t/r/v
sh $H/same.sh $B/share $M
. $H/more.sh
echo "== dir_mode and file_mode with a sticky bit"
mkdir $B/mk $M/t/k; echo a > $M/t/k/f; mount -t cifs $SH $B/mk -o username=own,password=pw,uid=3000,gid=4000,vers=3.1.1,cifsacl,actimeo=0,closetimeo=0,nosharesock,dir_mode=01755,file_mode=01644 || echo FAIL mk
cacl t/k -U own%pw --set "ACL:own:ALLOWED/0x0/0x001f01ff,ACL:S-1-1-0:ALLOWED/0x0/0x001200a9" >/dev/null; echo "RESULT dir_mode=01755, owner full and others read: $(stat -c %04a $B/mk/t/k), without: $(stat -c %04a $M/t/k)"
for m in 0755 1755 0775 0777 1777; do chmod $m $B/mk/t/k; echo "RESULT dir_mode=01755, chmod $m: $(stat -c %04a $B/mk/t/k)"; done
chmod 0777 $M/t/k; chmod 0644 $M/t/k/f; echo "RESULT file_mode=01644, 0644: $(stat -c %04a $B/mk/t/k/f), without: $(stat -c %04a $M/t/k/f)"
echo "== Samba with its defaults, with and without acl_xattr"
for s in xattr posix; do
	mkdir $B/m$s; mount -t cifs //127.0.0.1/$s $B/m$s -o username=own,password=pw,uid=3000,gid=4000,vers=3.1.1,cifsacl,actimeo=0,closetimeo=0,nosharesock || echo FAIL $s
	mkdir $B/m$s/d; n=0; e=0; b=0; k=0; na=0; nas=; ks=; : > $B/e
	for a in 0; do for x in 0 1 2 3 4 5 6 7; do for y in 0 1 2 3 4 5 6 7; do for z in 0 1 2 3 4 5 6 7; do
		n=$((n+1)); chmod 0 $B/share/$s/d; setfacl -b $B/share/$s/d; chmod $a$x$y$z $B/m$s/d 2>>$B/e || e=$((e+1)); o=$(getfacl -cEn $B/share/$s/d | sed -n 's/^other:://p' | tr -d -- '-'); case $z in 0) o0=;; 1) o0=x;; 2) o0=w;; 3) o0=wx;; 4) o0=r;; 5) o0=rx;; 6) o0=rw;; 7) o0=rwx;; esac; for c in $(echo $o | sed 's/./& /g'); do case $o0 in *$c*) ;; *) k=$((k+1)); ks="$ks $a$x$y$z:$o"; break;; esac; done; g=$(stat -c %a $B/m$s/d); q=$(stat -c %a $B/share/$s/d); [ $((0$q)) != 0 ] || [ $((0$a$x$y$z)) = 0 ] || { na=$((na+1)); nas="$nas $a$x$y$z"; }
		[ $((0$g)) = $((0$a$x$y$z)) ] || { b=$((b+1)); [ $((0$a$x$y$z & 511)) = $((0$g & 511)) ] || w=$((w+1)); }
		[ "$a$x$y$z" != 0204 ] && [ "$a$x$y$z" != 0402 ] || [ $((0$g)) = $((0$a$x$y$z)) ] || echo "  $s $a$x$y$z reads back $g, on the server $(getfacl -cEn $B/share/$s/d | grep -v ^default | tr '\n' ' ')"
	done; done; done; done
	echo "RESULT share $s: $n modes, chmod failed $e, read back different $b, of them rwx ${w:-0}; others get more on the server $k:$(echo $ks | cut -c1-120)"; echo "RESULT share $s: chmod did nothing in $na:$(echo $nas | cut -c1-300)"; w=0; head -n 2 $B/e
	for m in 0600 0700 0711 0750 0755 1755 0775; do chmod $m $B/m$s/d; echo "-- $s $m: $(stat -c %a $B/m$s/d), on disk $(stat -c %a $B/share/$s/d)"; smbcacls -s $B/smb.conf //127.0.0.1/$s d -U own%pw --numeric | grep ^ACL; done
done
echo "== what the server answers to a DACL that it does not take"
echo 0 > /proc/fs/cifs/cifsFYI; smbcontrol -s $B/smb.conf smbd debug 5; sleep 0.3
for o in 0755 0705; do
	for s in posix share; do
		[ $s = posix ] && p=$B/mposix/d || p=$M/t/r
		l=$(wc -l < $B/log); dmesg -C; echo 7 > /proc/fs/cifs/cifsFYI; chmod $o $p; r=$?; echo 0 > /proc/fs/cifs/cifsFYI
		echo "RESULT $s chmod $o: rc $r, reads back $(stat -c %a $p)"; dmesg | grep -iE 'set_cifs_acl|set_smb3|setting ACL|set_info|Status code|mapped' | cut -c1-160 | head -12
		tail -n +$((l+1)) $B/log | grep -iE 'cannot set|Failing|canon|NT_STATUS|set_nt_acl|non-mappable|unmappable|deny' | sort | uniq -c | cut -c1-200 | head -12
	done
done
echo "-- the same DACL from smbcacls"
smbcacls -s $B/smb.conf //127.0.0.1/posix d -U own%pw --set "ACL:own:ALLOWED/0x0/0x001f01ff,ACL:S-1-22-2-4000:DENIED/0x0/0x00000009,ACL:S-1-1-0:ALLOWED/0x0/0x001200a9"; echo "RESULT smbcacls rc $?"
smbcontrol -s $B/smb.conf smbd debug 0; smbd -V
echo "RESULT splats: $(dmesg | grep -v Speculative | grep -cE 'BUG|KASAN:|UBSAN:|WARNING:|refcount_t')"; dmesg | grep -v Speculative | grep -E 'BUG|KASAN:|UBSAN:|WARNING:' | head
