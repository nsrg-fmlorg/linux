# ksmbd: what a DENY becomes, and who can open the file afterwards.
uname -r; ip link set lo up
R=$1/ksmbd-root; PATH=$PATH:$R/usr/sbin:$R/sbin; B=/run/k
mkdir -p $B; mount -t tmpfs tmpfs $B; mkdir -p $B/m
truncate -s 64M $B/img; mkfs.ext4 -q $B/img; mount -o loop,acl,user_xattr $B/img $B/m
mkdir $B/m/n $B/m/x; chmod 777 $B/m $B/m/n $B/m/x
mkdir $B/p $B/q; truncate -s 32M $B/qimg; truncate -s 256M $B/pimg
mkfs.f2fs -q $B/pimg; mount -t f2fs -o loop,noacl $B/pimg $B/p || echo "FAIL mount noacl"
mkfs.minix -3 $B/qimg >/dev/null; mount -t minix -o loop $B/qimg $B/q || echo "FAIL mount minix"
for i in p q; do mkdir $B/$i/a $B/$i/b; chmod 777 $B/$i $B/$i/a $B/$i/b; done
grep $B/ /proc/mounts
modprobe ksmbd
cat > $B/k.conf <<C
[global]
	bind interfaces only = yes
	interfaces = lo
	server min protocol = SMB3
[n]
	path = $B/m/n
	read only = no
[x]
	path = $B/m/x
	read only = no
	vfs objects = acl_xattr
[p]
	path = $B/p/a
	read only = no
[px]
	path = $B/p/b
	read only = no
	vfs objects = acl_xattr
[q]
	path = $B/q/a
	read only = no
[qx]
	path = $B/q/b
	read only = no
	vfs objects = acl_xattr
C
K="-C $B/k.conf -P $B/k.db"
for u in own gm bob; do ksmbd.adduser $K -a $u -p pw || echo "FAIL adduser $u"; done
ksmbd.mountd $K || echo "FAIL mountd"; sleep 1
smb() { u=$1; s=$2; shift 2; smbclient //127.0.0.1/$s -m SMB3 -U $u%pw -c "$*" 2>&1; }
echo new > $B/new
ok() { "$@" >/dev/null 2>&1 && printf y || printf -; }
rs() { smb $1 $2 "get $3 $B/got" | grep -q NT_STATUS && printf - || printf r; }
ws() { smb $1 $2 "put $B/new $3" | grep -q NT_STATUS && printf - || printf w; }
as() { u=$1; shift; setpriv --reuid=$(id -u $u) --regid=$(id -g $u) --init-groups "$@" 2>/dev/null; }
show() { # share file
	f=$B/m/$1/$2
	echo "   mode $(stat -c %a $f)  $(getfacl -cpn $f 2>/dev/null | tr '\n' ' ')"
	for u in own gm bob; do
		l=$(as $u cat $f >/dev/null && printf r || printf -)$(as $u sh -c ": >> $f" && printf w || printf -)
		printf '   %-4s local %s  smb %s' $u $l $(rs $u $1 $2)
		cp -p $f $B/keep; w=$(ws $u $1 $2); echo $w
	done
}
smb own n "ls" | head -3; smb own x "ls" | head -3
mk() { rm -f $B/m/$1/$2; echo secret > $B/m/$1/$2; chown own:smbg $B/m/$1/$2; chmod 600 $B/m/$1/$2; }
mk n probe; smbcacls //127.0.0.1/n probe -m SMB3 -U own%pw --numeric
O=$(smbcacls //127.0.0.1/n probe -m SMB3 -U own%pw --numeric | sed -n 's/^OWNER://p'); D=${O%-*}
echo "domain $D"
[ -e $(dirname $0)/quick ] && { sh $(dirname $0)/deny.sh $B $D; echo "RESULT splats: $(dmesg | grep -v "Speculative Return" | grep -cE "KASAN|UBSAN|BUG:|WARNING:|possible circular|possible recursive")"; exit; }
BOB=$D-3002; OWN=$D-3000; ALL=S-1-1-0; GO=S-1-22-2-4001
F=0x001f01ff; RD=0x00120089; WR=0x00120116
i=0
t() { # title aces
	i=$((i+1))
	for s in n x; do
		mk $s f$i
		echo "== $s: $1"
		smbcacls //127.0.0.1/$s f$i -m SMB3 -U own%pw --set "$2" || echo "   set rc=$?"
		smbcacls //127.0.0.1/$s f$i -m SMB3 -U own%pw --numeric | grep ^ACL | sed 's/^/   /'
		show $s f$i
		[ $s = x ] && { chmod 640 $B/m/$s/f$i; echo "  after chmod 640 on the server"; show $s f$i; }
	done
}
A="ACL:$OWN:0x0/0x0/$F"
echo secret > $B/sec
v() { # made over SMB, then only the ACL is set
	i=$((i+1)); for s in n x; do
		echo "== $s: $1"; smb own $s "put $B/sec g$i" >/dev/null
		echo "   as made: $(stat -c '%a %U:%G' $B/m/$s/g$i)"
		smbcacls //127.0.0.1/$s g$i -m SMB3 -U own%pw --set "$2" || echo "   set rc=$?"
		show $s g$i
	done
}
v "control, owner full" "$A"
v "DENY bob read, owner full" "ACL:$BOB:0x1/0x0/$RD,$A"
v "DENY bob write, owner full" "ACL:$BOB:0x1/0x0/$WR,$A"
v "DENY bob full, owner full" "ACL:$BOB:0x1/0x0/$F,$A"
dmesg | grep -iE 'ksmbd|BUG|WARN' | tail -15
v "DENY group othg read, everyone read" "ACL:$GO:0x1/0x0/$RD,$A,ACL:$ALL:0x0/0x0/$RD"
v "ALLOW bob read" "$A,ACL:$BOB:0x0/0x0/$RD"
echo "== directory, inheritable DENY bob, everyone full"
mkdir $B/m/n/d; chown own:smbg $B/m/n/d; chmod 700 $B/m/n/d
smbcacls //127.0.0.1/n d -m SMB3 -U own%pw --set "ACL:$BOB:0x1/0x3/$F,ACL:$OWN:0x0/0x3/$F,ACL:$ALL:0x0/0x3/$F" || echo "   set rc=$?"
getfacl -pn $B/m/n/d; smb own n "put $B/sec d/f" >/dev/null; show n d/f
python3 $(dirname $0)/rand.py $B $D n 60
python3 $(dirname $0)/rand.py $B $D x 15
echo "== a mode, read and set back"
python3 $(dirname $0)/modes.py $B
echo "== the examples of the report"
python3 $(dirname $0)/report.py $B $D
echo "== a directory's ACL, read and set back"
mkdir $B/m/n/e; chown own:smbg $B/m/n/e; chmod 755 $B/m/n/e; setfacl -m u:bob:r-x,g::rwx $B/m/n/e; getfacl -cpn $B/m/n/e | tr '\n' ' '; echo
L=$(smbcacls //127.0.0.1/n e -m SMB3 -U own%pw --numeric | grep ^ACL | paste -sd,); echo "$L"
smbcacls //127.0.0.1/n e -m SMB3 -U own%pw --set "$L" || echo "   set rc=$?"; getfacl -cpn $B/m/n/e | tr '\n' ' '; echo
smb own n "put $B/sec e/f" >/dev/null; show n e/f
echo "== chown to the group's deny"; v "DENY owning group write, owner full" "ACL:S-1-22-2-4000:0x1/0x0/$WR,$A"
dmesg | grep -iE 'BUG|KASAN|UBSAN|WARNING|refcount' | head
echo "== an empty ACL"
for s in n x; do smb own $s "put $B/sec h" >/dev/null; smbcacls //127.0.0.1/$s h -m SMB3 -U own%pw --set "$A" || echo rc=$?
	smbcacls //127.0.0.1/$s h -m SMB3 -U own%pw --delete "$(smbcacls //127.0.0.1/$s h -m SMB3 -U own%pw --numeric | grep ^ACL | paste -sd,)" || echo "   delete rc=$?"
	smbcacls //127.0.0.1/$s h -m SMB3 -U own%pw --numeric | grep -c ^ACL; show $s h; done
dmesg | grep -E 'KASAN|UBSAN|BUG:' | head -3
sh $(dirname $0)/four.sh $B $D
sh $(dirname $0)/deny.sh $B $D
dmesg | grep -E 'KASAN|UBSAN|BUG:|WARNING:|possible|lockup|blocked for' | head
echo "RESULT splats: $(dmesg | grep -v 'Speculative Return' | grep -cE 'KASAN|UBSAN|BUG:|WARNING:|possible circular|possible recursive|soft lockup|blocked for more')"
