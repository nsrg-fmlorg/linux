# A DENY that the file system cannot hold: refused, or stored and enforced?
# n, x: ext4.  p, px: ext4 without ACLs.  q, qx: minix, without ACLs and xattrs.
# x, px and qx have "vfs objects = acl_xattr".
B=$1; D=$2; F=0x001f01ff; RD=0x00120089
OWN="ACL:$D-3000:0x0/0x0/$F"; ALL="ACL:S-1-1-0:0x0/0x0/$RD"
dir() { case $1 in n) echo m/n;; x) echo m/x;; p) echo p/a;; px) echo p/b;; q) echo q/a;; qx) echo q/b;; esac; }
st() { echo "$(stat -c '%a %u:%g' $1) $(getfacl -cpn $1 2>/dev/null | tr '\n' ' ')"; }
lost=0; half=0; refused=0; n=0; ctl=0
t() { # title, SID of the DENY or -, aces
	n=$((n+1)); echo "== $1"
	for s in n x p px q qx; do
		f=$B/$(dir $s)/dn$n; echo secret > $f; chown own:smbg $f; chmod 640 $f; b=$(st $f)
		e=$(smbcacls //127.0.0.1/$s dn$n -m SMB3 -U own%pw --numeric --set "$3" 2>&1); rc=$?; a=$(st $f)
		back=$(smbcacls //127.0.0.1/$s dn$n -m SMB3 -U own%pw --numeric 2>&1 | grep -c "^ACL:$2:0x1/")
		smbclient //127.0.0.1/$s -m SMB3 -U bob%pw -c "get dn$n $B/got" 2>&1 | grep -q NT_STATUS && bob=- || bob=r
		w=
		if [ $rc != 0 ]; then
			refused=$((refused+1)); [ "$a" = "$b" ] || { half=$((half+1)); w=" CHANGED"; }
			[ "$2" = - ] && { ctl=$((ctl+1)); w="$w CONTROL"; }
		elif [ "$2" = "$D-3002" ]; then
			[ $bob = - ] || { lost=$((lost+1)); w=" LOST"; }
		elif [ "$2" != - ]; then
			[ $back != 0 ] || { lost=$((lost+1)); w=" LOST"; }
		fi
		echo "   $s: rc $rc, DENY read back $back, bob $bob, $a$w $(echo "$e" | grep -o 'NT_STATUS_[A-Z_]*' | head -1)"
	done
}
X=S-1-5-21-1-2-3-1000; U=S-1-5-32-545
t "control: owner and everyone" - "$OWN,$ALL"
t "ALLOW for a SID without an id" - "$OWN,ACL:$X:0x0/0x0/$RD"
t "ALLOW bob" - "$OWN,ACL:$D-3002:0x0/0x0/$RD"
t "DENY for a SID without an id" $X "ACL:$X:0x1/0x0/$F,$OWN,$ALL"
t "DENY for a builtin group" $U "ACL:$U:0x1/0x0/$F,$OWN,$ALL"
t "DENY bob" $D-3002 "ACL:$D-3002:0x1/0x0/$F,$OWN,$ALL"
echo "RESULT deny: lost $lost, refused $refused, refused but changed $half, controls refused $ctl"
python3 $(dirname $0)/create.py $D $B
