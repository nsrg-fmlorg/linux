# cifs with cifsacl in WSL2 against the Windows host. $1: make or test, $2: step of the modes
uname -r; H=$(ip route show default | awk '{print $3; exit}'); B=/run/c; SH=//$H/share; mkdir -p $B/m
cd "$(dirname "$0")" || exit 1
pw=$(tr -d '\r\n' < pw); umask 077
for u in own gm bob; do printf 'username=%s\npassword=%s\n' $u "$pw" > $B/cr.$u; done; umask 022
i=0; until mount -t cifs $SH $B/m -o credentials=$B/cr.own,uid=3000,gid=4000,vers=3.1.1,cifsacl,actimeo=0,closetimeo=0; do i=$((i+1)); [ $i -lt 10 ] || break; sleep 1; done; mountpoint -q $B/m || { echo FAIL mount; dmesg | tail; exit 1; }
M=$B/m; cacl() { getcifsacl $M/$1 | grep -E '^(ACL|OWNER|GROUP)'; }
if [ $1 = make ]; then
	mkdir $M/t; echo a > $M/t/f; mkdir $M/t/d $M/t/r $M/t/s $M/t/one $M/t/k; ls -la $M/t; cacl t/f; umount $M; exit
fi
if [ $1 = one ]; then
	bad=0; n=0; rb=
	for a in 0 1; do for u in 0 1 2 3 4 5 6 7; do for g in 0 2 5 6 7; do for o in 0 1 2 4 5 7; do
		m=$a$u$g$o; chmod $m $M/t/one; c=$((u & g)); w=$a; [ $((o & 2)) != 0 ] || w=0
		r=$(stat -c %04a $M/t/one); n=$((n+1)); [ $r = $w$c$((c & o))$o ] || { bad=$((bad+1)); rb="$rb $m:$r"; }
	done; done; done; done
	echo "RESULT one SID: $n modes, not as expected $bad:$(echo $rb | cut -c1-120)"
	for m in 0755 0770 1777 1775; do chmod $m $M/t/one; echo "RESULT one SID $m: $(stat -c %04a $M/t/one)"; done; cacl t/one
	chmod 0770 $M/t/one; mkdir $B/mg; mount -t cifs $SH $B/mg -o credentials=$B/cr.own,uid=3000,gid=4500,vers=3.1.1,cifsacl,actimeo=0,closetimeo=0,nosharesock || echo FAIL mg
	setpriv --reuid 3100 --regid 4500 --clear-groups ls $B/mg/t/one >/dev/null 2>&1 && x=yes || x=no; echo "RESULT one SID, 0770, gid=4500: $(stat -c '%04a gid %g' $B/mg/t/one), another local user can list it: $x"; umount $B/mg
	mkdir $B/mk; mount -t cifs $SH $B/mk -o credentials=$B/cr.own,uid=3000,gid=4000,vers=3.1.1,cifsacl,actimeo=0,closetimeo=0,nosharesock,dir_mode=01755 || echo FAIL mk
	for m in 0755 1755 0775 0777 1777; do chmod $m $B/mk/t/k; echo "RESULT dir_mode=01755, chmod $m: $(stat -c %04a $B/mk/t/k)"; done
	umount $B/mk; umount $M; exit
fi
if [ $1 = set ]; then chmod $3 $M/t/f; chmod $4 $M/t/d; umount $M; exit; fi
for u in own gm bob; do mkdir -p $B/w$u; mount -t cifs $SH $B/w$u -o credentials=$B/cr.$u,vers=3.1.1,noperm,actimeo=0,cache=none,closetimeo=0,nosharesock || echo FAIL $u; done
chmod 1777 $M/t; cacl t/f
timeout 1200 python3 acc2.py $H $M "$pw" $2 2>&1 || echo "FAIL acc2.py"
echo "== who can really delete a file of own in a directory"
n=0; more=0; less=0
for m in 0700 0755 0750 0775 0757 0777 0711 0555 1700 1755 1775 1777; do for u in gm bob; do
	chmod 0777 $M/t/r; echo a > $M/t/r/v$n; chmod 0600 $M/t/r/v$n; chmod $m $M/t/r
	o=$((0$m)); [ $u = gm ] && c=$((o >> 3 & 2)) || c=$((o & 2)); [ $((o & 512)) != 0 ] && c=0
	rm -f $B/w$u/t/r/v$n 2>/dev/null; sleep 0.1
	if [ -e $M/t/r/v$n ]; then [ $c = 0 ] || { less=$((less+1)); echo "  $m $u cannot delete"; }
	else [ $c != 0 ] || { more=$((more+1)); echo "  $m $u deletes"; }; fi; n=$((n+1))
done; done
echo "RESULT delete: $n tries, more than the mode $more, less $less"
for m in 0600 0755 1755 1777 0604; do chmod $m $M/t/r; echo "-- $m: $(stat -c %a $M/t/r)"; cacl t/r; done
echo "== what the owner of a directory can delete there: a file of bob"
n=0; more=0; less=0; mkdir -p $B/bc; mount -t cifs $SH $B/bc -o credentials=$B/cr.bob,uid=3002,gid=4001,vers=3.1.1,cifsacl,actimeo=0,closetimeo=0,nosharesock || echo FAIL bc
for u in 0 1 2 3 4 5 6 7; do for g in 0 2 5 7; do for z in 0 2 5 7; do for a in 0 1; do
	m=$a$u$g$z; chmod 0777 $M/t/r; echo b > $B/bc/t/r/o$n; chmod 0644 $B/bc/t/r/o$n; chmod $m $M/t/r
	c=$((u & 2)); [ $a = 0 ] || [ $(((g | z) & 2)) = 0 ] || c=2 # a sticky bit needs it
	rm -f $B/wown/t/r/o$n 2>/dev/null; sleep 0.1
	if [ -e $M/t/r/o$n ]; then [ $c = 0 ] || { less=$((less+1)); echo "  $m cannot delete"; }; else [ $c != 0 ] || { more=$((more+1)); [ $more -gt 5 ] || echo "  $m deletes"; }; fi
	n=$((n+1))
done; done; done; done
echo "RESULT owner deletes a file of bob: $n tries, more than the mode $more, less $less"; chmod 0777 $M/t/r; rm -f $B/bc/t/r/o*; umount $B/bc
echo "== what the owner, who is in the group, can do"
for m in 0204 0402 0602 0705; do
	chmod 0777 $M/t/r; echo a > $M/t/r/w$m; chmod 0777 $M/t/f; r=
	chmod $m $M/t/f; touch -d 2001-01-01 $B/wown/t/f 2>/dev/null && r="$r utimes:yes" || r="$r utimes:NO"
	getfattr -d $B/wown/t/f >/dev/null 2>&1 && r="$r listxattr:yes" || r="$r listxattr:NO"
	chmod $m $M/t/r; rm -f $B/wown/t/r/w$m 2>/dev/null && r="$r delete:yes" || r="$r delete:NO"
	chmod 0777 $M/t/f && r="$r chmod-back:yes" || r="$r chmod-back:NO"; echo "RESULT owner $m:$r"
done
chmod $3 $M/t/f; chmod $4 $M/t/d; echo "-- $3 $(stat -c %a $M/t/f) $4 $(stat -c %a $M/t/d)"
echo "RESULT splats: $(dmesg | grep -v Speculative | grep -cE 'BUG|KASAN:|UBSAN:|WARNING:|refcount_t')"
