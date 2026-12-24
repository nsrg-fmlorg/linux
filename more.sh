# Sourced by cifs.sh: a gid of the mount, and the mode that chmod leaves in the inode.
echo "== a file of one SID, on a mount with the gid of somebody else"
echo secret > $M/t/onef; chmod 0660 $M/t/onef
python3 - $B/share/t/onef <<'P'
import sys, os
from samba.dcerpc import xattr
from samba.ndr import ndr_pack, ndr_unpack
a = os.getxattr(sys.argv[1], 'security.NTACL'); n = ndr_unpack(xattr.NTACL, a)
sd = n.info if n.version == 1 else n.info.sd
sd.group_sid = sd.owner_sid
x = xattr.NTACL(); x.version = 1; x.info = sd
os.setxattr(sys.argv[1], 'security.NTACL', ndr_pack(x)); print('one SID:', sd.owner_sid, sd.group_sid)
P
cacl t/onef -U own%pw --set "ACL:own:ALLOWED/0x0/0x001f01ff" >/dev/null
for o in gid=4500 gid=4500,noforcegid; do
	mkdir -p $B/mg; mount -t cifs $SH $B/mg -o username=own,password=pw,uid=3000,$o,vers=3.1.1,cifsacl,actimeo=0,closetimeo=0,nosharesock || echo FAIL mg
	x=$(setpriv --reuid 3100 --regid 4500 --clear-groups cat $B/mg/t/onef 2>&1); echo "RESULT private file, $o: $(stat -c '%04a gid %g' $B/mg/t/onef), another local user: $x"
	umount $B/mg
done
echo "== the mode after chmod, and after it is read again"
for k in 0 1; do
	[ $k = 0 ] && o= || o=,dir_mode=01755,file_mode=01644
	mkdir -p $B/mc $B/mr; for d in mc mr; do [ $d = mc ] && a=600 || a=0; mount -t cifs $SH $B/$d -o username=own,password=pw,uid=3000,gid=4000,vers=3.1.1,cifsacl,actimeo=$a,closetimeo=0,nosharesock$o || echo FAIL $d; done
	for p in d one f; do
		n=0; b=0; s=; for a in 0 1; do for u in 0 1 2 3 4 5 6 7; do for g in 0 1 2 3 4 5 6 7; do for z in 0 2 5 7; do
			stat $B/mc/t/$p >/dev/null; chmod $a$u$g$z $B/mc/t/$p; c=$(stat -c %04a $B/mc/t/$p); r=$(stat -c %04a $B/mr/t/$p); n=$((n+1))
			[ $c = $r ] || { b=$((b+1)); s="$s $a$u$g$z:$c/$r"; }
		done; done; done; done
		echo "RESULT chmod and read again, $p${o:+ with a sticky dir_mode}: $n modes, different $b:$(echo $s | cut -c1-120)"
	done
	umount $B/mc; umount $B/mr
done
echo "== one SID: the ACL of 0775 and of 1775"
for m in 0775 1775 0777 1777; do chmod $m $M/t/one; echo "RESULT one SID ACL $m: $(cacl t/one -U own%pw --numeric | grep ^ACL | tr '\n' ' ')"; done
