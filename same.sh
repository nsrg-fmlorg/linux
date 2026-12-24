# The owner and the group are one SID. $1: share path, $2: mount
D=$1/t/one; mkdir $2/t/one; chmod 0777 $2/t/one # makes the xattr
python3 - $D <<'P'
import sys, os
from samba.dcerpc import xattr
from samba.ndr import ndr_pack, ndr_unpack
a = os.getxattr(sys.argv[1], 'security.NTACL'); n = ndr_unpack(xattr.NTACL, a)
sd = n.info if n.version == 1 else n.info.sd
sd.group_sid = sd.owner_sid
x = xattr.NTACL(); x.version = 1; x.info = sd
os.setxattr(sys.argv[1], 'security.NTACL', ndr_pack(x)); print('RESULT one SID:', sd.owner_sid, sd.group_sid)
P
bad=0; n=0; rb=
for a in 0 1; do for u in 0 1 2 3 4 5 6 7; do for g in 0 1 2 3 4 5 6 7; do for o in 0 1 2 3 4 5 6 7; do
	m=$a$u$g$o; chmod $m $2/t/one; c=$((u & g)); w=$a; [ $((o & 2)) != 0 ] || w=0 # the group shows what others have too
	r=$(stat -c %04a $2/t/one); n=$((n+1)); [ $r = $w$c$((c & o))$o ] || { bad=$((bad+1)); rb="$rb $m:$r"; }
done; done; done; done
echo "RESULT one SID: $n modes, not as expected $bad:$(echo $rb | cut -c1-120)"
for m in 0755 0770 1777 1775; do chmod $m $2/t/one; echo "RESULT one SID $m: $(stat -c %04a $2/t/one)"; done
