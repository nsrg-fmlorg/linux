# A file that must not change, changes at the same time, and a long DACL.
B=$1; D=$2; N=$B/m/n; F=0x001f01ff; RD=0x00120089
A="ACL:$D-3000:0x0/0x0/$F"; H=$(dirname $0)
set_() { smbcacls //127.0.0.1/n $1 -m SMB3 -U own%pw --set "$2" >/dev/null 2>&1; }
st() { echo "$(stat -c '%a %u:%g' $1) $(getfacl -cpn $1 2>/dev/null | tr '\n' ' ')"; }
bad=0; n=0
for flag in i a; do for acl in "$A" "$A,ACL:$D-3002:0x0/0x0/$RD" "ACL:$D-3002:0x1/0x0/$RD,$A,ACL:S-1-1-0:0x0/0x0/$RD"; do for was in none acl; do
	n=$((n+1)); f=$N/im$n; echo secret > $f; chown own:smbg $f; chmod 640 $f
	[ $was = acl ] && setfacl -m u:gm:r $f
	chattr +$flag $f; b=$(st $f); set_ im$n "$acl"; rc=$?; a=$(st $f)
	[ "$a" = "$b" ] || { bad=$((bad+1)); echo "  +$flag, $was before, rc $rc: $b -> $a"; }
	[ $rc = 0 ] && echo "  +$flag: rc 0"
	chattr -$flag $f
done; done; done
echo "RESULT flags: $n sets on +i and +a files, changed $bad"
f=$N/race; echo x > $f; chown own:smbg $f; chmod 640 $f
python3 $H/race.py $f & p=$!
for i in $(seq 150); do set_ race "$A,ACL:$D-3002:0x0/0x0/$RD"; set_ race "$A"; done
kill -TERM $p; wait $p
echo "== a long DACL"
for k in 100 900 1700; do
	echo x > $N/long; chown own:smbg $N/long; chmod 600 $N/long
	python3 - $k $D $H <<P
import subprocess, sys, time
k, d = int(sys.argv[1]), sys.argv[2]
acl = ','.join([f'ACL:{d}-{10000 + i}:0x0/0x0/0x00120089' for i in range(k)] + ['ACL:S-1-1-0:0x0/0x0/0x00120089'] * 50)
t = time.time()
r = subprocess.run(['smbcacls', '//127.0.0.1/n', 'long', '-m', 'SMB3', '-U', 'own%pw', '--numeric', '--set', acl], capture_output=True, text=True)
print(f'  {k} users: rc {r.returncode}, {time.time() - t:.2f} s', (r.stdout + r.stderr).strip()[-120:])
P
	st $N/long | cut -c1-120
done
