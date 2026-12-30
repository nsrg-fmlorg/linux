import tarfile,glob,os,gzip,stat
F={}
def put(n,m,d=b''): F[n]=(m,d)
for f in sorted(glob.glob('apk/*.apk')):
    raw=open(f,'rb').read(); t=tarfile.open(fileobj=__import__('io').BytesIO(gzip.decompress(raw)),mode='r:',ignore_zeros=True)
    for m in t:
        n=m.name.lstrip('./')
        if not n or n.startswith('.') or m.name.startswith('.') or '/test/' in n or '__pycache__' in n: continue
        if m.isdir(): put(n,stat.S_IFDIR|0o755)
        elif m.issym(): put(n,stat.S_IFLNK|0o777,m.linkname.encode())
        elif m.islnk(): put(n,F[m.linkname.lstrip('./')][0],F[m.linkname.lstrip('./')][1])
        elif m.isfile(): put(n,stat.S_IFREG|(m.mode&0o755),t.extractfile(m).read())
B='cat chmod cp cut date dd dmesg echo grep head ln ls mkdir mkswap mount poweroff ps rm sed seq sh sleep swapon sync tail timeout touch tr truncate true umount uname wc yes pkill cmp mknod blockdev'.split()
for b in B:
    for d in ('bin','sbin','usr/bin','usr/sbin'):
        if f'{d}/{b}' in F: break
    else: put('bin/'+b,stat.S_IFLNK|0o777,b'/bin/busybox')
for f in sorted(os.listdir('rt')): put('t/'+f,stat.S_IFREG|0o755,open('rt/'+f,'rb').read())
F.pop('t/init',None); put('init',stat.S_IFREG|0o755,open('rt/init','rb').read())
for d in ('proc','sys','dev','run','tmp','t','root'): put(d,stat.S_IFDIR|0o755)
for n in list(F):
    p=os.path.dirname(n)
    while p: F.setdefault(p,(stat.S_IFDIR|0o755,b'')); p=os.path.dirname(p)
o=[]; ino=1
def ent(n,m,d,rmaj=0,rmin=0):
    global ino
    h='070701'+''.join('%08x'%x for x in (ino,m,0,0,1,0,len(d),0,0,rmaj,rmin,len(n)+1,0)); ino+=1; b=h.encode()+n.encode()+b'\0'; b+=b'\0'*(-len(b)%4); return b+d+b'\0'*(-len(d)%4)
real=lambda n:n
for n in sorted(F,key=lambda x:(x.count('/'),x)): o.append(ent(n,*F[n]))
o.append(ent('dev/console',stat.S_IFCHR|0o600,b'',5,1)); o.append(ent('TRAILER!!!',0,b''))
open('rd.gz','wb').write(gzip.compress(b''.join(o),6)); print(len(F),os.path.getsize('rd.gz'), [k for k in F if k in('lib','usr/lib','bin','sbin','usr/sbin')],[F[k][0]>>12 for k in('lib','bin','sbin') if k in F])
