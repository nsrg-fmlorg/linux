# What the server really allows after chmod: one open for each right.
import os, sys
from samba import credentials
from samba.samba3 import param as s3param
from samba.samba3 import libsmb_samba_internal as libsmb
from samba import NTSTATUSError

conf, mnt, step = sys.argv[1], sys.argv[2], int(sys.argv[3])
lp = s3param.get_context()
lp.load(conf)

def conn(user):
    c = credentials.Credentials()
    c.guess(lp)
    c.set_username(user)
    c.set_password('pw')
    return libsmb.Conn('127.0.0.1', 'share', lp, c)

R, WD, AD, REA, WEA, X, DC, RA, WA = (1 << i for i in range(9))
DEL, RC, WDAC, WO, SYNC = (1 << i for i in range(16, 21))
NAME = {R: 'r', WD: 'w', AD: 'a', REA: 'rea', WEA: 'wea', X: 'x', DC: 'delchild',
        RA: 'ra', WA: 'wa', DEL: 'delete', RC: 'rc', WDAC: 'writedac', WO: 'writeowner'}

def want(cls, sticky):
    s = {RC}
    if cls & 4: s |= {R, REA}
    if cls & 2: s |= {WD, AD, WEA, WA} | (set() if sticky else {DC})
    if cls & 1: s.add(X)
    return s

def has(c, name, bit, isdir):
    try:
        f = c.create(name, DesiredAccess=bit, ShareAccess=7, CreateDisposition=1,
                     CreateOptions=1 if isdir else 0)
    except NTSTATUSError as e:
        if e.args[0] & 0xffffffff != 0xc0000022:
            print('unexpected', name, hex(bit), e); sys.exit(1)
        return False
    c.close(f)
    return True

users = {u: conn(u) for u in ('own', 'gm', 'bob')}
for name, isdir in (('t\\f', False), ('t\\d', True)):
    path = os.path.join(mnt, name.replace('\\', '/'))
    wide, narrow, back, n, lost = {}, {}, 0, 0, 0
    for mode in range(0, 0o2000, step):
        os.chmod(path, mode)
        got = os.stat(path).st_mode & 0o7777
        n += 1
        # a sticky bit where only the owner can write means nothing
        same = got == mode or (got == mode & 0o777 and not mode & 0o022)
        lost += got != mode and same
        if not same:
            back += 1
            if back <= 5: print('  %s %04o reads back %04o' % (name, mode, got))
        for u, sh in (('own', 6), ('gm', 3), ('bob', 0)):
            cls = mode >> sh & 7
            w = want(cls, mode & 0o1000)
            if u == 'own':
                # the owner has these besides r, w and x, also as a group member
                w |= ({DC} if mode & 0o1000 and mode & 0o022 else set()) | ({REA, WEA, WA, DEL, WDAC, WO} if cls else set())
            for b in NAME:
                if b == RA: continue	# stat() needs no bit
                h = has(users[u], name, b, isdir)
                if h == (b in w): continue
                if u == 'own' and h and b not in (R, WD, X, DC): continue
                d = wide if h else narrow
                d.setdefault((u, NAME[b]), []).append(mode)
    what = 'dir ' if isdir else 'file'
    print('RESULT %s: %d modes, read back different %d, without a needless sticky bit %d' % (what, n, back, lost))
    for t, d in (('more', wide), ('less', narrow)):
        print('RESULT %s: %s than the mode: %s' % (what, t, ', '.join('%s %s in %d (%04o)' % (u, b, len(m), m[0]) for (u, b), m in sorted(d.items())) or 'none'))
