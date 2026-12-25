# What a Windows server really allows after chmod: one open for each right.
import os, sys, uuid
from smbprotocol.connection import Connection
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import Open, ImpersonationLevel, CreateDisposition, ShareAccess
from smbprotocol.exceptions import AccessDenied

host, mnt, pw, step = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
R, WD, AD, REA, WEA, X, DC, RA, WA = (1 << i for i in range(9))
DEL, RC, WDAC, WO, SYNC = (1 << i for i in range(16, 21))
NAME = {R: 'r', WD: 'w', AD: 'a', REA: 'rea', WEA: 'wea', X: 'x', DC: 'delchild',
        WA: 'wa', DEL: 'delete', RC: 'rc', WDAC: 'writedac', WO: 'writeowner'}

def tree(user):
    c = Connection(uuid.uuid4(), host, 445); c.connect()
    s = Session(c, user, pw, require_encryption=False); s.connect()
    t = TreeConnect(s, r'\\%s\share' % host); t.connect()
    return t

def want(cls, sticky):
    s = {RC}
    if cls & 4: s |= {R, REA}
    if cls & 2: s |= {WD, AD, WEA, WA} | (set() if sticky else {DC})
    if cls & 1: s.add(X)
    return s

def has(t, name, bit, isdir):
    f = Open(t, name)
    try:
        f.create(ImpersonationLevel.Impersonation, bit, 0,
                 ShareAccess.FILE_SHARE_READ | ShareAccess.FILE_SHARE_WRITE | ShareAccess.FILE_SHARE_DELETE,
                 CreateDisposition.FILE_OPEN, 1 if isdir else 0)
    except AccessDenied:
        return False
    f.close(False)
    return True

users = {u: tree(u) for u in ('own', 'gm', 'bob')}
for name, isdir in (('t\\f', False), ('t\\d', True)):
    path = os.path.join(mnt, name.replace('\\', '/'))
    wide, narrow, back, n, lost = {}, {}, 0, 0, 0
    for mode in range(0, 0o2000, step):
        os.chmod(path, mode)
        got = os.stat(path).st_mode & 0o7777
        n += 1
        same = got == mode or (got == mode & 0o777 and not mode & 0o022)
        lost += got != mode and same
        if not same:
            back += 1
            if back <= 5: print('  %s %04o reads back %04o' % (name, mode, got))
        for u, sh in (('own', 6), ('gm', 3), ('bob', 0)):
            w = want(mode >> sh & 7, mode & 0o1000 and u != 'own')
            if u == 'own' and mode & 0o1000 and mode & 0o022: w.add(DC)
            if u == 'own':
                # the owner has these besides r, w and x, also as a group member
                w |= ({DC} if mode & 0o1000 and mode & 0o022 else set()) | ({REA, WEA, WA, DEL, WDAC, WO} if mode >> 6 & 7 else set())
            for b in NAME:
                h = has(users[u], name, b, isdir)
                if u == 'own' and h and b not in (R, WD, X, DC): continue
                if h != (b in w):
                    (wide if h else narrow).setdefault((u, NAME[b]), []).append(mode)
    what = 'dir ' if isdir else 'file'
    print('RESULT %s: %d modes, read back different %d, without a needless sticky bit %d' % (what, n, back, lost))
    for t, d in (('more', wide), ('less', narrow)):
        print('RESULT %s: %s than the mode: %s' % (what, t, ', '.join('%s %s in %d (%04o)' % (u, b, len(m), m[0]) for (u, b), m in sorted(d.items())) or 'none'))
