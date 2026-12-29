# sidacl.py DIR [NFSDIR]: Windows SIDs in the NFSv4 ACLs of DIR.
import ctypes, errno, os, random, stat, struct, sys
X = 'system.nfs4_acl'
R, W, XX, WACL = 1, 6, 0x20, 0x40000
FI, DI, IO, GRP = 1, 2, 8, 0x40
O, G, A, B, OTHER = 2101, 3100, 2106, 2108, 3300
E13 = errno.EACCES
T = sys.argv[1]
libc = ctypes.CDLL(None, use_errno=True)
DOM = 'S-1-5-21-3623811015-3361044348-30300820-'
SATO, HANA, SALES, DEV = (DOM + str(i) for i in (1001, 1002, 2001, 2002))
AUTH = 'S-1-5-11'

def sidb(s):
    p = [int(x) for x in s.split('-')[1:]]
    sub = p[2:] + [0] * (17 - len(p))
    return bytes([p[0], len(p) - 2]) + p[1].to_bytes(6, 'big') + struct.pack('<15I', *sub)
def setsids(uid, raw, n, fl):
    b = ctypes.create_string_buffer(raw, len(raw) + 1)
    U = ctypes.c_ulong
    if libc.prctl(82, U(uid), b if n else U(0), U(n), U(fl)):
        raise OSError(ctypes.get_errno(), 'prctl')
def ace(t, fl, m, who):
    w = who.encode()
    return struct.pack('>4I', t, fl, m, len(w)) + w + b'\0' * (-len(w) % 4)
def acl(*a):
    return struct.pack('>I', len(a)) + b''.join(a)
def parse(b):
    r, p = [], 4
    for _ in range(struct.unpack('>I', b[:4])[0]):
        t, f, m, l = struct.unpack('>4I', b[p:p + 16])
        r.append((t, f, m, b[p + 16:p + 16 + l].decode()))
        p += 16 + (l + 3) // 4 * 4
    assert p == len(b)
    return r
BASE = [ace(0, 0, 0x16019f, 'OWNER@'), ace(0, GRP, 0x120081, 'GROUP@'),
        ace(0, 0, 0x120081, 'EVERYONE@')]
def same(a, b):
    # nfsd takes the group flag off GROUP@, which RFC 8881 6.2.1.5 has it ignore.
    f = lambda v: [(t, fl & ~GRP if w[-1] == '@' else fl, m, w) for t, fl, m, w in parse(v)]
    return f(a) == f(b)
def ok(d, v, more=''):
    print('PASS:' if v else 'FAIL:', d, '' if v else more, flush=True)
def err(fn, *a):
    try:
        fn(*a)
        return 0
    except OSError as e:
        return e.errno
def child(fn):
    pid = os.fork()
    if pid == 0:
        r = 99
        try:
            r = err(fn)
        except BaseException as e:
            print('child:', e, flush=True)
        os._exit(r)
    return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
def ids(uid, gids, sids=None, full=1, suid=None):
    if sids is not None:
        setsids(uid if suid is None else suid, b''.join(map(sidb, sids)), len(sids), full)
    os.setgroups(gids); os.setresgid(gids[0], gids[0], gids[0]); os.setresuid(uid, uid, uid)
def opn(p, fl):
    os.close(os.open(p, fl))
def can(p, uid, gids, sids=None, full=1, fl=os.O_RDONLY, suid=None):
    def f():
        ids(uid, gids, sids, full, suid)
        opn(p, fl)
    return child(f)
def new(name, *a, d=T):
    p = d + '/' + name
    if os.path.lexists(p):
        os.unlink(p)
    os.close(os.open(p, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600))
    os.chown(p, O, G)
    if a:
        os.setxattr(p, X, acl(*a))
    return p

if len(sys.argv) > 2:
    N = sys.argv[2]
    p, q = new('n'), N + '/n'
    v = acl(ace(1, 0, R, SATO), ace(0, GRP, R | W, SALES), *BASE)
    r = err(os.setxattr, q, X, v)
    ok('NFS: SID set', r == 0, r)
    ok('NFS: SID stored', same(os.getxattr(p, X), v), parse(os.getxattr(p, X)))
    ok('NFS: SID shown', same(os.getxattr(q, X), v), parse(os.getxattr(q, X)))
    ok('NFS: a local caller is refused by it', can(p, A, [OTHER], [SATO]) == E13)
    ok('NFS: unknown over NFS, so refused', can(q, B, [OTHER]) == E13)
    os.setxattr(p, X, acl(ace(1, 0, R, '%d+%s' % (A, SATO)), *BASE))
    w = [a[3] for a in parse(os.getxattr(q, X))]
    ok('NFS: with an id, the id is shown', w[0] == str(A), w)
    r = err(os.setxattr, q, X, acl(ace(1, 0, R, 'S-1-5-01'), *BASE))
    ok('NFS: a bad SID is refused', r != 0, r)
    os.unlink(p)
    sys.exit(0)

# An ACE with only a SID.
D, L = 1, 0
p = new('sid', ace(D, 0, R, SATO), ace(L, 0, R | W, HANA), *BASE)
v = os.getxattr(p, X)
ok('shown as it was set', [a[3] for a in parse(v)][:2] == [SATO, HANA], parse(v))
ok('the mode is that of the rest', stat.S_IMODE(os.stat(p).st_mode) == 0o644)
ok('sato, by SID: refused', can(p, A, [OTHER], [SATO, AUTH]) == E13)
ok('sato, with another uid: refused', can(p, 7777, [OTHER], [AUTH, SATO]) == E13)
ok('hana: writes', can(p, B, [OTHER], [HANA, AUTH], fl=os.O_RDWR) == 0)
ok('somebody else, complete list: reads', can(p, B, [OTHER], [AUTH]) == 0)
ok('somebody else, incomplete list: refused', can(p, B, [OTHER], [AUTH], 0) == E13)
ok('no list: refused', can(p, B, [OTHER]) == E13)
ok('no list: ALLOW does not count', can(p, B, [OTHER], fl=os.O_WRONLY) == E13)
ok('incomplete list with hana: ALLOW counts', can(p, B, [OTHER], [HANA], 0, os.O_WRONLY) == 0)
ok('root still may', err(opn, p, os.O_RDWR) == 0)
ok('list of another uid: as if none', can(p, B, [OTHER], [AUTH], suid=A) == E13)
p = new('grp', ace(D, GRP, R, SALES), ace(L, GRP, R | W, DEV), *BASE)
ok('in sales and dev: refused', can(p, A, [OTHER], [SATO, SALES, DEV]) == E13)
ok('in dev: writes', can(p, B, [OTHER], [HANA, DEV], fl=os.O_RDWR) == 0)
ok('sales missing from an incomplete list: refused', can(p, A, [OTHER], [SATO, DEV], 0) == E13)

# An ACE with an id and a SID.
who = '%d+%s' % (A, SATO)
p = new('both', ace(D, 0, R, who), *BASE)
ok('id and SID shown', parse(os.getxattr(p, X))[0][3] == who)
ok('by SID', can(p, A, [OTHER], [SATO]) == E13)
ok('by id, without a list', can(p, A, [OTHER]) == E13)
ok('by id, with an incomplete list', can(p, A, [OTHER], [AUTH], 0) == E13)
ok('others without a list read', can(p, B, [OTHER]) == 0)
ok('sato has a new uid: still refused', can(p, 7777, [OTHER], [SATO]) == E13)
ok('somebody else has the uid now: reads', can(p, A, [OTHER], [HANA]) == 0)
p = new('bothg', ace(D, GRP, R, '3200+' + SALES), *BASE)
ok('group: by gid, without a list', can(p, A, [OTHER, 3200]) == E13)
ok('group: by SID, without the gid', can(p, A, [OTHER], [SATO, SALES]) == E13)
ok('group: the gid is of another group now', can(p, A, [OTHER, 3200], [SATO, DEV]) == 0)

# With the mode as a limit.
p = new('lim', ace(D, 0, R | W, SATO), ace(D, 0, R, '%d+%s' % (O, HANA)),
        ace(L, 0, R | W, DEV), *BASE)
os.chmod(p, 0o644)
ok('chmod: the DENY of a SID stays', can(p, A, [OTHER], [SATO]) == E13)
ok('chmod: ALLOW limited', can(p, B, [OTHER], [DEV], fl=os.O_WRONLY) == E13)
ok('chmod: and reads', can(p, B, [OTHER], [DEV]) == 0)
ok('chmod: the owner is not held to a DENY of its uid', can(p, O, [G], [AUTH], fl=os.O_RDWR) == 0)
ok('chmod: nor with that SID', can(p, O, [G], [HANA], fl=os.O_RDWR) == 0)
ok('chmod: hana with another uid is', can(p, 7777, [OTHER], [HANA]) == E13)
ok('chmod: also in dev, which is allowed', can(p, 7777, [OTHER], [HANA, DEV]) == E13)
v = os.getxattr(p, X); os.setxattr(p, X, v)
ok('written back: hana still is', can(p, 7777, [OTHER], [HANA, DEV]) == E13)
ok('written back: the owner is not', can(p, O, [G], [HANA], fl=os.O_RDWR) == 0)
os.chmod(p, 0o666)
ok('chmod 666: not sato', can(p, A, [OTHER], [SATO]) == E13)
p = new('own', ace(D, 0, R | W, '%d+%s' % (A, SATO)), *BASE)
os.chmod(p, 0o600); os.chown(p, A, G)
ok('chown to sato: the mode decides', can(p, A, [OTHER], [SATO], fl=os.O_RDWR) == 0)
os.chown(p, O, G); os.chmod(p, 0o644)
ok('chown back: refused', can(p, A, [OTHER], [SATO]) == E13)
p = new('limg', ace(D, GRP, R, '%d+%s' % (G, SALES)), ace(D, 0, R, str(B)), *BASE)
os.chmod(p, 0o640)
ok('exception to the mode: a DENY with a SID for the owning group stays', can(p, A, [OTHER], [SALES]) == E13)
ok('exception to the mode: its members have less than the mode says', can(p, A, [G], [SALES]) == E13)
ok('owning group: another group with the gid reads', can(p, A, [G], [DEV]) == 0)
ok('owning group: the other DENY is not passed over', can(p, B, [G], [DEV]) == E13)

# The list itself.
p = new('list', ace(D, 0, R, SATO), *BASE)
def sw():
    setsids(A, sidb(HANA), 1, 1)
    os.setgroups([OTHER]); os.setegid(OTHER); os.seteuid(A); opn(p, os.O_RDONLY)
    os.seteuid(0); os.seteuid(B)
    if err(opn, p, os.O_RDONLY) != E13:
        raise OSError(98, '')
    os.seteuid(0); os.seteuid(A); opn(p, os.O_RDONLY)
ok('it stays behind when the uid changes', child(sw) == 0)
def fk():
    ids(A, [OTHER], [HANA])
    if child(lambda: opn(p, os.O_RDONLY)):
        raise OSError(98, '')
    os.execv('/bin/cat', ['cat', p])
ok('fork and exec keep it', child(fk) == 0)
def clr():
    setsids(A, sidb(HANA), 1, 1); setsids(0, b'', 0, 0); ids(A, [OTHER]); opn(p, os.O_RDONLY)
ok('cleared', child(clr) == E13)
def unpriv():
    ids(A, [OTHER]); setsids(A, sidb(HANA), 1, 1)
ok('not for everybody', child(unpriv) == errno.EPERM)
def userns():
    ids(A, [OTHER])
    libc.prctl(4, 1, 0, 0, 0)  # dumpable, or uid_map is root's
    if libc.unshare(0x10000000):
        raise OSError(97, '')
    open('/proc/self/uid_map', 'w').write('0 %d 1' % A)
    setsids(0, sidb(HANA), 1, 1)
r = child(userns)
ok('nor for root of a user namespace', r == errno.EPERM, r)
s = sidb(HANA)
for what, a in (('too many', (A, s * 4097, 4097, 1)), ('unknown flag', (A, s, 1, 2)),
                ('flag without a list', (A, b'', 0, 1)), ('revision 2', (A, b'\2' + s[1:], 1, 1)),
                ('16 sub-authorities', (A, s[:1] + b'\x10' + s[2:], 1, 1)),
                ('none', (A, s[:1] + b'\0' + b'\0' * 66, 1, 1)),
                ('bytes behind the end', (A, s[:-1] + b'\1', 1, 1)),
                ('uid -1', (0xffffffff, s, 1, 1))):
    r = child(lambda: setsids(*a))
    ok('list refused: ' + what, r == errno.EINVAL, r)
def big():
    m = [DOM + str(i) for i in range(4096)]; random.shuffle(m)
    ids(A, [OTHER], m); opn(p, os.O_RDONLY)
ok('4096 SIDs with sato: refused', child(big) == E13)
def big2():
    m = [DOM + str(i) for i in range(5000, 9096)]; random.shuffle(m)
    ids(A, [OTHER], m); opn(p, os.O_RDONLY)
ok('4096 SIDs without: reads', child(big2) == 0)

# Text form.
f = new('bad')
for w in ('S', 'S-', 'S-1', 'S-1-', 'S-1-5', 'S-1-5-', 'S-1-05-1', 'S-1-5-01', 'S-1-5-1-', 'S-1-5--1',
          'S-2-5-1', 's-1-5-1', 'S-1-5-+1', 'S-1-5-1 ', 'S-1-5-4294967296', 'S-1-281474976710656-1',
          'S-1-5-99999999999999999999999', 'S-1-0x5-1', 'S-1-5' + '-1' * 16, 'S-1-1-0', 'S-1-3-0', 'S-1-3-4',
          '+S-1-5-1', '1+', '1+1', 'x+S-1-5-1', '1+S-1-1-0', '4294967295+S-1-5-1', 'S-1-5-1+1',
          'OWNER@+S-1-5-1', '1+S-1-5-1+S-1-5-1'):
    r = err(os.setxattr, f, X, acl(ace(0, 0, R, w)))
    ok('refused: ' + repr(w), r == errno.EINVAL, r)
for w in ('S-1-5-0', 'S-1-0-0', 'S-1-281474976710655' + '-4294967295' * 15, '0+S-1-5-18', '4294967294+S-1-5-1'):
    v = acl(ace(0, 0, R, w)); os.setxattr(f, X, v)
    ok('taken: ' + w[:40], os.getxattr(f, X) == v, parse(os.getxattr(f, X)))
os.setxattr(f, X, acl(*[ace(i & 1, 0, 7, '%d+%s%d' % (i, DOM, i)) for i in range(512)]))
os.chmod(f, 0o640)
ok('512 SIDs, limited', len(parse(os.getxattr(f, X))) >= 512)

# Passed on.
d = T + '/sd'
os.mkdir(d); os.chown(d, O, G)
os.setxattr(d, X, acl(ace(D, FI | DI, R, SATO), ace(L, FI | DI, R | XX, '7+' + DEV),
    ace(0, FI | DI, 0x1601ff, 'OWNER@'), ace(0, FI | DI | GRP, 0x1200a1, 'GROUP@'), ace(0, FI | DI, 0x1200a1, 'EVERYONE@')))
os.close(os.open(d + '/f', os.O_CREAT | os.O_WRONLY, 0o666)); os.mkdir(d + '/s')
os.close(os.open(d + '/s/f', os.O_CREAT | os.O_WRONLY, 0o666))
for q in d + '/f', d + '/s/f':
    ok('inherited: ' + q, can(q, A, [OTHER], [SATO]) == E13 and can(q, A, [OTHER], [HANA]) == 0, parse(os.getxattr(q, X)))
    ok('inherited: names', [a[3] for a in parse(os.getxattr(q, X))][:2] == [SATO, '7+' + DEV])

# Broken values at random.
random.seed(2)
base, n = os.getxattr(d, X), 0
for i in range(20000):
    b = bytearray(base)
    for _ in range(random.randint(1, 3)):
        b[random.randrange(len(b))] = random.choice((0, 1, 45, 43, 48, 57, 83, random.randrange(256)))
    if err(os.setxattr, d, X, bytes(b)) == 0:
        n += 1
        if i % 2:
            os.chmod(d, random.randrange(512))
        parse(os.getxattr(d, X))
ok('random values (%d taken)' % n, n > 0)

# Who gets in, computed here and by the kernel.
def model(aces, sid, full, uid, gids, want):
    left = want
    for t, w, group, m in aces:
        i, _, s = w.partition('+') if '+' in w else ('', '', w) if w[0] == 'S' else (w, '', '')
        if w == 'EVERYONE@':
            hit = True
        elif w == 'OWNER@':
            hit = uid == O
        elif w == 'GROUP@':
            hit = G in gids
        elif s and sid is not None and s in sid:
            hit = True
        elif s and sid is not None and full:
            hit = False
        elif i:
            hit = int(i) in gids if group else int(i) == uid
        else:
            hit = t == D
        if hit and m & left:
            if t == D:
                return False
            left &= ~m
    return not left
bad = 0
for i in range(1500):
    a = []
    for _ in range(random.randint(1, 6)):
        s = random.choice((SATO, HANA, SALES, DEV)); grp = s in (SALES, DEV)
        n = str(random.choice((3200, 3300, G) if grp else (A, B, O)))
        a.append((random.randint(0, 1), random.choice((s, n, n + '+' + s, 'OWNER@', 'GROUP@')), grp, random.choice((1, 6, 7))))
    a.append((0, 'EVERYONE@', 0, random.choice((1, 7))))
    p = new('m', *[ace(t, GRP if g or w == 'GROUP@' else 0, m, w) for t, w, g, m in a])
    lim = i % 3 == 0
    uid, gids = random.choice((A, B, O, 7777)), [random.choice((3200, 3300, G))]
    sid = random.choice((None, random.sample((SATO, HANA, SALES, DEV, AUTH), random.randint(1, 4))))
    full = random.randint(0, 1)
    want, fl = random.choice(((1, os.O_RDONLY), (6, os.O_WRONLY), (7, os.O_RDWR)))
    before = can(p, uid, gids, sid, full, fl)
    exp = 0 if model(a, sid, full, uid, gids, want) else E13
    if before != exp:
        bad += 1; print('mismatch', a, sid, full, uid, gids, want, before, exp)
    if lim and uid != O:
        os.chmod(p, 0o666)
        if any(w.startswith(('S', '2', '3')) for t, w, g, m in a if t == D):
            named = [x for x in a if x[1][0] in 'S23' and not (x[2] and x[1] == str(G)) and x[1] != str(O)]
            exp = 0 if model(named + [(0, 'EVERYONE@', 0, 7)], sid, full, uid, gids, want) else E13
            after = can(p, uid, gids, sid, full, fl)
            if after != exp:
                bad += 1; print('mismatch after chmod', a, sid, full, uid, gids, want, after, exp)
ok('1500 random ACLs as computed', not bad, bad)
os.system('rm -rf %s/*' % T)
