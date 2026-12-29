# deny.py TEST DIR: the denials in security.nfs4deny, against the mode and the
# POSIX ACL alone, which are measured, and a model of the list.
import ctypes, errno, os, random, struct, subprocess, sys, time
L, P = 'security.nfs4deny', 'system.posix_acl_access'
O, G, U, DG, AG, OTHER, NU = 2101, 3100, 2106, 3200, 3400, 3300, 2107
OWNER, GROUP, ALL, USER, NGROUP = range(5)
FI, DI, IO = 1, 2, 4
ALLOW, DENY = 0, 1
bad = 0

def check(ok, what):
    global bad
    bad += not ok
    print('PASS:' if ok else 'FAIL:', what, flush=True)

def enc(aces, version=1):
    return struct.pack('<I', version) + b''.join(struct.pack('<4HI', *a) for a in aces)

def dec(v):
    return [struct.unpack_from('<4HI', v, i) for i in range(4, len(v), 12)]

def posix(u, g, named, mask, o):
    e = [(1, u, None)] + [(2, p, i) for t, i, p in named if t == USER] + [(4, g, None)] + \
        [(8, p, i) for t, i, p in named if t == NGROUP] + [(0x10, mask, None), (0x20, o, None)]
    return struct.pack('<I', 2) + b''.join(
        struct.pack('<HHI', t, p, 0xffffffff if i is None else i) for t, p, i in e)

class As:
    def __init__(self, uid, gids): self.u, self.g = uid, gids
    def __enter__(self):
        os.setgroups(self.g); os.setegid(self.g[0]); os.seteuid(self.u)
    def __exit__(self, *a):
        os.seteuid(0); os.setegid(0); os.setgroups([])

def tries(f):
    try:
        r = f()
        if isinstance(r, int) and not isinstance(r, bool) and r > 2: os.close(r)
        return True
    except PermissionError:
        return False

def access(p, uid, gids):
    "what works, by doing it; bit 8 is read and write at once"
    r = 0
    with As(uid, gids):
        if os.path.isdir(p):
            r |= 4 * tries(lambda: os.close(os.open(p, os.O_RDONLY)))
            r |= 2 * os.access(p, os.W_OK, effective_ids=True)
            x = tries(lambda: os.lstat(p + '/child') and None)
            r |= x
            if x and r & 2:
                r |= 8 * tries(lambda: (os.mkdir(p + '/new'), os.rmdir(p + '/new')) and None)
            return r
        for bit, fl in (4, os.O_RDONLY), (2, os.O_WRONLY), (8, os.O_RDWR):
            r |= bit * tries(lambda: os.close(os.open(p, fl)))
        r |= os.access(p, os.X_OK, effective_ids=True)
    return r

def expect(ref, taken, isdir=False):
    both = 3 if isdir else 6
    r = ref & 7 & ~taken
    return r | (8 if ref & 8 and not taken & both else 0)

def new(p, uid=O, gid=G):
    os.close(os.open(p, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)); os.chown(p, uid, gid)

WHO = {'other': [OTHER], 'denied': [DG], 'allowed': [AG], 'allowed and denied': [AG, DG],
       'denied and allowed': [DG, AG], 'owning group': [G], 'owning group and denied': [G, DG]}

def modes(d):
    "a DENY for a group beside an ALLOW for another, all modes: who loses what"
    p = d + '/modes'; new(p)
    n = wrong = lost = kept = alone = 0
    for a in range(1, 8):
        for x in range(1, 8):
            acl, lst = posix(6, 4, [(NGROUP, AG, a)], 7, 4), enc([(DENY, 0, NGROUP, x, DG)])
            for m in range(512):
                os.setxattr(p, P, acl); os.setxattr(p, L, lst); os.chmod(p, m)
                got = {w: access(p, U, WHO[w]) for w in WHO}
                kept += os.getxattr(p, L) != lst or os.stat(p).st_mode & 0o777 != m
                os.removexattr(p, L)
                for w in WHO:
                    ref = access(p, U, WHO[w]); n += 1
                    alone += 'denied' in w and bool(ref & x)
                    if 'denied' in w: wrong += got[w] != expect(ref, x)
                    else: lost += got[w] != ref
    os.unlink(p)
    print('%d chmods, %d users: denied wrong %d, others changed %d, list or mode changed %d; '
          'without the list %d denied users get in' % (7 * 7 * 512, n, wrong, lost, kept, alone))
    check(not (wrong or lost or kept) and alone, 'a denied group, all modes')

def taken(aces, uid, gids, owner, group):
    r, want = 0, 7
    for t, fl, who, perm, i in aces:
        if fl & IO: continue
        if not (who == ALL or who == OWNER and uid == owner or who == GROUP and group in gids or
                who == USER and uid == i or who == NGROUP and i in gids): continue
        if t == DENY: r |= perm & want
        want &= ~perm
    return r

def order(d):
    "random lists, in order, on files and directories"
    random.seed(5); f, q = d + '/order', d + '/orderd'
    new(f); os.mkdir(q); os.close(os.open(q + '/child', os.O_CREAT, 0o644)); os.chown(q, O, G)
    n = wrong = root = 0
    for k in range(3000):
        isdir = k & 1; p = q if isdir else f
        named = [(USER, NU, random.randrange(8))] + \
                [(NGROUP, g, random.randrange(8)) for g in (DG, AG)]
        os.setxattr(p, P, posix(*(random.choice((7, random.randrange(8))) for _ in 'ug'), named,
                                random.choice((7, random.randrange(8))), random.randrange(8)))
        aces = []
        for _ in range(random.randrange(1, 9)):
            w = random.randrange(5)
            i = random.choice((U, NU, O)) if w == USER else random.choice((G, DG, AG, OTHER)) if w == NGROUP else 0
            aces.append((random.randrange(2), random.choice((0, 0, FI, FI | IO)) if isdir else 0,
                         w, random.randrange(1, 8), i))
        ids = [(u, random.sample([G, DG, AG, OTHER], random.randrange(1, 4))) for u in (O, U, NU)]
        os.removexattr(p, L) if L in os.listxattr(p) else None
        ref = [access(p, *i) for i in ids]
        os.setxattr(p, L, enc(aces))
        for (u, g), r in zip(ids, ref):
            got, want = access(p, u, g), expect(r, taken(aces, u, g, O, G), isdir); n += 1
            if got != want:
                wrong += 1
                if wrong < 6: print('  ', 'dir' if isdir else 'file', aces, u, g, 'ref %o got %o want %o' % (r, got, want))
        root += not tries(lambda: os.close(os.open(p, os.O_RDONLY)))
    print('%d checks, %d wrong, root refused %d' % (n, wrong, root))
    check(not wrong and not root, 'random lists')

def inherited(aces, isdir):
    r = []
    for t, fl, w, m, i in aces:
        if not fl & (FI | DI if isdir else FI): continue
        fl = 0 if not isdir else fl & ~IO if fl & DI else fl | IO
        r.append((t, fl, w, m, i))
    return r

def linkfd(fd, p):
    # os.link() does not ask for AT_SYMLINK_FOLLOW
    c = ctypes.CDLL(None, use_errno=True)
    if c.linkat(-100, b'/proc/self/fd/%d' % fd, -100, p.encode(), 0x400):
        raise OSError(ctypes.get_errno(), p)

def inherit(d):
    random.seed(6); n = wrong = 0
    for k in range(400):
        top = d + '/inh%d' % k; os.mkdir(top)
        aces = [(random.randrange(2), random.choice((0, FI, DI, FI | DI, FI | IO, DI | IO, FI | DI | IO)),
                 NGROUP, random.randrange(1, 8), random.choice((DG, AG))) for _ in range(random.randrange(1, 6))]
        os.setxattr(top, L, enc(aces))
        os.mkdir(top + '/d'); os.close(os.open(top + '/f', os.O_CREAT, 0o644))
        os.mkdir(top + '/d/d'); os.mkfifo(top + '/d/p'); os.symlink('f', top + '/l')
        fd = os.open(top, os.O_TMPFILE | os.O_RDWR, 0o644)
        linkfd(fd, top + '/t'); os.close(fd)
        a = inherited(aces, True)
        for f, want in ('/d', a), ('/f', inherited(aces, False)), ('/t', inherited(aces, False)), \
                ('/d/d', inherited(a, True)), ('/d/p', inherited(a, False)), ('/l', []):
            try: got = dec(os.getxattr(top + f, L, follow_symlinks=False))
            except OSError as e: got = [] if e.errno == errno.ENODATA else e
            n += 1; wrong += got != want
            if got != want and wrong < 6: print('  ', f, aces, got, want)
    print('%d new files, %d wrong' % (n, wrong))
    check(not wrong, 'inheritance')

def valid(v, isdir):
    if len(v) <= 4 or (len(v) - 4) % 12 or len(v) > 4 + 12 * 1024 or v[:4] != b'\1\0\0\0': return False
    for t, fl, w, m, i in dec(v):
        if t > 1 or fl & ~7 or w > 4 or not 0 < m < 8 or fl and not isdir or \
           fl & IO and not fl & 3 or (w < 3 and i) or (w > 2 and i == 0xffffffff): return False
    return True

def fuzz(d):
    random.seed(7); f, q = d + '/fuzz', d + '/fuzzd'; new(f); os.mkdir(q)
    n = wrong = took = 0
    for k in range(20000):
        isdir = k & 1; p = q if isdir else f
        v = bytearray(enc([(random.randrange(2), random.choice((0, 3, 1)) if isdir else 0, NGROUP, 7, DG)
                           for _ in range(random.randrange(4))]))
        for _ in range(random.randrange(3)):
            c = random.randrange(3)
            if c == 0 and v: v[random.randrange(len(v))] = random.choice((0, 1, 2, 5, 8, 255))
            elif c == 1: v = v[:random.randrange(len(v) + 1)]
            else: v += bytes(random.randrange(256) for _ in range(random.randrange(14)))
        v = bytes(v)
        try: os.setxattr(p, L, v); ok = True
        except OSError as e:
            ok = False
            if e.errno != errno.EINVAL: wrong += 1; print('  ', v, e)
        n += 1; took += ok; wrong += ok != valid(v, isdir)
    for nr, want in (300, True), (1024, None), (1025, False):
        try: os.setxattr(f, L, enc([(DENY, 0, NGROUP, 7, DG)] * nr)); ok = True
        except OSError as e: ok = False; print('   %d entries: %s' % (nr, e.strerror))
        wrong += want is not None and ok != want
    print('%d values, %d taken, %d wrong' % (n, took, wrong))
    check(not wrong and took, 'malformed values')

def owner(d):
    p = d + '/own'; new(p); os.chmod(p, 0o666); v = enc([(DENY, 0, NGROUP, 7, DG)])
    with As(U, [OTHER]): check(not tries(lambda: os.setxattr(p, L, v)), 'someone else cannot set it')
    with As(O, [G]): check(tries(lambda: os.setxattr(p, L, v)), 'the owner sets it')
    with As(U, [DG]): check(not tries(lambda: os.removexattr(p, L)), 'someone else cannot remove it')
    with As(O, [G]): check(tries(lambda: os.removexattr(p, L)), 'the owner removes it')
    os.setxattr(p, L, v); os.chmod(p, 0o755)
    open(p, 'w').write('#!/bin/sh\nexit 0\n')
    def run(gid): return subprocess.run([p], user=U, group=gid, extra_groups=[], stderr=subprocess.DEVNULL).returncode
    try: r = run(DG)
    except PermissionError: r = 'refused'
    check(r == 'refused' and run(OTHER) == 0, 'execve')
    os.link(p, d + '/own2'); os.rename(p, d + '/own3')
    check(access(d + '/own2', U, [DG]) == 0 and access(d + '/own3', U, [DG]) == 0, 'link and rename')

def race(d):
    "readers, while the list changes and inodes go away"
    p, q = d + '/race', d + '/raced'; new(p); os.chmod(p, 0o666); os.mkdir(q); os.chmod(q, 0o777)
    v = [enc([(DENY, 0, NGROUP, 4, DG)]), enc([(ALLOW, 0, NGROUP, 2, DG)] * 40 + [(DENY, 0, ALL, 4, 0)])]
    dv = [enc([(DENY, FI | DI, NGROUP, 4, DG)] * i) for i in (1, 60)]
    os.setxattr(p, L, v[0]); os.setxattr(q, L, dv[0]); end = time.time() + 40; kids = []
    def kid(f):
        if os.fork() == 0:
            r = 1
            try: r = f()
            except BaseException as e: print('  ', f.__name__, repr(e), flush=True)
            os._exit(r)
        kids.append(1)
    def reader():
        os.setgroups([DG]); os.setgid(DG); os.setuid(U); n = 0
        while time.time() < end:
            try: os.close(os.open(p, os.O_RDONLY)); return 2
            except PermissionError: n += 1
        return 0 if n else 3
    def flipper():
        i = 0
        while time.time() < end: i ^= 1; os.setxattr(p, L, v[i]); os.setxattr(q, L, dv[i])
        return 0
    def maker():
        while time.time() < end:
            try: fd = os.open(q, os.O_TMPFILE | os.O_RDWR, 0o666)
            except BlockingIOError: continue
            if len(dec(os.getxattr('/proc/self/fd/%d' % fd, L))) not in (1, 60): return 4
            os.close(fd)
        return 0
    def dropper():
        while time.time() < end: open('/proc/sys/vm/drop_caches', 'w').write('2'); time.sleep(.05)
        return 0
    for f in (reader,) * 4 + (flipper, flipper, maker, maker, dropper): kid(f)
    r = [os.waitstatus_to_exitcode(os.wait()[1]) for _ in kids]
    check(not any(r), 'a denied reader never gets in while the list changes %s' % r)
    end = time.time() + 20; kids = []
    def noisy():
        os.setgroups([DG]); os.setgid(DG); os.setuid(U)
        while time.time() < end: tries(lambda: os.close(os.open(p, os.O_RDONLY)))
        return 0
    for f in (noisy, noisy, noisy, dropper): kid(f)
    n = stale = 0
    while time.time() < end:
        os.setxattr(p, L, v[0]); stale += bool(access(p, U, [DG]) & 4)
        os.removexattr(p, L); stale += not access(p, U, [DG]) & 4; n += 2
    r = [os.waitstatus_to_exitcode(os.wait()[1]) for _ in kids]
    print('%d changes, %d stale' % (n, stale))
    check(not stale and not any(r), 'a change is seen at once')

KEEP = [('k%d%d' % (a, x), a, x) for a in range(1, 8) for x in range(1, 8)]
def put(d):
    for n, a, x in KEEP:
        new(d + '/' + n); os.setxattr(d + '/' + n, P, posix(6, 4, [(NGROUP, AG, a)], 7, 4))
        os.setxattr(d + '/' + n, L, enc([(DENY, 0, NGROUP, x, DG)]))
    print('PASS: files for the next boot')

def kept(d, enforced=True):
    wrong = into = 0
    for n, a, x in KEEP:
        p = d + '/' + n
        ref = a & 7 | (8 if a & 6 == 6 else 0)
        got = access(p, U, [AG, DG]); into += bool(got & x & ref)
        wrong += got != (expect(ref, x) if enforced else ref) or access(p, U, [AG]) != ref
    print('%d files, %d wrong, denied users get in %d' % (len(KEEP), wrong, into))
    check(not wrong and enforced == (not into), 'after a boot ' + ('with' if enforced else 'WITHOUT') + ' the module')

BROKEN = [b'x', b'\1\0\0\0', enc([(DENY, 0, NGROUP, 7, DG)], 2), enc([(9, 0, NGROUP, 7, DG)]),
          enc([(DENY, 0, NGROUP, 7, DG)])[:-1], enc([(DENY, 0, NGROUP, 7, DG)] * 1025)]
def plant(d):
    n = 0
    for i, v in enumerate(BROKEN):
        new(d + '/b%d' % i); os.chmod(d + '/b%d' % i, 0o666)
        try: os.setxattr(d + '/b%d' % i, L, v); n += 1
        except OSError as e: print('   value %d: %s' % (i, e.strerror)); os.unlink(d + '/b%d' % i)
    check(n >= 5, '%d broken values planted' % n)

def broken(d):
    wrong = n = 0
    for i in range(len(BROKEN)):
        p = d + '/b%d' % i
        if not os.path.exists(p): continue
        n += 1; wrong += access(p, U, [OTHER]) != 0 or not tries(lambda: os.close(os.open(p, os.O_RDWR)))
        os.removexattr(p, L); wrong += access(p, U, [OTHER]) & 6 != 6
    check(n >= 5 and not wrong, '%d broken values let nobody in but root' % n)

def idmapped(d):
    "DIR is mounted with 0-9999 of the filesystem as 10000-19999"
    p = d + '/k77'
    check(access(p, U + 10000, [AG + 10000]) & 7 == 7 and access(p, U + 10000, [AG + 10000, DG + 10000]) == 0,
          'an idmapped mount')
    try: os.setxattr(p, L, enc([(DENY, 0, NGROUP, 7, DG)])); e = 0
    except OSError as x: e = x.errno
    check(e == errno.EOPNOTSUPP, 'no list is set through it')

def nfs(d):
    wrong = 0
    for n, a, x in KEEP:
        ref = a | (8 if a & 6 == 6 else 0)
        wrong += access(d + '/' + n, U, [AG]) & 6 != ref & 6 or \
            access(d + '/' + n, U, [AG, DG]) & 6 != expect(ref, x) & 6
    check(not wrong, 'over NFS, %d files, %d wrong' % (len(KEEP), wrong))

if sys.argv[1] == 'off': kept(sys.argv[2], False)
else: globals()[sys.argv[1]](sys.argv[2])
sys.exit(bool(bad))
