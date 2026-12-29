# tmpfsacl.py DIR [NFSDIR]: NFSv4 ACLs on DIR; with NFSDIR, the same tmpfs over
# NFS shows and sets the same ACLs.
import errno, os, random, stat, struct, sys, time
X = 'system.nfs4_acl'
O, G, A, D, S = 2101, 3100, 2106, 2108, 3200
R, W, XX, DC, WACL = 1, 6, 0x20, 0x40, 0x40000
FI, DI, NP, IO, GRP = 1, 2, 4, 8, 0x40
T = sys.argv[1]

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
def ok(d, v, more=''):
    print('PASS:' if v else 'FAIL:', d, '' if v else more, flush=True)
def err(fn, *a):
    try:
        fn(*a)
        return 0
    except OSError as e:
        return e.errno
def as_(uid, gid, fn, *a):
    os.setgroups([gid]); os.setegid(gid); os.seteuid(uid)
    try:
        return err(fn, *a)
    finally:
        os.seteuid(0); os.setegid(0); os.setgroups([])
def opn(p, fl):
    os.close(os.open(p, fl))
def new(name, mode=0o600, d=T):
    p = d + '/' + name
    if os.path.lexists(p):
        os.unlink(p)
    os.close(os.open(p, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600))
    os.chown(p, O, G); os.chmod(p, mode)
    return p
def mode(p):
    return stat.S_IMODE(os.stat(p).st_mode)
E13 = errno.EACCES

if len(sys.argv) > 2:
    N = sys.argv[2]
    p = new('over'); q = N + '/over'
    v = acl(ace(1, 0, W, str(D)), ace(0, 0, R | W, str(A)), ace(0, GRP, R, str(S)), *BASE)
    os.setxattr(q, X, v)
    # RFC 8881 6.2.1.5: nfsd drops the group flag from GROUP@.
    v = v.replace(BASE[1], ace(0, 0, 0x120081, 'GROUP@'))
    ok('set over NFS, shown locally', os.getxattr(p, X) == v, parse(os.getxattr(p, X)))
    ok('shown over NFS', os.getxattr(q, X) == v, parse(os.getxattr(q, X)))
    ok('mode over NFS', mode(q) == 0o644, oct(mode(q)))
    ok('named user writes over NFS', as_(A, 3300, opn, q, os.O_WRONLY) == 0)
    ok('denied user does not', as_(D, 3300, opn, q, os.O_WRONLY) == E13)
    os.chmod(q, 0o640)
    ok('chmod over NFS limits', as_(A, 3300, opn, q, os.O_WRONLY) == E13)
    ok('and leaves read', as_(A, 3300, opn, q, os.O_RDONLY) == 0)
    ok('same limited ACL on both', os.getxattr(q, X) == os.getxattr(p, X))
    os.chmod(q, 0o664)
    ok('wider chmod gives it back', as_(A, 3300, opn, q, os.O_WRONLY) == 0)
    for s in 'tool', 'over':
        os.unlink(T + '/' + s)
    sys.exit(0)

os.umask(0o22)
# Setting an ACL, and who may.
p = new('f')
ok('no ACL is not listed', X not in os.listxattr(p))
ok('it is shown as the mode', [a[3] for a in parse(os.getxattr(p, X)) if a[0] == 0] ==
   ['OWNER@', 'GROUP@', 'EVERYONE@'], parse(os.getxattr(p, X)))
v = acl(ace(0, 0, R | W | WACL, str(A)), *BASE)
os.setxattr(p, X, v)
ok('ACL as it was set', os.getxattr(p, X) == v)
ok('listed', X in os.listxattr(p))
ok('mode from the ACL', mode(p) == 0o644, oct(mode(p)))
ok('WRITE_ACL lets A set it', as_(A, 3300, os.setxattr, p, X, v) == 0)
ok('others may not', as_(D, 3300, os.setxattr, p, X, v) == errno.EPERM)
ok('the owner may', as_(O, G, os.setxattr, p, X, v) == 0)
os.chmod(p, 0o600)
ok('a limited ACL lets A set nothing', as_(A, 3300, os.setxattr, p, X, v) == errno.EPERM)
os.removexattr(p, X)
ok('removed: mode stays', mode(p) == 0o600 and X not in os.listxattr(p))
ok('removed: A has nothing', as_(A, 3300, opn, p, os.O_RDONLY) == E13)

# The owner is held to the ACL as well.
os.setxattr(p, X, acl(ace(1, 0, W, 'OWNER@'), *BASE))
ok('the ACL denies the owner', as_(O, G, opn, p, os.O_WRONLY) == E13 and mode(p) == 0o444, oct(mode(p)))

# Losing set-user-ID on a write is no chmod.
p = new('suid', 0o4700)
v = acl(ace(0, 0, R | W, str(A)), *BASE)
os.setxattr(p, X, v)
def write(p):
    fd = os.open(p, os.O_WRONLY); os.write(fd, b'x'); os.close(fd)
ok('set-user-ID stays with a new ACL', mode(p) & 0o4000)
ok('A writes', as_(A, 3300, write, p) == 0)
ok('set-user-ID is gone', not mode(p) & 0o4000)
ok('A can still write', as_(A, 3300, write, p) == 0 and os.getxattr(p, X) == v)
os.chmod(p, mode(p))
ok('chmod to the same mode limits', as_(A, 3300, write, p) == E13)
os.chown(p, A, G)
ok('chown: A is the owner', as_(A, 3300, write, p) == 0)
os.chown(p, O, G)
ok('and not any more', as_(A, 3300, write, p) == E13)

# Directories.
d = T + '/d'
os.mkdir(d); os.chown(d, O, G)
v = acl(ace(0, FI | DI, R | W | XX, str(A)), ace(0, FI | DI | NP, R, str(S)),
        ace(1, 0, DC, str(D)), ace(0, 0, R | W | XX, str(D)),
        ace(0, FI | DI, 0x1601ff, 'OWNER@'), ace(0, FI | DI | GRP, 0x1200a1, 'GROUP@'),
        ace(0, FI | DI, 0x1200a1, 'EVERYONE@'))
os.setxattr(d, X, v)
ok('directory as set', os.getxattr(d, X) == v and mode(d) == 0o755, oct(mode(d)))
os.close(os.open(d + '/f', os.O_CREAT | os.O_WRONLY, 0o666))
ok('inherited: A writes despite the umask', as_(A, 3300, opn, d + '/f', os.O_WRONLY) == 0, parse(os.getxattr(d + '/f', X)))
ok('inherited: no inherit flags on a file', not any(a[1] & 0xf for a in parse(os.getxattr(d + '/f', X))))
ok('inherited: mode', mode(d + '/f') == 0o644, oct(mode(d + '/f')))
os.close(os.open(d + '/g', os.O_CREAT | os.O_WRONLY, 0o600))
ok('created 0600: only the owner', mode(d + '/g') == 0o600 and as_(A, 3300, opn, d + '/g', os.O_RDONLY) == E13)
fd = os.open(d, os.O_TMPFILE | os.O_RDWR, 0o666)
ok('O_TMPFILE inherits', X in os.listxattr(fd)); os.close(fd)
os.mkdir(d + '/s', 0o700); os.mkdir(d + '/s/s', 0o777)
a = parse(os.getxattr(d + '/s/s', X))
ok('two levels down, past a 0700', any(x[3] == str(A) and not x[1] & IO and x[2] & 7 == 7 for x in a), a)
ok('no propagate', not any(x[3] == str(S) for x in a), a)
os.symlink('f', d + '/l')
ok('no ACL on a symlink', err(lambda: os.setxattr(d + '/l', X, v, follow_symlinks=False)) == errno.EOPNOTSUPP)
ok('DELETE_CHILD denied: no unlink', as_(D, 3300, os.unlink, d + '/f') == E13)
ok('A may unlink', as_(A, 3300, os.unlink, d + '/g') == 0)
os.mkdir(T + '/e', 0o777)
ok('nothing to inherit: umask', mode(T + '/e') == 0o755)

# What must not get in.
f = new('bad')
one = lambda *a: acl(ace(*a))
def raw(n, *w, s=b''):
    return struct.pack('>I', n) + struct.pack('>%dI' % len(w), *w) + s
for what, b, e in (
    ('empty value', b'', errno.EINVAL), ('three bytes', b'\0\0\0', errno.EINVAL),
    ('count without ACEs', raw(1), errno.EINVAL),
    ('513 ACEs', acl(*[ace(0, 0, 1, '1')] * 513), errno.EFBIG),
    ('4G ACEs', raw(0xffffffff), errno.EFBIG),
    ('length wraps', raw(1, 0, 0, 1, 0xffffffff, s=b'1234'), errno.EINVAL),
    ('length too long', raw(1, 0, 0, 1, 8, s=b'1234'), errno.EINVAL),
    ('trailing bytes', one(0, 0, 1, '1') + b'\0\0\0\0', errno.EINVAL),
    ('empty who', raw(1, 0, 0, 1, 0), errno.EINVAL),
    ('a name', one(0, 0, 1, 'root@x'), errno.EINVAL),
    ('a sign', one(0, 0, 1, '+1'), errno.EINVAL),
    ('id 2^32-1', one(0, 0, 1, '4294967295'), errno.EINVAL),
    ('id 2^32', one(0, 0, 1, '4294967296'), errno.EINVAL),
    ('audit', one(2, 0, 1, '1'), errno.EINVAL), ('flag', one(0, 0x100, 1, '1'), errno.EINVAL),
    ('mask', one(0, 0, 0x80000000, '1'), errno.EINVAL),
    ('inheritance on a file', one(0, FI, 1, '1'), errno.EINVAL)):
    r = err(os.setxattr, f, X, b)
    ok('refused: ' + what, r == e, errno.errorcode.get(r, r))
ok('nothing of it was kept', X not in os.listxattr(f))
os.setxattr(f, X, acl(*[ace(0, 0, 7, str(i + 5000)) for i in range(512)]))
os.chmod(f, 0o777)
ok('512 ACEs, limited', len(parse(os.getxattr(f, X))) >= 512)

# Broken values at random: each is refused, or comes back as a whole ACL.
random.seed(1)
base, n = v, 0
for i in range(20000):
    b = bytearray(base)
    for _ in range(random.randint(1, 4)):
        b[random.randrange(len(b))] = random.choice((0, 1, 4, 0xff, random.randrange(256)))
    b = bytes(b[:random.randrange(len(b) + 1)]) if random.random() < .3 else bytes(b)
    if err(os.setxattr, d, X, b) == 0:
        n += 1
        if i % 2:
            os.chmod(d, random.randrange(512))
        parse(os.getxattr(d, X))
ok('random values (%d taken)' % n, n > 0)

# Look while it changes.
os.setxattr(f, X, acl(ace(0, 0, R, str(A)), *BASE))
end = time.time() + 5
kids = []
for k in range(3):
    pid = os.fork()
    if pid == 0:
        if k:
            os.setgroups([]); os.setegid(3300); os.seteuid(A)
        while time.time() < end:
            if k:
                err(opn, f, os.O_RDONLY); err(os.getxattr, f, X)
            else:
                os.chmod(f, 0o604); os.chown(f, A, G); os.chown(f, O, G)
                os.setxattr(f, X, acl(ace(0, 0, R, str(A)), *BASE)); os.removexattr(f, X)
        os._exit(0)
    kids.append(pid)
ok('access while it changes', all(os.waitpid(k, 0)[1] == 0 for k in kids))
