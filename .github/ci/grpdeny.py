# grpdeny.py DIR: a DENY for one group in front of an ALLOW for another, in all
# modes.  Only those in the denied group are to lose anything.
# grpdeny.py DIR control: the DENY names a group nobody is in; has to fail.
import os, struct, sys
X = 'system.nfs4_acl'
O, G, U, DG, AG, OTHER = 2101, 3100, 2106, 3200, 3400, 3300
GRP = 0x40
MASK = [(1 if m & 4 else 0) | (6 if m & 2 else 0) | (0x20 if m & 1 else 0) for m in range(8)]
WHO = {'other': [OTHER], 'denied': [DG], 'allowed': [AG], 'allowed and denied': [AG, DG],
       'denied and allowed': [DG, AG], 'owning group': [G], 'owning group and denied': [G, DG]}

def ace(t, fl, m, who):
    w = who.encode()
    return struct.pack('>4I', t, fl, m, len(w)) + w + b'\0' * (-len(w) % 4)

def access(p, gids):
    os.setgroups(gids); os.setegid(gids[0]); os.seteuid(U)
    r = 0
    for bit, fl in (4, os.O_RDONLY), (2, os.O_WRONLY):
        try:
            os.close(os.open(p, fl)); r |= bit
        except PermissionError:
            pass
    if os.access(p, os.X_OK, effective_ids=True):
        r |= 1
    os.seteuid(0); os.setegid(0); os.setgroups([])
    return r

def expect(who, m, a, d):
    g, e = m >> 3 & 7, m & 7
    r = g if who.startswith('owning') else a & g | e if 'allowed' in who else e
    return r & ~d if 'denied' in who else r

named = '9999' if len(sys.argv) > 2 else str(DG)
p = sys.argv[1] + '/grpdeny'
os.close(os.open(p, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600))
os.chown(p, O, G)
n = more = less = badmode = badset = 0
for a in range(1, 8):
    for d in range(1, 8):
        v = struct.pack('>I', 5) + ace(1, GRP, MASK[d], named) + ace(0, GRP, MASK[a], str(AG)) + \
            ace(0, 0, 0x16019f, 'OWNER@') + ace(0, GRP, 0x120081, 'GROUP@') + ace(0, 0, 0x120081, 'EVERYONE@')
        for m in range(512):
            os.setxattr(p, X, v)
            if m == 0:
                # As it was set, nothing limits the ALLOW.
                badset += os.getxattr(p, X) != v
                for w in WHO:
                    r = 4 | (a if 'allowed' in w else 0)
                    badset += access(p, WHO[w]) != (r & ~d if 'denied' in w else r)
            os.chmod(p, m)
            badmode += os.stat(p).st_mode & 0o777 != m
            for w in WHO:
                r, x = access(p, WHO[w]), expect(w, m, a, d)
                n += 1
                if r != x:
                    if more + less < 8:
                        print('  %03o allow %o deny %o: %s has %o, not %o' % (m, a, d, w, r, x))
                    more += bool(r & ~x); less += bool(x & ~r)
os.unlink(p)
print('%d chmods, %d users: before %d wrong, mode wrong %d, more than wanted %d, less %d' %
      (7 * 7 * 512, n, badset, badmode, more, less))
print('PASS:' if not (badset or badmode or more or less) else 'FAIL:', 'a denied group, all modes', flush=True)
