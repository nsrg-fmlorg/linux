"""ksmbd: set DACLs, compare what each user can do with what the DACL says."""
import os, random, subprocess, sys
B, D, share, n = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
# name: sid, the users that it is
P = {'own': (D + '-3000', {'own'}), 'gm': (D + '-3001', {'gm'}),
     'bob': (D + '-3002', {'bob'}), 'all': ('S-1-1-0', {'own', 'gm', 'bob'}),
     'smbg': ('S-1-22-2-4000', {'own', 'gm'}), 'othg': ('S-1-22-2-4001', {'bob'})}
U = {'own': (3000, 4000), 'gm': (3001, 4000), 'bob': (3002, 4001)}
M = {'r': 0x120089, 'w': 0x120116, 'x': 0x1200a0}
NEED = {'r': 0x1, 'w': 0x6, 'x': 0x20}
random.seed(7)

def want(aces, u):
    allow = deny = 0
    for kind, who, mask in aces:
        if u in P[who][1]:
            if kind == 0: allow |= mask & ~deny
            else: deny |= mask & ~allow
    return {c for c in 'rwx' if allow & NEED[c] == NEED[c]}

def have(path, u):
    uid, gid = U[u]
    out = subprocess.run(['setpriv', f'--reuid={uid}', f'--regid={gid}', '--init-groups', 'sh', '-c',
        'for c in r w x; do test -$c "$0" && printf $c; done; :', path], capture_output=True, text=True).stdout
    return set(out)

def cacls(*a):
    r = subprocess.run(['smbcacls', f'//127.0.0.1/{share}', *a, '-m', 'SMB3', '-U', 'own%pw'], capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr

wide = narrow = floor = refused = back = 0
for i in range(n):
    f = f'{B}/m/{share}/r{i}'
    open(f, 'w').close(); os.chown(f, 3000, 4000); os.chmod(f, 0o600)
    aces = []
    for who in random.sample(sorted(P), random.randint(1, 4)):
        aces.append((random.random() < .4 and 1 or 0, who, sum({M[c] for c in random.sample('rwx', random.randint(1, 3))}) and
            __import__('functools').reduce(lambda a, b: a | b, [M[c] for c in random.sample('rwx', random.randint(1, 3))])))
    aces.sort(key=lambda a: -a[0])      # the order that smbcacls writes
    rc, out = cacls(f'r{i}', '--set', ','.join(f'ACL:{P[w][0]}:{k}/0/{m:#010x}' for k, w, m in aces))
    if rc:
        refused += 1; print('refused', aces, out.strip()); continue
    for u in U:
        w, h = want(aces, u), have(f, u)
        if u == 'own' and (h - w == {'r'} or (h - w and not any(x in ('own', 'all') for _, x, _ in aces))):
            floor += 1; h &= w      # the owner's own bits, or the least that it has
        if h - w: wide += 1
        if w - h: narrow += 1
        if h != w: print(i, u, 'want', ''.join(sorted(w)), 'have', ''.join(sorted(h)), [(k, x, hex(m)) for k, x, m in aces],
            subprocess.run(['getfacl', '-cpn', f], capture_output=True, text=True).stdout.split())
    # Setting what is shown must change nothing.
    before = [have(f, u) for u in U]
    rc, out = cacls(f'r{i}', '--numeric')
    acl = [l for l in out.splitlines() if l.startswith('ACL:')]
    rc, o2 = cacls(f'r{i}', '--set', ','.join(acl), '--numeric')
    after = [have(f, u) for u in U]
    if rc or before != after:
        back += 1; print(i, 'set back', rc, before, after, acl, o2.strip()[:200])
print(f'RESULT {share}: {n} DACLs, {refused} refused; users wider {wide}, narrower {narrow}, owner keeps bits {floor}; changed by setting back {back}')
