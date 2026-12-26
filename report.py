"""ksmbd: the examples of the parse_dacl() report on linux-cifs of 2026-12-23."""
import os, subprocess, sys
from samba import credentials, NTSTATUSError
from samba.dcerpc import security
from samba.samba3 import libsmb_samba_internal as libsmb, param

base, dom = sys.argv[1:3]
lp = param.get_context()
lp.load('/etc/samba/smb.conf')
creds = credentials.Credentials()
creds.guess(lp)
creds.set_username('own')
creds.set_password('pw')
creds.set_kerberos_state(credentials.DONT_USE_KERBEROS)
conn = libsmb.Conn('127.0.0.1', 'n', lp, creds)
S = dict(own=dom + '-3000', bob=dom + '-3002', grp='S-1-22-2-4000', all='S-1-1-0')
U = dict(own=(3000, 4000), gm=(3001, 4000), bob=(3002, 4001), dave=(3003, 4002))
R, W, X, FULL = 0x120089, 0x120116, 0x1200a0, 0x1f01ff
RD, WD, AD, REA, WEA, RA, WA, DEL = 1, 2, 4, 8, 0x10, 0x80, 0x100, 0x10000
A, D, CA, CD, IO = 0, 1, 9, 10, 0x0b
# name, mode, whether the owner and the group are set too, ACEs, what others may do
T = [
    ('1a', 0o700, 0, [(A, 'all', R, IO)], dict(gm='', bob='', dave='')),
    ('1b', 0o770, 1, [(A, 'grp', R, IO)], dict(gm='', bob='', dave='')),
    ('2a', 0o700, 0, [(D, 'all', DEL)], dict(gm='', bob='', dave='')),
    ('2b', 0o700, 0, [(D, 'all', DEL), (A, 'all', R)], dict(gm='r', bob='r', dave='r')),
    ('2c', 0o700, 0, [(D, 'all', RD)], dict(gm='', bob='', dave='')),
    ('2d', 0o770, 1, [(D, 'all', W), (A, 'grp', FULL)], dict(gm='r', bob='', dave='')),
    ('3a', 0o700, 0, [(CD, 'all', R)], dict(gm='', bob='', dave='')),
    ('3b', 0o700, 0, [(CA, 'all', R)], dict(gm='', bob='', dave='')),
    ('4a', 0o770, 0, [(D, 'bob', RD)], dict(bob='')),
    ('4b', 0o770, 0, [(CD, 'bob', RD)], dict(bob='')),
    ('4c', 0o770, 0, [(A, 'bob', WD)], dict(bob='w')),
    ('4d', 0o770, 0, [(D, 'all', WD), (A, 'bob', FULL)], dict(bob='r')),
    ('4e', 0o770, 0, [(A, 'all', R), (D, 'bob', RD)], dict(gm='r', bob='r', dave='r')),
    ('4f', 0o770, 0, [(D, 'bob', WD), (A, 'bob', FULL)], dict(bob='r')),
    ('5a', 0o700, 0, [(A, 'all', RA)], dict(gm='', bob='', dave='')),
    ('5b', 0o700, 0, [(A, 'all', WA)], dict(gm='', bob='', dave='')),
    ('5c', 0o700, 0, [(A, 'all', WEA)], dict(gm='', bob='', dave='')),
    ('5d', 0o700, 0, [(A, 'all', AD)], dict(gm='', bob='', dave='')),
    ('6a', 0o700, 1, [(D, 'own', W)], dict(own='')),
    ('6b', 0o777, 0, [(A, 'all', R)], dict(gm='r', bob='r', dave='r')),
    ('6c', 0o777, 1, [(A, 'own', FULL), (A, 'grp', R)], dict(gm='r', bob='', dave='')),
    ('6d', 0o777, 0, [], dict(own='', gm='', bob='', dave='')),
    ('7a', 0o700, 0, [(A, 'all', R, IO), (D, 'all', DEL)], dict(gm='', bob='', dave='')),
    ('7b', 0o700, 0, [(A, 'all', R), (A, 'all', WA)], dict(gm='r', bob='r', dave='r')),
    ('7c', 0o700, 0, [(A, 'all', R), (A, 'all', AD)], dict(gm='r', bob='r', dave='r')),
]


def have(path, user):
    uid, gid = U[user]
    return subprocess.run(['setpriv', f'--reuid={uid}', f'--regid={gid}', '--clear-groups', 'sh', '-c',
                           'for c in r w; do test -$c "$0" && printf $c; done; :', path],
                          capture_output=True, text=True).stdout


def mk(name, mode, isdir=False):
    path = f'{base}/m/n/{name}'
    os.mkdir(path) if isdir else open(path, 'w').close()
    os.chown(path, 3000, 4000)
    os.chmod(path, mode)
    return path


def put(name, aces, ids):
    sd = security.descriptor()
    info = security.SECINFO_DACL
    if ids:
        sd.owner_sid, sd.group_sid = security.dom_sid(S['own']), security.dom_sid(S['grp'])
        info |= security.SECINFO_OWNER | security.SECINFO_GROUP
    acl = security.acl()
    acl.revision = 2
    out = []
    for t, who, mask, *flags in aces:
        ace = security.ace()
        ace.type, ace.flags, ace.access_mask = t, flags[0] if flags else 0, mask
        ace.trustee = security.dom_sid(S[who])
        out.append(ace)
    acl.aces = out
    acl.num_aces = len(out)
    sd.dacl = acl
    sd.type |= security.SEC_DESC_DACL_PRESENT
    conn.set_acl(name, sd, info)


n = wide = narrow = err = 0
for name, mode, ids, aces, want in T:
    path = mk('rep' + name, mode)
    try:
        put('rep' + name, aces, ids)
    except (NTSTATUSError, RuntimeError, TypeError) as e:
        err += 1
        print(f'   {name}: {e}')
        continue
    n += 1
    note = ''
    for u, w in want.items():
        h = have(path, u)
        if set(h) - set(w):
            wide += 1
            note += f' {u} {h or "-"} for {w or "-"} WIDER'
        elif h != w:
            narrow += 1
            note += f' {u} {h or "-"} for {w or "-"}'
    acl = subprocess.run(['getfacl', '-cpn', path], capture_output=True, text=True).stdout.split()
    print(f'   {name}: {" ".join(acl)}{note}')
print(f'RESULT report: {n} examples, wider {wide}, narrower {narrow}, failed {err}')
p = mk('repd1', 0o700, True)
put('repd1', [(A, 'own', FULL, 3), (A, 'all', R | WD | X, IO), (A, 'all', R)], 0)
print('   directory of part 1:', oct(os.stat(p).st_mode & 0o777))
p = mk('repd2', 0o700, True)
put('repd2', [(A, 'bob', R, 3)], 0)
h, _ = conn.create_ex('repd2\\f', DesiredAccess=0x1f01ff, ShareAccess=7, CreateDisposition=2)[:2]
conn.close(h)
print('   file in the directory of part 4:', oct(os.stat(p + '/f').st_mode & 0o777), 'owner', have(p + '/f', 'own'))
