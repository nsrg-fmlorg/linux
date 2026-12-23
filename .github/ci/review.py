import subprocess, sys, os
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))
from pyn import *
series = sys.argv[1] != 'base'
s = session(b'review')
allow = [nfsace4(0, 0, 7, b'1234')]

def names(n, tag):
    return [nfsace4(0, 0, 7, b'nosuch%s%d@nowhere' % (tag, i)) for i in range(n)]
def asked(tag):
    t = open('/proc/net/rpc/nfs4.nametoid/content').read()
    return sum(('nosuch' + tag) in l for l in t.splitlines())

print('== unknown names: how many lookups one request makes')
for i, p in enumerate((b'ext4', b'p') + ((b'a', b'ap') if series else ())):
    tag = 'x%dx' % i
    r = setattr_(s, [p, b'f'], {ACL: names(60, tag.encode())})
    n = asked(tag)
    print('MEASURE: 60 unknown names, export %s: %s, %d lookups' % (p.decode(), st(r), n))
    ok('lookups of unknown names are limited, export %s' % p.decode(), n == (16 if p in (b'a', b'ap') else 1))
    if p != b'a':
        want('  refused as it should be', r, NFS4ERR_BADOWNER)

def acl(*whos):
    return [nfsace4(0, 0, 7, w) for w in whos]
def whos(e, f, bit):
    v = attrs(getattr_(s, [e, f], [bit])).get(bit)
    return None if v is None else [x.who for x in getattr(v, 'na41_aces', v)]

print('== a who of no length, and a long one')
# The first ACE is long enough for the check that two of them fit the request.
long_ = b'x' * 190 + b'@nowhere'
for e in (b'ext4', b'p') + ((b'a',) if series else ()):
    n = e.decode()
    want('no length, export ' + n, setattr_(s, [e, b'f'], {ACL: acl(b'0000001234', b'')}), NFS4ERR_INVAL)
    want('no length after an unknown name, export ' + n,
         setattr_(s, [e, b'f'], {ACL: acl(b'nosuchp@nowhere', b'')}),
         NFS4ERR_INVAL if e == b'a' else NFS4ERR_BADOWNER)
    r = setattr_(s, [e, b'f'], {ACL: acl(long_)})
    want('198 bytes, export ' + n, r, NFS4_OK if e == b'a' else NFS4ERR_BADOWNER)
if series:
    for e in (b'a', b'srv'):
        ok('  it reads back on %s' % e.decode(), whos(e, b'f', ACL) == [long_])

print('== a special identifier that is not OWNER@, GROUP@ or EVERYONE@')
for e in (b'ext4', b'p'):
    want('SYSTEM@, export ' + e.decode(), setattr_(s, [e, b'f'], {ACL: acl(b'SYSTEM@')}),
         NFS4ERR_BADOWNER)
if series:
    # idmapd knows daemon as 1, and the mount sends ids as numbers.
    S, D, N = b'SYSTEM@', b'daemon@ci.invalid', b'nosucho@nowhere'
    for order, there in (((S, D), [S, b'1']), ((D, S), [b'1', S]),
                         ((S, D, N), [S, b'1', N]), ((D, N, S), [b'1', N, S]),
                         ((N, D), [N, b'1'])):
        for bit, v in ((ACL, acl(*order)), (DACL, nfsacl41(0, acl(*order)))):
            want('%s' % (order,), setattr_(s, [b'a', b'm'], {bit: v}), NFS4_OK)
            g = whos(b'srv', b'm', bit)
            ok('  as sent below: %s' % g, g == there)

print('== mode and acl in one SETATTR')
three = [nfsace4(0, 0, 0x120081, w) for w in (b'OWNER@', b'GROUP@', b'EVERYONE@')]
for e in (b'p',) + ((b'ap',) if series else ()):
    r = setattr_(s, [e, b'm'], {FATTR4_MODE: 0o600, ACL: three})
    want('export ' + e.decode(), r, NFS4_OK)
    m = attrs(getattr_(s, [b'p', b'm'], [FATTR4_MODE])).get(FATTR4_MODE)
    ok('  the mode is the one of the acl: %o' % m, m == 0o444)
if series:
    want('export a', setattr_(s, [b'a', b'm'], {FATTR4_MODE: 0o640, ACL: acl(b'1234')}), NFS4_OK)
    m = attrs(getattr_(s, [b'a', b'm'], [FATTR4_MODE])).get(FATTR4_MODE)
    ok('  both are set: %o' % m, m == 0o640 and whos(b'a', b'm', ACL) == [b'1234'])

print('== dacl and sacl from an NFSv4.0 client')
c0 = nfs4client.NFS4Client('127.0.0.1', 2049, minorversion=0)
c0.set_cred(AuthSys().init_cred(uid=0, gid=0, name=b'ci'))
audit = [nfsace4(2, 0x10, 7, b'1235')]
for e in (b'p',) + ((b'a',) if series else ()):
    for bit, v in ((DACL, nfsacl41(0, acl(b'1234'))), (SACL, nfsacl41(0, audit))):
        n = '%d, export %s' % (bit, e.decode())
        want('SETATTR of ' + n, c0.compound(path([e, b'f']) + [
            op.setattr(stateid4(0, b'\0' * 12), {bit: v})]), NFS4ERR_ATTRNOTSUPP)
        want('VERIFY of ' + n, c0.compound(path([e, b'f']) + [op.verify({bit: v})]),
             NFS4ERR_ATTRNOTSUPP)
        r = c0.compound(path([e, b'f']) + [op.getattr(nfs4lib.list2bitmap([bit, FATTR4_MODE]))])
        ok('GETATTR leaves it out: ' + n, r.status == 0 and bit not in attrs(r))

if series:
    print('== exports that are read-only, or squash everybody')
    before = whos(b'p', b'f', ACL)
    want('acl on a read-only export', setattr_(s, [b'ro', b'f'], {ACL: acl(b'1234')}), NFS4ERR_ROFS)
    ok('  nothing changed', whos(b'p', b'f', ACL) == before)
    want("all_squash to 1, root's file", setattr_(s, [b'as', b'f'], {ACL: acl(b'1234')}), NFS4ERR_PERM)
    ok('  nothing changed', whos(b'p', b'f', ACL) == before)
    want("all_squash to 1, 1's file", setattr_(s, [b'as', b'o'], {ACL: acl(b'1234')}), NFS4_OK)

    print('== a broken ACL from the server below')
    def bad(n):
        with open('/sys/module/nfsd/parameters/ci_bad_acl', 'w') as f:
            f.write(str(n))
    for n, d in enumerate(('a who longer than the rest', 'a who one word too long',
                           'a who whose rounded length wraps', 'a who of no length',
                           '1000 ACEs announced', '2^32 - 1 ACEs announced',
                           'the last ACE cut short', 'a word too many', 'nothing at all')):
        bad(n + 1)
        for bit in (ACL, DACL):
            want('%s, %s' % (d, 'acl' if bit == ACL else 'dacl'),
                 getattr_(s, [b'a', b'f'], [bit]), NFS4ERR_IO)
    bad(10)
    g = whos(b'a', b'f', ACL)
    ok('a number above 32 bits is no uid: %s' % g, g == [b'4294967296'])
    bad(0)
    want('and a good one', getattr_(s, [b'a', b'f'], [ACL, DACL]), NFS4_OK)

    print('== the names after an unknown one')
    mix = [nfsace4(0, 0, 7, w) for w in (b'1234', b'nosuchm@nowhere', b'1235', b'nosuchn@nowhere')]
    mix.append(nfsace4(0, 0x40, 7, b'1236'))
    want('set', setattr_(s, [b'a', b'f'], {DACL: nfsacl41(0, mix)}), NFS4_OK)
    for e in (b'a', b'srv'):
        g = attrs(getattr_(s, [e, b'f'], [DACL]))
        ok('all of them kept, read on %s' % e.decode(), bool(g) and
           [(x.flag, x.who) for x in g[DACL].na41_aces] == [(x.flag, x.who) for x in mix])

    print('== INHERITED in the acl attribute')
    inh = [nfsace4(0, 0x80, 7, b'1234')]
    r = setattr_(s, [b'srv', b'i'], {DACL: nfsacl41(1, inh)})
    want('dacl with INHERITED', r, NFS4_OK)
    g = attrs(getattr_(s, [b'srv', b'i'], [ACL, DACL]))
    ok('INHERITED kept in the dacl', g[DACL].na41_aces[0].flag == 0x80)
    ok('INHERITED clear in the acl read: %x' % g[ACL][0].flag, g[ACL][0].flag == 0)
    want('acl with INHERITED set', setattr_(s, [b'a', b'i'], {ACL: inh}), NFS4_OK)
    g = attrs(getattr_(s, [b'a', b'i'], [ACL]))
    ok('  stored without it', bool(g) and g[ACL][0].flag == 0)

    print('== a name the server below refuses')
    want('unknown name in the acl', setattr_(s, [b'ap', b'f'], {ACL: names(1, b'q')}), NFS4ERR_BADOWNER)

    print('== an ACL too large to read through the client')
    big = [nfsace4(0, 0, 7, b'n' * 90 + b'%04d@nowhere' % i) for i in range(900)]
    c = nfs4client.NFS4Client('127.0.0.1', 2049, minorversion=2)
    c.set_cred(AuthSys().init_cred(uid=0, gid=0, name=b'ci'))
    s2 = c.new_client(b'big').create_session(
        fore_attrs=channel_attrs4(0, 300000, 300000, 8192, 128, 8, []))
    s2.compound([op.reclaim_complete(False)])
    want('stored on the server below', setattr_(s2, [b'srv', b'big'], {ACL: big}), NFS4_OK)
    want('GETATTR through the re-export', getattr_(s2, [b'a', b'big'], [ACL]),
         NFS4ERR_SERVERFAULT)

    print('== the ids that an ACL is read with')
    def fsuids():
        t = subprocess.run(['dmesg', '-c'], capture_output=True, text=True).stdout
        return sorted({l.split('fsuid ')[1] for l in t.splitlines() if 'ci_acl: get' in l})
    # Nothing but that export is in the directory, so every id is its own.
    fsuids()
    r = getattr_(s, [b'd', b'sq'], [ACL])
    look = fsuids()
    r2 = s.compound(path([b'd']) + [op.readdir(0, b'\0' * 8, 60000, 60000, 1 << ACL)])
    rd = fsuids()
    print('MEASURE: LOOKUP %s asks as %s, READDIR %s asks as %s' % (st(r), look, st(r2), rd))
    ok('READDIR asks with the same ids as LOOKUP', rd == look == ['65534'])
