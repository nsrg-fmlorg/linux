import os, sys, time
sys.path.insert(0, os.getcwd())
import use_local
import nfs4lib, nfs4client, nfs_ops
from rpc.security import AuthSys
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import *
op = nfs_ops.NFS4ops()
ACL, SUPP, ASUP, DACL, SACL, EXCL, TRUE = 12, 0, 13, 58, 59, 75, 89
nfs4lib.bitnum2unpacker[TRUE] = 'unpack_uint'

c = nfs4client.NFS4Client('127.0.0.1', 2049, minorversion=2)
c.set_cred(AuthSys().init_cred(uid=0, gid=0, name=b'ci'))
s = c.new_client_session(b'wire')

def ok(d, v):
    print(('PASS: ' if v else 'FAIL: ') + d)
def path(p):
    return [op.putrootfh()] + [op.lookup(x) for x in p]
def st(res):
    return nfsstat4.get(res.status, res.status)
def setattr_(p, d):
    return s.compound(path(p) + [op.setattr(stateid4(0, b'\0' * 12), d)])
def getattr_(p, bits):
    r = s.compound(path(p) + [op.getattr(nfs4lib.list2bitmap(bits))])
    if r.status:
        print('getattr', p, bits, st(r))
        return {}
    return r.resarray[-1].obj_attributes
def want(d, r, code):
    ok('%s: %s' % (d, st(r)), r.status == code)
def key(v):
    a = v.na41_aces if hasattr(v, 'na41_aces') else v
    return (getattr(v, 'na41_flag', None),
            [(e.type, e.flag, e.access_mask, e.who) for e in a])

allow = [nfsace4(0, 0, 7, b'1234')]
audit = [nfsace4(2, 0x10, 7, b'1235')]
F = [b'a', b'f']
A = getattr_(F, [SUPP, ASUP, TRUE, EXCL])
for n in (ACL, DACL, SACL):
    ok('re-export: attribute %d in supported_attrs' % n, A[SUPP] >> n & 1)
    ok('re-export: attribute %d in suppattr_exclcreat' % n, A[EXCL] >> n & 1)
U = getattr_([b'srv', b'f'], [ASUP])
ok('re-export: aclsupport %x is that of the server below, %x' %
   (A[ASUP], U[ASUP]), A[ASUP] == U[ASUP] and A[ASUP])
ok('re-export: acl_trueform %d is ACL_MODEL_NFS4' % A[TRUE], A[TRUE] == 1)

want('acl with dacl', setattr_(F, {ACL: allow, DACL: nfsacl41(0, allow)}), NFS4ERR_ATTRNOTSUPP)
want('acl with sacl', setattr_(F, {ACL: allow, SACL: nfsacl41(0, audit)}), NFS4ERR_ATTRNOTSUPP)
want('AUDIT in a dacl', setattr_(F, {DACL: nfsacl41(0, audit)}), NFS4ERR_ATTRNOTSUPP)
want('ALLOW in a sacl', setattr_(F, {SACL: nfsacl41(0, allow)}), NFS4ERR_ATTRNOTSUPP)
want('unknown flag in a dacl', setattr_(F, {DACL: nfsacl41(8, allow)}), NFS4ERR_INVAL)
want('INHERITED in the acl', setattr_(F, {ACL: [nfsace4(0, 0x80, 7, b'1234')]}), NFS4_OK)
want('INHERITED in a dacl', setattr_(F, {DACL: nfsacl41(1, [nfsace4(0, 0x80, 7, b'1234')])}), NFS4_OK)
want('dacl with sacl', setattr_(F, {DACL: nfsacl41(2, allow), SACL: nfsacl41(1, audit)}), NFS4_OK)
want('acl alone', setattr_(F, {ACL: allow}), NFS4_OK)
g = getattr_(F, [ACL, DACL, SACL])
ok('acl, dacl and sacl in one GETATTR',
   key(g[ACL]) == (None, [(0, 0, 7, b'1234')]) and
   key(g[DACL]) == (2, [(0, 0, 7, b'1234')]) and
   key(g[SACL]) == (1, [(2, 0x10, 7, b'1235')]))
want('VERIFY of all three', s.compound(path(F) + [op.verify(g)]), NFS4_OK)
want('NVERIFY of all three', s.compound(path(F) + [op.nverify(g)]), NFS4ERR_SAME)
want('VERIFY of another dacl', s.compound(path(F) + [op.verify({DACL: nfsacl41(0, allow)})]),
     NFS4ERR_NOT_SAME)

def open_(d, name, how):
    return s.compound(path(d) + [
        op.open(0, OPEN4_SHARE_ACCESS_BOTH, OPEN4_SHARE_DENY_NONE,
                open_owner4(0, name), openflag4(OPEN4_CREATE, how),
                open_claim4(CLAIM_NULL, name))])
at = {FATTR4_MODE: 0o644, DACL: nfsacl41(2, allow), SACL: nfsacl41(1, audit)}
for name, how in ((b'n1', createhow4(UNCHECKED4, at)),
                  (b'n2', createhow4(GUARDED4, at)),
                  (b'n3', createhow4(EXCLUSIVE4_1, ch_createboth=creatverfattr(b'12345678', at)))):
    r = open_([b'a'], name, how)
    want('OPEN %s with dacl and sacl' % name.decode(), r, NFS4_OK)
    if r.status == NFS4_OK:
        m = r.resarray[-1].attrset
        ok('  both in attrset', m >> DACL & 1 and m >> SACL & 1)
        g = getattr_([b'a', name], [DACL, SACL])
        ok('  both read back', key(g[DACL])[0] == 2 and key(g[SACL])[0] == 1)
r = open_([b'a'], b'n4', createhow4(GUARDED4, {DACL: nfsacl41(0, audit)}))
want('OPEN with AUDIT in the dacl', r, NFS4ERR_ATTRNOTSUPP)
want('  no file made', s.compound(path([b'a', b'n4'])), NFS4ERR_NOENT)
r = s.compound(path([b'a']) + [op.create(createtype4(NF4DIR), b'd1', at)])
want('CREATE of a directory with dacl and sacl', r, NFS4_OK)
g = getattr_([b'a', b'd1'], [DACL, SACL])
ok('  both read back', key(g[DACL])[0] == 2 and key(g[SACL])[0] == 1)

H, waits = [b'a', b'h'], 0
while True:
    # pynfs would retry NFS4ERR_DELAY by itself.
    r = s.compound(path(H) + [op.setattr(stateid4(0, b'\0' * 12), {DACL: nfsacl41(2, allow)})],
                   handle_state_errors=False)
    if r.status != NFS4ERR_DELAY or waits > 60:
        break
    waits += 1
    time.sleep(0.5)
print('MEASURE: NFS4ERR_DELAY %d times while a delegation was recalled' % waits)
want('dacl on a file with a delegation', r, NFS4_OK)
ok('the holder was asked to return it', waits > 0)

Q = [b'p', b'f']
A = getattr_(Q, [SUPP, ASUP, TRUE, EXCL])
ok('POSIX: acl supported, dacl and sacl not',
   A[SUPP] >> ACL & 1 and not A[SUPP] >> DACL & 3 and not A[EXCL] >> DACL & 3)
ok('POSIX: aclsupport %x, acl_trueform %d' % (A[ASUP], A[TRUE]), A[ASUP] == 3 and A[TRUE] == 2)
want('POSIX: set dacl', setattr_(Q, {DACL: nfsacl41(0, allow)}), NFS4ERR_ATTRNOTSUPP)
want('POSIX: verify sacl', s.compound(path(Q) + [op.verify({SACL: nfsacl41(0, audit)})]), NFS4ERR_ATTRNOTSUPP)
want('POSIX: a name with no id', setattr_(Q, {ACL: [nfsace4(0, 0, 7, b'nosuch@nowhere')]}), NFS4ERR_BADOWNER)
r = open_([b'p'], b'x0', createhow4(EXCLUSIVE4, None, b'87654321'))
print('EXCLUSIVE4 under v4.2:', st(r))
want('POSIX: set acl', setattr_(Q, {ACL: allow}), NFS4_OK)
