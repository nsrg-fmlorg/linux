"""The xdacl attribute and the ACL ports of RFC 8881 next to it.

xdacl is a struct nfsacl41 with a provisional number.  What the server is
set to do comes in the environment: XD_A=1 if it offers the attribute,
XD_B=1 if the acl and the dacl carry the principals RFC 8881 does not have,
XD_DACL=0 if the filesystem has no dacl (ZFS): the server does not offer it,
XD_CREATE=perm if a create with an ACL is to be refused here, XD_SETATTR=perm
if the creator may not set the ACL of what it has created.  The shell
script that runs this looks at what is left on the server.
"""
import os
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import nfsace4, nfsacl41, fattr4, stateid4
import nfs_ops
import nfs4lib
op = nfs_ops.NFS4ops()
from .environment import check, create_file, create_obj, do_getattrdict, \
    do_readdir, use_obj

A = os.environ.get('XD_A', '0') == '1'
B = os.environ.get('XD_B', '0') == '1'
DACL = os.environ.get('XD_DACL', '1') == '1'
REFUSE = os.environ.get('XD_CREATE', 'ok') == 'perm'
DENIED = os.environ.get('XD_SETATTR', 'ok') == 'perm'
EXCLACL = os.environ.get('XD_EXCLACL', 'N') == 'Y'
STATEID0 = stateid4(0, b'\0' * 12)
ALLOW, DENY = 0, 1
ALL = 0x001601ff           # what a plain owner entry holds, for a file
OWNER = nfsace4(ALLOW, 0, ALL, b'OWNER@')
EVERY = nfsace4(ALLOW, 0, 0x00120081, b'EVERYONE@')
RIGHTS = nfsace4(ALLOW, 0, 0x00020000, b'OWNER_RIGHTS@')
PLAIN = [OWNER, EVERY]
WHOLE = [OWNER, RIGHTS, EVERY]

def _sess(t, env):
    return env.c1.new_client_session(env.testname(t))

def _aces(acl):
    return [(a.type, a.flag, a.access_mask, a.who) for a in acl]

def _file(t, env, sess):
    res = create_file(sess, env.testname(t))
    check(res)
    return res.resarray[-1].object

def _get(sess, fh, attr):
    return do_getattrdict(sess, fh, [attr])[attr]

def _set(sess, fh, attrs):
    return sess.compound([op.putfh(fh), op.setattr(STATEID0, attrs)])

def _need(t, cond, why):
    if not cond:
        t.pass_warn("not run: " + why)

def testSupported(t, env):
    """supported_attrs and suppattr_exclcreat list xdacl iff it is offered

    FLAGS: xdacl
    CODE: XD1
    """
    sess = _sess(t, env)
    d = do_getattrdict(sess, env.c1.homedir,
                       [FATTR4_SUPPORTED_ATTRS, FATTR4_SUPPATTR_EXCLCREAT])
    for a in (FATTR4_SUPPORTED_ATTRS, FATTR4_SUPPATTR_EXCLCREAT):
        if bool(d[a] & (1 << FATTR4_XDACL)) != A:
            t.fail("attribute %i: xdacl bit is %s" %
                   (a, bool(d[a] & (1 << FATTR4_XDACL))))

def testUnknown(t, env):
    """Not offered, its number is treated as any number the server has not

    FLAGS: xdacl
    CODE: XD2
    """
    _need(t, not A, "the attribute is offered")
    sess = _sess(t, env)
    fh = _file(t, env, sess)
    other = FATTR4_XDACL - 1
    got = []
    for n in (FATTR4_XDACL, other):
        res = sess.compound([op.putfh(fh), op.getattr(1 << n)])
        g = (res.status, sorted(res.resarray[-1].obj_attributes)
             if res.status == NFS4_OK else None)
        res = _set(sess, fh, fattr4(1 << n, b'\0' * 8))
        got.append((g, res.status))
    if got[0] != got[1]:
        t.fail("number %i: %r, number %i: %r" %
               (FATTR4_XDACL, got[0], other, got[1]))
    if got[0][0][1]:
        t.fail("GETATTR returned %r" % got[0][0][1])

def testSetGet(t, env):
    """An ACL set by the xdacl is stored as given; acl and dacl leave out

    FLAGS: xdacl
    CODE: XD3
    """
    _need(t, A, "the attribute is not offered")
    sess = _sess(t, env)
    fh = _file(t, env, sess)
    check(_set(sess, fh, {FATTR4_XDACL: nfsacl41(0, WHOLE)}))
    x = _get(sess, fh, FATTR4_XDACL)
    if _aces(x.na41_aces) != _aces(WHOLE):
        t.fail("xdacl is %r" % _aces(x.na41_aces))
    want = WHOLE if B else PLAIN
    a = _get(sess, fh, FATTR4_ACL)
    if _aces(a) != _aces(want):
        t.fail("acl is %r" % _aces(a))
    if not DACL:
        return
    d = _get(sess, fh, FATTR4_DACL)
    if _aces(d.na41_aces) != _aces(want):
        t.fail("dacl is %r" % _aces(d.na41_aces))

def testTogether(t, env):
    """xdacl with acl or dacl in one SETATTR: NFS4ERR_ATTRNOTSUPP

    FLAGS: xdacl
    CODE: XD4
    """
    _need(t, A, "the attribute is not offered")
    sess = _sess(t, env)
    fh = _file(t, env, sess)
    x = nfsacl41(0, WHOLE)
    check(_set(sess, fh, {FATTR4_XDACL: x, FATTR4_ACL: PLAIN}),
          NFS4ERR_ATTRNOTSUPP, "SETATTR of acl and xdacl")
    check(_set(sess, fh, {FATTR4_XDACL: x, FATTR4_DACL: nfsacl41(0, PLAIN)}),
          NFS4ERR_ATTRNOTSUPP, "SETATTR of dacl and xdacl")

def testBadowner(t, env):
    """An extended principal in the acl or the dacl: NFS4ERR_BADOWNER

    FLAGS: xdacl
    CODE: XD5
    """
    sess = _sess(t, env)
    fh = _file(t, env, sess)
    check(_set(sess, fh, {FATTR4_ACL: PLAIN}))
    want = NFS4_OK if B else NFS4ERR_BADOWNER
    check(_set(sess, fh, {FATTR4_ACL: WHOLE}), want, "SETATTR of acl")
    # Without a dacl the decoder still refuses the principal first.
    if not DACL and B:
        want = NFS4ERR_ATTRNOTSUPP
    check(_set(sess, fh, {FATTR4_DACL: nfsacl41(0, WHOLE)}), want,
          "SETATTR of dacl")
    if not B and _aces(_get(sess, fh, FATTR4_ACL)) != _aces(PLAIN):
        t.fail("the refused SETATTR changed the ACL")

def testVerify(t, env):
    """VERIFY and NVERIFY compare each attribute with what GETATTR gives

    FLAGS: xdacl
    CODE: XD6
    """
    _need(t, A, "the attribute is not offered")
    sess = _sess(t, env)
    fh = _file(t, env, sess)
    check(_set(sess, fh, {FATTR4_XDACL: nfsacl41(0, WHOLE)}))
    for n in (FATTR4_ACL, FATTR4_DACL, FATTR4_XDACL):
        if n == FATTR4_DACL and not DACL:
            continue
        v = {n: _get(sess, fh, n)}
        check(sess.compound([op.putfh(fh), op.verify(v)]),
              msg="VERIFY of attribute %i" % n)
        check(sess.compound([op.putfh(fh), op.nverify(v)]), NFS4ERR_SAME,
              "NVERIFY of attribute %i" % n)
    if not B:
        check(sess.compound([op.putfh(fh), op.verify({FATTR4_ACL: WHOLE})]),
              NFS4ERR_NOT_SAME, "VERIFY of the acl against the whole ACL")

def testReaddir(t, env):
    """READDIR returns the xdacl of an entry

    FLAGS: xdacl
    CODE: XD7
    """
    _need(t, A, "the attribute is not offered")
    sess = _sess(t, env)
    fh = _file(t, env, sess)
    check(_set(sess, fh, {FATTR4_XDACL: nfsacl41(0, WHOLE)}))
    for e in do_readdir(sess, env.c1.homedir, attrs=1 << FATTR4_XDACL):
        if e.name == env.testname(t):
            if _aces(e.attrs[FATTR4_XDACL].na41_aces) != _aces(WHOLE):
                t.fail("READDIR gave %r" % e.attrs)
            return
    t.fail("the file is not in the directory")

def _known(who):
    """What a client that drops rather than fails still understands."""
    return who in (b'OWNER@', b'GROUP@', b'EVERYONE@') or \
        not who.endswith(b'@')

def testDrop(t, env):
    """A client that drops the entries it cannot read, and writes back

    FLAGS: xdacl
    CODE: XD8
    """
    sess = _sess(t, env)
    top = env.opts.path
    fh = top + [b'drop-acl']
    a = _get(sess, fh, FATTR4_ACL)
    check(sess.compound(use_obj(fh) + [op.setattr(STATEID0, {
        FATTR4_ACL: [e for e in a if _known(e.who)]})]))
    if not DACL:
        return
    fh = top + [b'drop-dacl']
    d = _get(sess, fh, FATTR4_DACL)
    check(sess.compound(use_obj(fh) + [op.setattr(STATEID0, {
        FATTR4_DACL: nfsacl41(d.na41_flag,
                              [e for e in d.na41_aces if _known(e.who)])})]))

def _created(t, res, sess, path):
    """A refused create leaves nothing behind."""
    if not REFUSE:
        check(res)
        return
    check(res, NFS4ERR_PERM, "the create")
    check(sess.compound(use_obj(path)), NFS4ERR_NOENT,
          "LOOKUP after the refused create")

def _path(t, env):
    return env.c1.homedir + [env.testname(t)]

def testCreateAcl(t, env):
    """OPEN, GUARDED4, with an acl

    FLAGS: xdcreate
    CODE: XC1
    """
    sess = _sess(t, env)
    _created(t, create_file(sess, env.testname(t), attrs={FATTR4_ACL: PLAIN}),
             sess, _path(t, env))

def testCreateDacl(t, env):
    """OPEN, GUARDED4, with a dacl

    FLAGS: xdcreate
    CODE: XC2
    """
    sess = _sess(t, env)
    res = create_file(sess, env.testname(t),
                      attrs={FATTR4_DACL: nfsacl41(0, PLAIN)})
    if not DACL:
        check(res, NFS4ERR_ATTRNOTSUPP, "a create with a dacl it has not")
        return
    _created(t, res, sess, _path(t, env))

def testCreateXdacl(t, env):
    """OPEN, GUARDED4, with an xdacl

    FLAGS: xdcreate
    CODE: XC3
    """
    _need(t, A, "the attribute is not offered")
    sess = _sess(t, env)
    _created(t, create_file(sess, env.testname(t),
                            attrs={FATTR4_XDACL: nfsacl41(0, PLAIN)}),
             sess, _path(t, env))

def testCreateDir(t, env):
    """CREATE of a directory with an acl

    FLAGS: xdcreate
    CODE: XC4
    """
    sess = _sess(t, env)
    _created(t, create_obj(sess, _path(t, env), NF4DIR, {FATTR4_ACL: PLAIN}),
             sess, _path(t, env))

def testCreateExcl41(t, env):
    """OPEN, EXCLUSIVE4_1, with an acl

    FLAGS: xdcreate
    CODE: XC5
    """
    sess = _sess(t, env)
    _created(t, create_file(sess, env.testname(t), mode=EXCLUSIVE4_1,
                            attrs={FATTR4_ACL: PLAIN}),
             sess, _path(t, env))

def testCreateMode(t, env):
    """OPEN, GUARDED4, with a mode only: never refused

    FLAGS: xdcreate
    CODE: XC6
    """
    sess = _sess(t, env)
    check(create_file(sess, env.testname(t), attrs={FATTR4_MODE: 0o640}))

def testExclThenAcl(t, env):
    """EXCLUSIVE4, then a SETATTR of an ACL by the creator: as any SETATTR

    FLAGS: xdcreate
    CODE: XC7
    """
    sess = _sess(t, env)
    res = create_file(sess, env.testname(t), mode=EXCLUSIVE4)
    check(res)
    fh = res.resarray[-1].object
    # The owner's first SETATTR after the EXCLUSIVE4 sets the mode whatever
    # the file was created with; an ACL is as at any other time.  With
    # nfsd's excl_create_acl that SETATTR sets the ACL too
    # (draft-ietf-nfsv4-acls-update-06 10.10), which gives the owner
    # write_acl back, so the next one goes through too.
    if EXCLACL:
        want = [NFS4_OK]
    else:
        check(_set(sess, fh, {FATTR4_MODE: 0o640}), [NFS4_OK],
              "SETATTR of the mode")
        want = [NFS4ERR_PERM, NFS4ERR_ACCESS] if DENIED else [NFS4_OK]
    check(_set(sess, fh, {FATTR4_ACL: PLAIN}), want, "SETATTR of acl")
    if A:
        check(_set(sess, fh, {FATTR4_XDACL: nfsacl41(0, PLAIN)}), want,
              "SETATTR of xdacl")
