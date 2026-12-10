"""The EXCHANGE_ID flag of a client that knows the extended principals.

The flag is provisional (EXCHGID4_FLAG_SUPP_EXT_WHO, a name of no
document).  What the server is set to comes in the environment:
  EX_FLAG=0x800   the bit the client sets
  EX_SRV=1        the server is told the same bit (0: it does not know it)
  EX_EXPORT=old|new|''  the export overrules the client
  EX_DACL=0       the filesystem has no dacl
  EX_LEGACY=1     the kernel shows the principals to every caller anyway
A session "new" is one whose EXCHANGE_ID set the flag, "old" one that
did not.  RFC 8881 18.35.3 has eia_flags for what a client can do, and
NFS4ERR_INVAL for a bit the server does not know.
"""
import os
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import nfsace4, nfsacl41, stateid4, createhow4, \
    openflag4, createtype4
import nfs_ops
op = nfs_ops.NFS4ops()
from .environment import check, create_file, do_getattrdict, use_obj

ENV = os.environ.get
FLAG = int(ENV('EX_FLAG', '0x800'), 0)
SRV = ENV('EX_SRV', '1') == '1'
EXPORT = ENV('EX_EXPORT', '')
DACL = ENV('EX_DACL', '1') == '1'
LEGACY = ENV('EX_LEGACY', '0') == '1'
STATEID0 = stateid4(0, b'\0' * 12)
ALLOW = 0
ALL = 0x001601ff
OWNER = nfsace4(ALLOW, 0, ALL, b'OWNER@')
EVERY = nfsace4(ALLOW, 0, 0x00120081, b'EVERYONE@')
RIGHTS = nfsace4(ALLOW, 0, 0x00020000, b'OWNER_RIGHTS@')
PLAIN = [OWNER, EVERY]
WHOLE = [OWNER, RIGHTS, EVERY]


def shows(new):
    """Whether a session of this kind sees every principal."""
    if LEGACY or EXPORT == 'new':
        return True
    if EXPORT == 'old':
        return False
    return new and SRV


def _sess(t, env, new, suffix=b''):
    name = env.testname(t) + suffix
    if new and not SRV:
        # 18.35.3: the bit is not defined here; RFC 8178 4.4.3 sends again.
        env.c1.new_client(name, flags=FLAG, expect=NFS4ERR_INVAL)
        return env.c1.new_client_session(name)
    return env.c1.new_client_session(name, flags=FLAG if new else 0)


def _aces(acl):
    return [(a.type, a.flag, a.access_mask, a.who) for a in acl]


def _file(t, env, sess, name=None):
    res = create_file(sess, name or env.testname(t))
    check(res)
    return res.resarray[-1].object


def _get(sess, fh, attr):
    return do_getattrdict(sess, fh, [attr])[attr]


def _set(sess, fh, attrs):
    return sess.compound([op.putfh(fh), op.setattr(STATEID0, attrs)])


def _acl(sess, fh):
    return _aces(_get(sess, fh, FATTR4_ACL))


def _dacl(sess, fh):
    return _aces(_get(sess, fh, FATTR4_DACL).na41_aces)


def _need(t, cond, why):
    if not cond:
        t.pass_warn("not run: " + why)


def testFlag(t, env):
    """EXCHANGE_ID with the flag: answered with it, or NFS4ERR_INVAL

    FLAGS: exid
    CODE: EX1
    """
    name = env.testname(t)
    if not SRV:
        env.c1.new_client(name, flags=FLAG, expect=NFS4ERR_INVAL)
        return
    c = env.c1.new_client(name, flags=FLAG)
    if not c.flags & FLAG:
        t.fail("eir_flags 0x%x lack 0x%x" % (c.flags, FLAG))


def testNoFlag(t, env):
    """EXCHANGE_ID without the flag: answered without it

    FLAGS: exid
    CODE: EX2
    """
    c = env.c1.new_client(env.testname(t))
    if c.flags & FLAG:
        t.fail("eir_flags 0x%x have 0x%x" % (c.flags, FLAG))


def testOtherBit(t, env):
    """Another bit no one has defined is still NFS4ERR_INVAL

    FLAGS: exid
    CODE: EX3
    """
    other = 0x00001000 if FLAG != 0x00001000 else 0x00002000
    env.c1.new_client(env.testname(t), flags=other, expect=NFS4ERR_INVAL)


def testNewReadsAll(t, env):
    """A new session sets and reads OWNER_RIGHTS@ in the acl and dacl

    FLAGS: exid
    CODE: EX4
    """
    new = _sess(t, env, True)
    fh = _file(t, env, new)
    res = _set(new, fh, {FATTR4_ACL: WHOLE})
    if not shows(True):
        check(res, NFS4ERR_BADOWNER, "SETATTR of the acl, old treatment")
        return
    check(res, msg="SETATTR of the acl with OWNER_RIGHTS@")
    if _acl(new, fh) != _aces(WHOLE):
        t.fail("acl %r" % _acl(new, fh))
    if DACL and _dacl(new, fh) != _aces(WHOLE):
        t.fail("dacl %r" % _dacl(new, fh))
    if DACL:
        check(_set(new, fh, {FATTR4_DACL: nfsacl41(0, [RIGHTS, OWNER])}),
              msg="SETATTR of the dacl with OWNER_RIGHTS@ first")
        if _dacl(new, fh) != _aces([RIGHTS, OWNER]):
            t.fail("dacl after the move %r" % _dacl(new, fh))
    check(_set(new, fh, {FATTR4_ACL: PLAIN}), msg="SETATTR without it")
    if _acl(new, fh) != _aces(PLAIN):
        t.fail("the new session could not remove it: %r" % _acl(new, fh))


def testOldHides(t, env):
    """An old session does not see it, keeps it, and may not write it

    FLAGS: exid
    CODE: EX5
    """
    _need(t, SRV or EXPORT == 'new', "no session can set it here")
    setter = _sess(t, env, True, b'-new')
    old = _sess(t, env, False, b'-old')
    fh = _file(t, env, setter)
    check(_set(setter, fh, {FATTR4_ACL: WHOLE}), msg="setting it up")
    if shows(False):
        if _acl(old, fh) != _aces(WHOLE):
            t.fail("old session, shown: acl %r" % _acl(old, fh))
        return
    if _acl(old, fh) != _aces(PLAIN):
        t.fail("old session: acl %r" % _acl(old, fh))
    if DACL and _dacl(old, fh) != _aces(PLAIN):
        t.fail("old session: dacl %r" % _dacl(old, fh))
    check(_set(old, fh, {FATTR4_ACL: _get(old, fh, FATTR4_ACL)}),
          msg="the old session writes back what it read")
    if _acl(setter, fh) != _aces(WHOLE):
        t.fail("after the write back: %r" % _acl(setter, fh))
    check(_set(old, fh, {FATTR4_ACL: WHOLE}), NFS4ERR_BADOWNER,
          "the old session writes OWNER_RIGHTS@")
    if DACL:
        check(_set(old, fh, {FATTR4_DACL: nfsacl41(0, WHOLE)}),
              NFS4ERR_BADOWNER, "the old session writes it in the dacl")
    if _acl(setter, fh) != _aces(WHOLE):
        t.fail("after the refusals: %r" % _acl(setter, fh))


def testVerify(t, env):
    """VERIFY of the acl compares with what the session is shown

    FLAGS: exid
    CODE: EX6
    """
    _need(t, SRV or EXPORT == 'new', "no session can set it here")
    new = _sess(t, env, True, b'-new')
    old = _sess(t, env, False, b'-old')
    fh = _file(t, env, new)
    check(_set(new, fh, {FATTR4_ACL: WHOLE}), msg="setting it up")
    for s, n in ((new, True), (old, False)):
        want = WHOLE if shows(n) else PLAIN
        res = s.compound([op.putfh(fh), op.verify({FATTR4_ACL: want})])
        check(res, msg="VERIFY of what a %s session is shown" %
              ('new' if n else 'old'))


def testUpdate(t, env):
    """An update of the confirmed record changes what the client is shown

    FLAGS: exid
    CODE: EX7
    """
    _need(t, SRV and not EXPORT and not LEGACY, "the flag does not decide")
    name = env.testname(t)
    c = env.c1.new_client(name, flags=FLAG)
    s = c.create_session()
    s.compound([op.reclaim_complete(FALSE)])
    fh = _file(t, env, s)
    check(_set(s, fh, {FATTR4_ACL: WHOLE}), msg="setting it up")
    # 18.35.3: the flag is a property the update may change.
    u = env.c1.new_client(name, flags=EXCHGID4_FLAG_UPD_CONFIRMED_REC_A)
    if u.flags & FLAG:
        t.fail("the update was answered with the flag")
    if _acl(s, fh) != _aces(PLAIN):
        t.fail("after the update: acl %r" % _acl(s, fh))


def testCreate(t, env):
    """A create with OWNER_RIGHTS@ in its acl: as given, or BADOWNER

    FLAGS: exid
    CODE: EX8
    """
    for n in (True, False):
        s = _sess(t, env, n, b'-new' if n else b'-old')
        name = env.testname(t) + (b'-new' if n else b'-old')
        res = create_file(s, name, attrs={FATTR4_ACL: WHOLE})
        if shows(n):
            check(res, msg="create with it, %s" % ('new' if n else 'old'))
            fh = res.resarray[-1].object
            if _acl(s, fh) != _aces(WHOLE):
                t.fail("created with %r" % _acl(s, fh))
        else:
            check(res, NFS4ERR_BADOWNER,
                  "create with it, %s" % ('new' if n else 'old'))
            res = s.compound(use_obj(env.c1.homedir) + [op.lookup(name)])
            check(res, NFS4ERR_NOENT, "nothing was made")


def testNoXdacl(t, env):
    """The xdacl's number 95 is one the server does not know

    FLAGS: exid
    CODE: EX9
    """
    s = _sess(t, env, True)
    fh = _file(t, env, s)
    got = []
    for n in (95, 93):
        res = s.compound([op.putfh(fh), op.getattr(1 << n)])
        got.append((res.status, sorted(res.resarray[-1].obj_attributes)
                    if res.status == NFS4_OK else None))
    if got[0] != got[1] or got[0][1]:
        t.fail("95: %r, 93: %r" % (got[0], got[1]))
