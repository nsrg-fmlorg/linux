"""What draft-ietf-nfsv4-acls-update-06 asks of a server, over the wire.

The server's settings come in the environment:
  D6_FS=zfs|tmpfs   the filesystem exported
  D6_CHOICE=1       nfsd offers ACL_Choice (its number in D6_CHOICE_ATTR)
  D6_EXTWHO=0x800   nfsd knows this EXCHANGE_ID flag; _xsess() sets it
  D6_EXCLACL=1      nfsd's excl_create_acl is on
  D6_DELOLD=1       zfs_acl_delete_old is set
  D6_IDNAME=n@d     a name that is a user and not a group, if idmapd runs
L numbers are lines of draft-ietf-nfsv4-acls-update-06.txt.
"""
import os
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import nfsace4, nfsacl41, fattr4, stateid4, \
    mode_masked4, createhow4, openflag4, creatverfattr, open_owner4, \
    open_claim4, createtype4
import nfs_ops
import nfs4lib
op = nfs_ops.NFS4ops()
from .environment import check, create_file, create_obj, do_getattrdict, \
    use_obj, write_file, close_file, open_file

ENV = os.environ.get
FS = ENV('D6_FS', 'tmpfs')
ZFS = FS == 'zfs'
CHOICE = ENV('D6_CHOICE', '0') == '1'
EXTWHO = int(ENV('D6_EXTWHO', '0'), 0)
XDACL = EXTWHO != 0
EXCLACL = ENV('D6_EXCLACL', '0') == '1'
IDNAME = ENV('D6_IDNAME', '')
STATEID0 = stateid4(0, b'\0' * 12)
ALLOW, DENY, AUDIT, ALARM = 0, 1, 2, 3
FULL = 0x001f01ff
OWNER = nfsace4(ALLOW, 0, FULL, b'OWNER@')
EVERY = nfsace4(ALLOW, 0, 0x00120081, b'EVERYONE@')
U2 = b'1111'    # env.cred2
ACLST_POORFIT, ACLST_NOFIT, ACLST_TOOBIG, ACLFT_TOOBIG = \
    10195, 10196, 10197, 10198
# What a session that set the flag reads and sets everything by.
XDACL_ATTR = FATTR4_DACL


def _sess(t, env):
    return env.c1.new_client_session(env.testname(t))


def _xsess(t, env):
    """A session whose EXCHANGE_ID set the flag: it sees every principal."""
    return env.c1.new_client_session(env.testname(t) + b'-x', flags=EXTWHO)


def _aces(acl):
    return [(a.type, a.flag, a.access_mask, a.who) for a in acl]


def _file(t, env, sess, name=None, attrs={FATTR4_MODE: 0o644}):
    res = create_file(sess, name or env.testname(t), attrs=attrs)
    check(res)
    fh = res.resarray[-1].object
    close_file(sess, fh, stateid=res.resarray[-2].stateid)
    return fh


def _dir(t, env, sess, name=None):
    res = sess.compound(use_obj(env.c1.homedir) +
                        [op.create(createtype4(NF4DIR),
                                   name or env.testname(t) + b'.d',
                                   {FATTR4_MODE: 0o777}), op.getfh()])
    check(res)
    return res.resarray[-1].object


def _open(sess, dh, name, cred, create=None, verf=None,
          access=OPEN4_SHARE_ACCESS_BOTH, attrs=None):
    """OPEN name in the directory dh as cred; create is a createmode4."""
    if isinstance(name, str):
        name = name.encode()
    if create is None:
        flag = openflag4(OPEN4_NOCREATE)
    else:
        if attrs is None:
            attrs = {FATTR4_MODE: 0o644} if create != EXCLUSIVE4 else {}
        flag = openflag4(OPEN4_CREATE, createhow4(create, attrs, verf,
                         creatverfattr(verf, attrs)))
    return sess.compound([op.putfh(dh), op.open(0,
        access | OPEN4_SHARE_ACCESS_WANT_NO_DELEG, OPEN4_SHARE_DENY_NONE,
        open_owner4(0, name), flag, open_claim4(CLAIM_NULL, name)),
        op.getfh()], credinfo=cred)


def _get(sess, fh, attr):
    return do_getattrdict(sess, fh, [attr])[attr]


def _set(sess, fh, attrs, cred=None):
    kw = {'credinfo': cred} if cred else {}
    return sess.compound([op.putfh(fh), op.setattr(STATEID0, attrs)], **kw)


def _need(t, cond, why):
    if not cond:
        t.pass_warn("not run: " + why)


def _status(t, res, want, what):
    if res.status not in want:
        t.fail("%s: got %s, want %s" % (what, res.status, want))


def testChoiceSupported(t, env):
    """supported_attrs lists ACL_Choice iff offered for the filesystem

    FLAGS: draft06
    CODE: D6CH1
    """
    sess = _sess(t, env)
    n = int(ENV('D6_CHOICE_ATTR', '94'))
    s = _get(sess, env.c1.homedir, FATTR4_SUPPORTED_ATTRS)
    want = CHOICE and ZFS       # tmpfs has no ACL_Choice operation (L2267)
    if bool(s & (1 << n)) != want:
        t.fail("bit %i is %s" % (n, bool(s & (1 << n))))
    e = _get(sess, env.c1.homedir, FATTR4_SUPPATTR_EXCLCREAT)
    if e & (1 << n):
        t.fail("ACL_Choice in suppattr_exclcreat")


def _choice(sess, fh):
    """The nfs4acas, and its data items as tuples of words."""
    import struct
    c = _get(sess, fh, FATTR4_ACL_CHOICE)
    pool = c.aca_dpool
    items = []
    for d in c.aca_ditems:
        if d.acd_length == 0:
            items.append(None)
            continue
        if d.acd_offset % 4 or d.acd_length % 4 or \
           d.acd_offset + d.acd_length > len(pool):
            raise ValueError("item at %i+%i" % (d.acd_offset, d.acd_length))
        items.append(struct.unpack('>%iI' % (d.acd_length // 4),
                                   pool[d.acd_offset:d.acd_offset +
                                        d.acd_length]))
    return c, items


def testChoiceValue(t, env):
    """ACL_Choice: the bits and the six data items (5.9.1-5.9.3)

    FLAGS: draft06
    CODE: D6CH2
    """
    _need(t, CHOICE and ZFS, "ACL_Choice not offered")
    sess = _sess(t, env)
    c, items = _choice(sess, env.c1.homedir)
    bits = c.aca_bits
    if not isinstance(bits, int):
        bits = bits[0] if bits else 0
    print("D6CH2 bits=%#x items=%r" % (bits, items))
    if len(items) != 6:
        t.fail("%i data items" % len(items))
    # ORIGHTSWHO 21, CRWHO 20, SVTX 18, INHFULL 14, SMJUST3 8, SEPFWX 1
    want = (1 << 21) | (1 << 20) | (1 << 14) | (1 << 1)
    want |= 1 << (19 if ENV('D6_DELOLD', '0') == '1' else 18)
    want |= 1 << int(ENV('D6_SMBIT', '8'))
    if bits != want:
        t.fail("aca_bits %#x, want %#x" % (bits, want))
    infmb, oddmb, storeua, tsupp, winsa, aslim = items
    if infmb is None or len(infmb) != 8:
        t.fail("ACC4IN_INFMB %r" % (infmb,))
    elif infmb[7] != 0x00060000:
        t.fail("acmi_defown %#x" % infmb[7])
    if oddmb is not None:
        t.fail("ACC4IN_ODDMB given: %r" % (oddmb,))
    if storeua != (0xc, 0x30, 0x00900000):
        t.fail("ACC4IN_STOREUA %r" % (storeua,))
    if tsupp != (0xf,):
        t.fail("ACC4IN_TSUPP %r" % (tsupp,))
    if winsa != (3, 0):
        t.fail("ACC4IN_WINSA %r" % (winsa,))
    if aslim != (1024, 1024, 0) * 3 + (0,):
        t.fail("ACC4IN_ASLIM %r" % (aslim,))


def testDefaultAll(t, env):
    """acmi_defall is what someone no ACE names is let do (8.3.15)

    FLAGS: draft06
    CODE: D6DA
    """
    _need(t, ZFS, "not ZFS")
    from xdrdef.nfs4_type import settime4, nfstime4
    RA, RACL, WA, DEL = 0x80, 0x20000, 0x100, 0x10000
    delold = ENV('D6_DELOLD', '0') == '1'
    sess = _sess(t, env)
    dh = _dir(t, env, sess)     # mode 777: anyone may add and delete there
    name = env.testname(t)
    res = _open(sess, dh, name, None, create=UNCHECKED4)
    check(res, msg="create")
    fh = res.resarray[-1].object
    close_file(sess, fh, stateid=res.resarray[-2].stateid)
    # Only OWNER@: no ACE names uid 1111.
    check(_set(sess, fh, {FATTR4_ACL: [OWNER]}))
    c2 = env.cred2
    got = 0
    r = sess.compound([op.putfh(fh), op.getattr(nfs4lib.list2bitmap(
        [FATTR4_MODE, FATTR4_SIZE]))], credinfo=c2)
    got |= RA if r.status == NFS4_OK else 0
    r = sess.compound([op.putfh(fh), op.getattr(nfs4lib.list2bitmap(
        [FATTR4_ACL]))], credinfo=c2)
    got |= RACL if r.status == NFS4_OK else 0
    r = _set(sess, fh, {FATTR4_TIME_MODIFY_SET: settime4(
        SET_TO_CLIENT_TIME4, nfstime4(1000000000, 0))}, cred=c2)
    got |= WA if r.status == NFS4_OK else 0
    # With acl_delete_old the directory alone lets it go: not the target's.
    measured = RA | RACL | WA | (0 if delold else DEL)
    if not delold:
        r = sess.compound([op.putfh(dh), op.remove(name)], credinfo=c2)
        got |= DEL if r.status == NFS4_OK else 0
    print("D6DA measured %#x of %#x" % (got, measured))
    if not CHOICE:
        return
    c, items = _choice(sess, env.c1.homedir)
    defall = items[0][6]
    print("D6DA defall %#x" % defall)
    if defall & measured != got:
        t.fail("acmi_defall %#x, measured %#x of %#x" % (defall, got,
                                                         measured))
    # SYNCHRONIZE and the rest are not measured: none is claimed.
    if defall & ~(RA | RACL | WA | DEL):
        t.fail("acmi_defall %#x has bits not measured" % defall)


def testChoiceReadOnly(t, env):
    """A SETATTR of ACL_Choice: NFS4ERR_INVAL (RFC 8881 5.5)

    FLAGS: draft06
    CODE: D6CH3
    """
    _need(t, CHOICE and ZFS, "ACL_Choice not offered")
    sess = _sess(t, env)
    fh = _file(t, env, sess)
    n = int(ENV('D6_CHOICE_ATTR', '94'))
    res = _set(sess, fh, fattr4(1 << n, b'\0' * 12))
    _status(t, res, [NFS4ERR_INVAL], "SETATTR of ACL_Choice")


def testTooBig(t, env):
    """More ACEs than can be stored: ACLST_TOOBIG with ACL_Choice (5.3)

    FLAGS: draft06
    CODE: D6ER1
    """
    _need(t, ZFS, "not ZFS")
    from xdrdef.nfs4_type import channel_attrs4
    # A session whose requests can carry 1025 ACEs.
    c = env.c1.new_client(env.testname(t))
    sess = c.create_session(fore_attrs=channel_attrs4(0, 1 << 20, 1 << 20,
                                                      8192, 16, 8, []))
    sess.compound([op.reclaim_complete(FALSE)])
    fh = _file(t, env, sess)
    acl = [OWNER] + [nfsace4(ALLOW, 0, 1, b'%i' % (2000 + i))
                     for i in range(1024)]
    res = _set(sess, fh, {FATTR4_ACL: acl})
    print("D6ER1 status %s" % res.status)
    _status(t, res, [ACLST_TOOBIG] if CHOICE else [NFS4ERR_FBIG], "1025 ACEs")
    res = _set(sess, fh, {FATTR4_ACL: acl[:1024]})
    print("D6ER1 1024: %s" % res.status)
    _status(t, res, [NFS4_OK], "1024 ACEs")


def testUnsupported(t, env):
    """A type or a mask bit defined and not supported: ATTRNOTSUPP (5.8)

    FLAGS: draft06
    CODE: D6ER2
    """
    _need(t, ZFS, "not ZFS")
    sess = _sess(t, env)
    fh = _file(t, env, sess)
    for what, ace in (("type 4", nfsace4(4, 0, 1, b'EVERYONE@')),
                      ("WRITE_RETENTION", nfsace4(ALLOW, 0, 0x200, b'EVERYONE@')),
                      ("WRITE_RETENTION_HOLD",
                       nfsace4(ALLOW, 0, 0x400, b'EVERYONE@'))):
        res = _set(sess, fh, {FATTR4_ACL: [OWNER, ace]})
        _status(t, res, [NFS4ERR_ATTRNOTSUPP], what)
    res = _set(sess, fh, {FATTR4_ACL: [OWNER, nfsace4(ALLOW, 0, 0x01000000,
                                                       b'EVERYONE@')]})
    _status(t, res, [NFS4ERR_INVAL], "an undefined mask bit")


def _trivial(t, aces, what):
    whos = [a[3] for a in aces]
    if not aces or set(whos) - {b'OWNER@', b'GROUP@', b'EVERYONE@'} or \
       b'EVERYONE@' not in whos:
        t.fail("%s: %r" % (what, aces))


def testEmpty(t, env):
    """An empty ACL is no ACL: the mode decides (5.2)

    FLAGS: draft06
    CODE: D6E1
    """
    _need(t, ZFS, "not ZFS")
    sess = _sess(t, env)
    fh = _file(t, env, sess)
    check(_set(sess, fh, {FATTR4_ACL: [OWNER, nfsace4(ALLOW, 0, 1, b'2003'),
                                       EVERY]}))
    check(_set(sess, fh, {FATTR4_ACL: []}), msg="SETATTR of an empty acl")
    a = _aces(_get(sess, fh, FATTR4_ACL))
    print("D6E1 acl after the empty one: %r" % a)
    _trivial(t, a, "acl")
    check(_set(sess, fh, {FATTR4_ACL: [OWNER, nfsace4(ALLOW, 0, 1, b'2003'),
                                       EVERY]}))
    check(_set(sess, fh, {FATTR4_DACL: nfsacl41(0, [])}),
          msg="SETATTR of an empty dacl")
    _trivial(t, _aces(_get(sess, fh, FATTR4_ACL)), "after the empty dacl")


def testDaclFlags(t, env):
    """dacl and sacl; the acl sets PROTECTED (8.2.3, L4621)

    FLAGS: draft06
    CODE: D6D1
    """
    _need(t, ZFS, "not ZFS")
    sess = _sess(t, env)
    fh = _file(t, env, sess)
    d = _get(sess, fh, FATTR4_DACL)
    print("D6D1 new file: dacl flag %#x" % d.na41_flag)
    if not d.na41_flag & 4:
        t.fail("a new file's dacl has no DEFAULTED (10.10, L9438)")
    check(_set(sess, fh, {FATTR4_DACL: nfsacl41(1, [OWNER, EVERY])}))
    d = _get(sess, fh, FATTR4_DACL)
    if d.na41_flag != 1 or _aces(d.na41_aces) != _aces([OWNER, EVERY]):
        t.fail("dacl read back %#x %r" % (d.na41_flag, _aces(d.na41_aces)))
    check(_set(sess, fh, {FATTR4_ACL: [OWNER, EVERY]}))
    d = _get(sess, fh, FATTR4_DACL)
    if d.na41_flag != 3:
        t.fail("dacl flag after a SETATTR of acl %#x, want 3" % d.na41_flag)
    au = nfsace4(AUDIT, 0x30, 1, b'EVERYONE@')
    check(_set(sess, fh, {FATTR4_SACL: nfsacl41(0, [au])}))
    s = _get(sess, fh, FATTR4_SACL)
    if _aces(s.na41_aces) != _aces([au]):
        t.fail("sacl %r" % _aces(s.na41_aces))
    if _aces([au])[0] not in _aces(_get(sess, fh, FATTR4_ACL)):
        t.fail("the AUDIT ACE is not in the acl")
    if _aces(_get(sess, fh, FATTR4_DACL).na41_aces) != _aces([OWNER, EVERY]):
        t.fail("the sacl changed the dacl")
    check(_set(sess, fh, {FATTR4_SACL: nfsacl41(0, [])}))
    if _get(sess, fh, FATTR4_SACL).na41_aces:
        t.fail("an empty sacl left ACEs")
    res = _set(sess, fh, {FATTR4_ACL: [OWNER],
                          FATTR4_DACL: nfsacl41(0, [OWNER])})
    _status(t, res, [NFS4ERR_ATTRNOTSUPP], "acl and dacl together (10.6)")


def testMaskBits(t, env):
    """The three new mask bits are kept; SACL_ACCESS is for AUDIT/ALARM

    FLAGS: draft06
    CODE: D6M1
    """
    _need(t, ZFS, "not ZFS")
    sess = _sess(t, env)
    fh = _file(t, env, sess)
    x = nfsace4(ALLOW, 0, 0x00600001, b'2003')
    check(_set(sess, fh, {FATTR4_ACL: [OWNER, x]}))
    if _aces([x])[0] not in _aces(_get(sess, fh, FATTR4_ACL)):
        t.fail("READ_EXT_ATTRS|WRITE_EXT_ATTRS not kept")
    res = _set(sess, fh, {FATTR4_ACL: [OWNER, nfsace4(ALLOW, 0, 0x00800000,
                                                       b'2003')]})
    _status(t, res, [NFS4ERR_INVAL], "SACL_ACCESS in an ALLOW (8.3.12)")
    au = nfsace4(AUDIT, 0x10, 0x00800000, b'2003')
    check(_set(sess, fh, {FATTR4_ACL: [OWNER, au]}),
          msg="SACL_ACCESS in an AUDIT")


def testInherited(t, env):
    """INHERITED_ACE in the acl attribute is cleared, not refused (8.4.1)

    FLAGS: draft06
    CODE: D6F1
    """
    _need(t, ZFS, "not ZFS")
    sess = _sess(t, env)
    fh = _file(t, env, sess)
    check(_set(sess, fh, {FATTR4_ACL: [OWNER,
                                       nfsace4(ALLOW, 0x80, 1, b'2003')]}))
    for a in _aces(_get(sess, fh, FATTR4_ACL)):
        if a[1] & 0x80:
            t.fail("the acl returns %r" % (a,))


def testInheritFlags(t, env):
    """Flags that mean nothing are an error (8.4.1, L7823-7832)

    FLAGS: draft06
    CODE: D6F2
    """
    _need(t, ZFS, "not ZFS")
    sess = _sess(t, env)
    fh = _file(t, env, sess)
    for f in (1, 2, 4, 8):
        res = _set(sess, fh, {FATTR4_ACL: [OWNER,
                                           nfsace4(ALLOW, f, 1, b'2003')]})
        _status(t, res, [NFS4ERR_INVAL], "flag %#x on a file" % f)
    dh = _dir(t, env, sess)
    res = _set(sess, dh, {FATTR4_ACL: [OWNER, nfsace4(ALLOW, 8, 1, b'2003')]})
    _status(t, res, [NFS4ERR_INVAL], "INHERIT_ONLY alone on a directory")
    check(_set(sess, dh, {FATTR4_ACL: [OWNER, nfsace4(ALLOW, 9, 1, b'2003')]}),
          msg="FILE_INHERIT|INHERIT_ONLY on a directory")


AUTHWHO = [b'INTERACTIVE@', b'NETWORK@', b'DIALUP@', b'BATCH@',
           b'ANONYMOUS@', b'AUTHENTICATED@', b'SERVICE@']


def testAuthWho(t, env):
    """The seven who of 8.4.3 that are not kept: NFS4ERR_BADOWNER

    FLAGS: draft06
    CODE: D6W1
    """
    sess = _sess(t, env)
    fh = _file(t, env, sess)
    xs = _xsess(t, env) if XDACL else None
    for w in AUTHWHO:
        res = _set(sess, fh, {FATTR4_ACL: [OWNER, nfsace4(ALLOW, 0, 1, w)]})
        _status(t, res, [NFS4ERR_BADOWNER], w.decode())
        if XDACL:
            res = _set(xs, fh, fattr4_xdacl(nfsacl41(0, [OWNER,
                                    nfsace4(ALLOW, 0, 1, w)])))
            _status(t, res, [NFS4ERR_BADOWNER], w.decode() + " in the dacl, new session")


def fattr4_xdacl(v):
    return {XDACL_ATTR: v}


def testUnknownName(t, env):
    """A name with no id where only ids are kept: NFS4ERR_BADOWNER

    FLAGS: draft06
    CODE: D6W2
    """
    _need(t, ZFS, "not ZFS")
    sess = _sess(t, env)
    fh = _file(t, env, sess)
    res = _set(sess, fh, {FATTR4_ACL: [OWNER, nfsace4(ALLOW, 0, 1,
                                                       b'nosuch@nowhere.invalid')]})
    _status(t, res, [NFS4ERR_BADOWNER], "an unknown name")


CO = b'CREATOR_OWNER@'
CG = b'CREATOR_GROUP@'


def testCreatorSet(t, env):
    """CREATOR_OWNER@ and CREATOR_GROUP@: inherit-only, new sessions only

    FLAGS: draft06
    CODE: D6W3
    """
    _need(t, ZFS and XDACL, "not ZFS with the flag")
    sess = _xsess(t, env)
    old = _sess(t, env)
    dh = _dir(t, env, sess)
    for w in (CO, CG):
        res = _set(old, dh, {FATTR4_ACL: [OWNER, nfsace4(ALLOW, 0xb, 3, w)]})
        _status(t, res, [NFS4ERR_BADOWNER], w.decode() + " in an old acl")
        res = _set(sess, dh, fattr4_xdacl(nfsacl41(0, [OWNER,
                                          nfsace4(ALLOW, 3, 3, w)])))
        _status(t, res, [NFS4ERR_INVAL], w.decode() + " in effect (L8018)")
    check(_set(sess, dh, fattr4_xdacl(nfsacl41(0, [OWNER,
                nfsace4(ALLOW, 0xb, 3, CO), nfsace4(ALLOW, 0xb, 1, CG)]))))
    got = _aces(_get(sess, dh, XDACL_ATTR).na41_aces)
    print("D6W3 %r" % got)
    if (ALLOW, 0xb, 3, CO) not in got or (ALLOW, 0xb, 1, CG) not in got:
        t.fail("xdacl %r" % got)


def testCreatorInherit(t, env):
    """A CREATOR_OWNER@ ACE goes down as the creator's (8.4.3)

    FLAGS: draft06
    CODE: D6W4
    """
    _need(t, ZFS and XDACL, "not ZFS with the flag")
    sess = _xsess(t, env)
    dh = _dir(t, env, sess)
    check(_set(sess, dh, fattr4_xdacl(nfsacl41(0, [OWNER,
        nfsace4(ALLOW, 3, 0x001200a7, b'EVERYONE@'),
        nfsace4(ALLOW, 0xb, 0x00000003, CO)]))))
    name = env.testname(t)
    # No mode: a mode would be a chmod after the inheritance (10.10).
    res = _open(sess, dh, name, env.cred2, create=UNCHECKED4, attrs={})
    check(res, msg="create as uid 1111")
    fh = res.resarray[-1].object
    got = _aces(_get(sess, fh, XDACL_ATTR).na41_aces)
    print("D6W4 file %r" % got)
    if (ALLOW, 0x80, 3, U2) not in got:
        t.fail("the file has no ACE for its creator: %r" % got)
    if any(a[3] == CO for a in got):
        t.fail("the file has CREATOR_OWNER@")
    res = sess.compound([op.putfh(dh), op.create(createtype4(NF4DIR),
                         name + b'd', {}),
                         op.getfh()], credinfo=env.cred2)
    check(res, msg="mkdir as uid 1111")
    got = _aces(_get(sess, res.resarray[-1].object, XDACL_ATTR).na41_aces)
    print("D6W4 dir %r" % got)
    if (ALLOW, 0x80, 3, U2) not in got or (ALLOW, 0x8b, 3, CO) not in got:
        t.fail("the directory %r" % got)


def testModeSetMasked(t, env):
    """mode_set_masked (RFC 8881 6.2.5, draft 10.7.1)

    FLAGS: draft06
    CODE: D6S1
    """
    sess = _sess(t, env)
    s = _get(sess, env.c1.homedir, FATTR4_SUPPORTED_ATTRS)
    if not s & (1 << FATTR4_MODE_SET_MASKED):
        t.fail("mode_set_masked not in supported_attrs")
    fh = _file(t, env, sess)
    named = nfsace4(ALLOW, 0, 1, b'2003')
    if ZFS:
        check(_set(sess, fh, {FATTR4_ACL: [OWNER, named, EVERY]}))
    check(_set(sess, fh, {FATTR4_MODE_SET_MASKED: mode_masked4(0o4000,
                                                               0o4000)}),
          msg="setuid alone")
    m = _get(sess, fh, FATTR4_MODE)
    if m & 0o7777 != 0o4000 | (m & 0o777):
        t.fail("mode %o" % m)
    if not m & 0o4000:
        t.fail("setuid not set: %o" % m)
    if ZFS and _aces([named])[0] not in _aces(_get(sess, fh, FATTR4_ACL)):
        t.fail("the ACL changed though the nine bits did not")
    check(_set(sess, fh, {FATTR4_MODE_SET_MASKED: mode_masked4(0o640,
                                                               0o777)}))
    m = _get(sess, fh, FATTR4_MODE)
    if m & 0o7777 != 0o4640:
        t.fail("mode %o, want 4640" % m)
    res = _set(sess, fh, {FATTR4_MODE: 0o644,
                          FATTR4_MODE_SET_MASKED: mode_masked4(0, 0o7)})
    _status(t, res, [NFS4ERR_INVAL], "mode and mode_set_masked")
    res = _set(sess, fh, {FATTR4_MODE_SET_MASKED: mode_masked4(0o10000, 0)})
    _status(t, res, [NFS4ERR_INVAL], "an undefined bit")
    res = create_file(sess, env.testname(t) + b"c",
                      attrs={FATTR4_MODE_SET_MASKED: mode_masked4(0o600,
                                                                  0o777)})
    _status(t, res, [NFS4ERR_INVAL], "mode_set_masked in a create")


def testExclusive(t, env):
    """After EXCLUSIVE4 the owner's SETATTR of the ACL (10.10, L9423)

    FLAGS: draft06
    CODE: D6X1
    """
    _need(t, ZFS and XDACL, "not ZFS with the flag")
    sess = _xsess(t, env)
    dh = _dir(t, env, sess)
    # OWNER_RIGHTS@ goes down and takes write_acl from the owner.
    check(_set(sess, dh, fattr4_xdacl(nfsacl41(0, [OWNER,
        nfsace4(ALLOW, 3, 0x001200a7, b'EVERYONE@'),
        nfsace4(ALLOW, 3, 0x00000003, b'OWNER_RIGHTS@')]))))
    res = _open(sess, dh, env.testname(t), env.cred2, create=EXCLUSIVE4,
                verf=b'12345678')
    check(res, msg="EXCLUSIVE4 create as uid 1111")
    fh = res.resarray[-1].object
    res = _set(sess, fh, {FATTR4_ACL: [OWNER, EVERY]}, cred=env.cred2)
    _status(t, res, [NFS4_OK] if EXCLACL else [NFS4ERR_PERM, NFS4ERR_ACCESS],
            "the owner's SETATTR of acl after EXCLUSIVE4")


def testWriteAttributes(t, env):
    """WRITE_ATTRIBUTES sets the times, to the server's too (8.3.9)

    FLAGS: draft06
    CODE: D6T1
    """
    _need(t, ZFS, "not ZFS")
    sess = _sess(t, env)
    fh = _file(t, env, sess)
    from xdrdef.nfs4_type import settime4, nfstime4
    now = settime4(SET_TO_SERVER_TIME4)
    then = settime4(SET_TO_CLIENT_TIME4, nfstime4(1000000000, 0))
    check(_set(sess, fh, {FATTR4_ACL: [OWNER, EVERY]}))
    for what, st in (("to the server's time", now), ("to a time", then)):
        res = _set(sess, fh, {FATTR4_TIME_MODIFY_SET: st}, cred=env.cred2)
        _status(t, res, [NFS4ERR_ACCESS, NFS4ERR_PERM],
                "without write_attributes, " + what)
    check(_set(sess, fh, {FATTR4_ACL: [OWNER,
                                       nfsace4(ALLOW, 0, 0x00000100, U2),
                                       EVERY]}))
    for what, st in (("to the server's time", now), ("to a time", then)):
        res = _set(sess, fh, {FATTR4_TIME_MODIFY_SET: st}, cred=env.cred2)
        _status(t, res, [NFS4_OK], "with write_attributes, " + what)


def testAppend(t, env):
    """APPEND_DATA without WRITE_DATA: at the end only (8.3.6)

    FLAGS: draft06
    CODE: D6A1
    """
    _need(t, ZFS, "not ZFS")
    sess = _sess(t, env)
    fh = _file(t, env, sess)
    check(write_file(sess, fh, b'0123456789'))
    check(_set(sess, fh, {FATTR4_ACL: [OWNER,
        nfsace4(ALLOW, 0, 0x00120085, U2), EVERY]}))
    hd = sess.compound(use_obj(env.c1.homedir) + [op.getfh()])
    check(hd)
    res = _open(sess, hd.resarray[-1].object, env.testname(t), env.cred2,
                access=OPEN4_SHARE_ACCESS_WRITE)
    check(res, msg="OPEN for write with append_data only (L5302)")
    sid = res.resarray[-2].stateid
    for off, want in ((0, NFS4ERR_ACCESS), (10, NFS4_OK), (100, NFS4ERR_ACCESS)):
        res = sess.compound([op.putfh(fh), op.write(sid, off, FILE_SYNC4,
                             b'x')], credinfo=env.cred2)
        _status(t, res, [want], "WRITE at %i" % off)


def testIdentifierGroup(t, env):
    """A user with IDENTIFIER_GROUP is a group of one (8.4.1, L7732)

    FLAGS: draft06
    CODE: D6I1
    """
    _need(t, ZFS and IDNAME, "no name that is only a user")
    sess = _sess(t, env)
    fh = _file(t, env, sess)
    res = _set(sess, fh, {FATTR4_ACL: [OWNER,
                                       nfsace4(ALLOW, 0x40, 1, IDNAME.encode())]})
    print("D6I1 status %s" % res.status)
    check(res, msg="the user with IDENTIFIER_GROUP")
    got = _aces(_get(sess, fh, FATTR4_ACL))
    print("D6I1 %r" % got)
