# Raw NFSv4 requests with pynfs, for what the Linux client cannot send or show.
import os, sys
sys.path.insert(0, os.getcwd())
import use_local
import nfs4lib, nfs4client, nfs_ops
from rpc.security import AuthSys
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import *
op = nfs_ops.NFS4ops()
ACL, SUPP, ASUP, OWNER, DACL, SACL, EXCL, TRUE = 12, 0, 13, 36, 58, 59, 75, 89
nfs4lib.bitnum2unpacker[TRUE] = 'unpack_uint'

def session(name, uid=0, gid=0):
    c = nfs4client.NFS4Client('127.0.0.1', 2049, minorversion=2)
    c.set_cred(AuthSys().init_cred(uid=uid, gid=gid, name=b'ci'))
    return c.new_client_session(name)
def ok(d, v):
    print(('PASS: ' if v else 'FAIL: ') + d, flush=True)
def st(res):
    return nfsstat4.get(res.status, res.status)
def want(d, r, *codes):
    ok('%s: %s' % (d, st(r)), r.status in codes)
def path(p):
    return [op.putrootfh()] + [op.lookup(x) for x in p]
def setattr_(s, p, d):
    return s.compound(path(p) + [op.setattr(stateid4(0, b'\0' * 12), d)])
def getattr_(s, p, bits):
    return s.compound(path(p) + [op.getattr(nfs4lib.list2bitmap(bits))])
def attrs(r):
    return r.resarray[-1].obj_attributes if r.status == 0 else {}
