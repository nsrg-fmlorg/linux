# Set ACLs over SMB in the given order and show the POSIX ACL.
import os, subprocess, sys
from samba.credentials import Credentials
from samba.dcerpc import security
from samba.samba3 import libsmb_samba_internal as libsmb
from samba.samba3 import param
name, share = sys.argv[1:3]
lp = param.get_context(); lp.load(sys.argv[3])
creds = Credentials(); creds.guess(lp); creds.set_username('own'); creds.set_password('pw'); creds.set_domain('WORKGROUP')
c = libsmb.Conn('127.0.0.1', 'posix', lp=lp, creds=creds)
info = security.SECINFO_OWNER | security.SECINFO_GROUP | security.SECINFO_DACL
tests = (
    ('creator group', '(A;;FA;;;{o})(A;OICIIO;FA;;;CG)(D;OICI;FW;;;{o})(A;OICI;FA;;;{o})'),
    ('0705', '(A;;FA;;;{o})(D;;FRFX;;;{g})(A;;FRFX;;;WD)'),
    ('inherited', '(A;;FA;;;{o})(A;;FR;;;{g})(D;OICIID;FRFW;;;{g})(A;OICIID;FA;;;{g})(A;OICIID;FR;;;WD)'),
)
for i, (what, sddl) in enumerate(tests):
    d = 'd%d' % i
    c.mkdir(d)
    sd = c.get_acl(d, info)
    s = 'D:' + sddl.format(o=sd.owner_sid, g=sd.group_sid)
    new = security.descriptor.from_sddl(s, security.dom_sid('S-1-5-21-1-2-3'))
    try:
        c.set_acl(d, new, security.SECINFO_DACL); r = 'ok'
    except Exception as e:
        r = str(e)
    acl = subprocess.run(['getfacl', '-cEn', '-p', share + '/' + d], capture_output=True, text=True).stdout
    print('RESULT %s %s: %s: %s' % (name, what, r, ' '.join(acl.split())))
