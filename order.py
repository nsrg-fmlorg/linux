# Send DACLs in the order that is given here; smbcacls sorts them.
import sys
from samba import credentials, NTSTATUSError
from samba.dcerpc import security
from samba.samba3 import param as s3param
from samba.samba3 import libsmb_samba_internal as libsmb
lp = s3param.get_context(); lp.load(sys.argv[1])
c = credentials.Credentials(); c.guess(lp); c.set_username('own'); c.set_password('pw')
conn = libsmb.Conn('127.0.0.1', sys.argv[2], lp, c)
fnum = conn.create(sys.argv[3], DesiredAccess=0x60080, ShareAccess=7, CreateDisposition=1)
sd = conn.get_sd(fnum, 7); own = sd.owner_sid
aces = {'A': (0, own, 0x1f01ff), 'D': (1, security.dom_sid('S-1-22-2-4000'), 0x9), 'E': (0, security.dom_sid('S-1-1-0'), 0x1200a9)}
d = security.acl(); d.revision = 2
for k in sys.argv[4]:
    a = security.ace(); a.type, a.trustee, a.access_mask = aces[k]; d.aces = d.aces + [a]; d.num_aces += 1
n = security.descriptor(); n.type = 0x8004; n.dacl = d
try:
    conn.set_sd(fnum, n, 4); r = 'OK'
except NTSTATUSError as e:
    r = '%#x %s' % (e.args[0] & 0xffffffff, e.args[1])
print('RESULT %s %s: the server answers %s' % (sys.argv[2], sys.argv[4], r))
print([(a.type, str(a.trustee), hex(a.access_mask)) for a in conn.get_sd(fnum, 4).dacl.aces])
