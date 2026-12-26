# The same DENY in the security descriptor of a CREATE request.
import os, subprocess, sys
from samba import credentials, ntstatus, NTSTATUSError
from samba.dcerpc import security
from samba.ndr import ndr_pack
from samba.param import LoadParm
from samba.samba3 import libsmb_samba_internal as libsmb

dom, base = sys.argv[1:3]
dirs = dict(n='m/n', x='m/x', p='p/a', px='p/b', q='q/a', qx='q/b')
lp = LoadParm()
lp.load_default()
creds = credentials.Credentials()
creds.guess(lp)
creds.set_username('own')
creds.set_password('pw')
creds.set_kerberos_state(credentials.DONT_USE_KERBEROS)
rest = f'(A;;FA;;;{dom}-3000)(A;;FR;;;WD)'
cases = (('control', rest), ('no id', '(D;;FA;;;S-1-5-21-1-2-3-1000)' + rest),
         ('bob', f'(D;;FA;;;{dom}-3002)' + rest))
left = lost = 0
print('== DENY in a CREATE request')
for s, d in dirs.items():
    for i, (title, aces) in enumerate(cases):
        name = f'cr{i}'
        path = f'{base}/{d}/{name}'
        sd = ndr_pack(security.descriptor.from_sddl('D:' + aces, security.dom_sid(dom)))
        try:
            conn = libsmb.Conn('127.0.0.1', s, lp, creds)
            ret = conn.create_ex(name, DesiredAccess=0x001f01ff, ShareAccess=7,
                                 CreateDisposition=2, CreateContexts=[(b'SecD', sd)])
            conn.close(ret[0])
            res = 'created'
        except NTSTATUSError as e:
            res = e.args[1][:60]
        there = os.path.exists(path)
        bob = subprocess.run(['smbclient', f'//127.0.0.1/{s}', '-m', 'SMB3', '-U', 'bob%pw', '-c',
                              f'get {name} {base}/got'], capture_output=True, text=True)
        read = 'NT_STATUS' not in bob.stdout + bob.stderr
        mode = oct(os.stat(path).st_mode & 0o777) if there else 'no file'
        left += res != 'created' and there
        lost += title == 'bob' and res == 'created' and read
        print(f'   {s}, {title}: {res}; {mode}; bob {"r" if read else "-"}')
print(f'RESULT create: DENY bob lost {lost}, failed but file left {left}')
