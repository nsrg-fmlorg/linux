# The same DENY in the security descriptor of a CREATE request.
import os, subprocess, sys
from samba import credentials, ntstatus, NTSTATUSError
from samba.dcerpc import security
from samba.ndr import ndr_pack
from samba.samba3 import libsmb_samba_internal as libsmb, param

dom, base = sys.argv[1:3]
dirs = dict(n='m/n', x='m/x', p='p/a', px='p/b', q='q/a', qx='q/b')
lp = param.get_context()
lp.load('/etc/samba/smb.conf')
creds = credentials.Credentials()
creds.guess(lp)
creds.set_username('own')
creds.set_password('pw')
creds.set_kerberos_state(credentials.DONT_USE_KERBEROS)
rest = f'(A;;FA;;;{dom}-3000)(A;;FR;;;WD)'
cases = (('control', rest), ('no id', '(D;;FA;;;S-1-5-21-1-2-3-1000)' + rest),
         ('bob', f'(D;;FA;;;{dom}-3002)' + rest))
left = lost = gone = again = 0
bad = 'D:(D;;FA;;;S-1-5-21-1-2-3-1000)' + rest


def create(share, name, sddl=None, disposition=2, options=0):
    ctx = {}
    if sddl:
        sd = ndr_pack(security.descriptor.from_sddl(sddl, security.dom_sid(dom)))
        ctx = dict(CreateContexts=[(b'SecD', sd)])
    try:
        conn = libsmb.Conn('127.0.0.1', share, lp, creds)
        ret = conn.create_ex(name, DesiredAccess=0x001f01ff, ShareAccess=7, CreateOptions=options,
                             CreateDisposition=disposition, **ctx)
        conn.close(ret[0])
        return 'created'
    except NTSTATUSError as e:
        return e.args[1][:60]


print('== DENY in a CREATE request')
for s, d in dirs.items():
    for i, (title, aces) in enumerate(cases):
        name = f'cr{i}'
        path = f'{base}/{d}/{name}'
        res = create(s, name, 'D:' + aces)
        there = os.path.exists(path)
        bob = subprocess.run(['smbclient', f'//127.0.0.1/{s}', '-m', 'SMB3', '-U', 'bob%pw', '-c',
                              f'get {name} {base}/got'], capture_output=True, text=True)
        read = 'NT_STATUS' not in bob.stdout + bob.stderr
        mode = oct(os.stat(path).st_mode & 0o777) if there else 'no file'
        left += res != 'created' and there
        lost += title == 'bob' and res == 'created' and read
        print(f'   {s}, {title}: {res}; {mode}; bob {"r" if read else "-"}')
print(f'RESULT create: DENY bob lost {lost}, failed but file left {left}')
print('== after a refused CREATE')
for s, d in dirs.items():
    path = f'{base}/{d}'
    res = create(s, 'dir', bad, options=1)
    left += res != 'created' and os.path.exists(f'{path}/dir')
    # The same name must be free, and a file that was there must stay
    first, retry = create(s, 'again', bad), create(s, 'again')
    again += first != 'created' and retry != 'created'
    with open(f'{path}/old', 'w') as f:
        f.write('secret')
    os.chown(f'{path}/old', 3000, 4000)
    old = [create(s, 'old', bad, n) for n in (3, 2, 5)]
    gone += not os.path.exists(f'{path}/old')
    print(f'   {s}: directory {res}; file {first}, again {retry}; there already {old}')
print(f'RESULT refused CREATE: left {left}, name not free {again}, old file gone {gone}')
