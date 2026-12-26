"""ksmbd: read the DACL of a file that has only a mode, and set it unchanged."""
import os, stat, sys
from samba import credentials, NTSTATUSError
from samba.dcerpc import security
from samba.samba3 import libsmb_samba_internal as libsmb, param

base = sys.argv[1]
lp = param.get_context()
lp.load('/etc/samba/smb.conf')
creds = credentials.Credentials()
creds.guess(lp)
creds.set_username('own')
creds.set_password('pw')
creds.set_kerberos_state(credentials.DONT_USE_KERBEROS)
conn = libsmb.Conn('127.0.0.1', 'n', lp, creds)
info = security.SECINFO_DACL
for kind in ('file', 'dir'):
    n = wide = narrow = acl = err = 0
    for u in (4, 5, 6, 7):
        for g in (0, 1, 4, 6, 7):
            for o in (0, 1, 4, 6, 7):
                mode = u << 6 | g << 3 | o
                name = f'{kind}{mode:o}'
                path = f'{base}/m/n/{name}'
                if kind == 'dir':
                    os.mkdir(path)
                else:
                    open(path, 'w').close()
                os.chown(path, 3000, 4000)
                os.chmod(path, mode)
                n += 1
                try:
                    conn.set_acl(name, conn.get_acl(name, info), info)
                except NTSTATUSError as e:
                    err += 1
                    print('  ', name, e.args[1])
                    continue
                now = stat.S_IMODE(os.stat(path).st_mode)
                wide += bool(now & ~mode)
                narrow += bool(mode & ~now)
                acl += any(x.startswith('system.posix_acl') for x in os.listxattr(path))
                if now != mode:
                    print(f'   {kind} {mode:o} -> {now:o}')
    print(f'RESULT modes, {kind}: {n}, wider {wide}, narrower {narrow}, ACL added {acl}, failed {err}')
