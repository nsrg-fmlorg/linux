# nsmount.py <source> <target>: an NFSv4 mount whose idmapper works in a user
# namespace with the ids 0 to 999 only.  The namespace opens the filesystem
# context, and root outside of it creates the mount.
import ctypes, os, socket, sys
libc = ctypes.CDLL(None, use_errno=True)
FSOPEN, FSCONFIG, FSMOUNT, MOVE_MOUNT = 430, 431, 432, 429
SET_FLAG, SET_STRING, CREATE = 0, 1, 6
NEWNS, NEWUSER = 0x20000, 0x10000000

def check(what, r, fd=None):
    if r >= 0:
        return r
    e = ctypes.get_errno()
    if fd is not None:
        try:
            print(os.read(fd, 512).decode())
        except OSError:
            pass
    sys.exit('FAIL: nsmount: %s: %s' % (what, os.strerror(e)))

a, b = socket.socketpair()
pid = os.fork()
if pid == 0:
    check('unshare', libc.unshare(NEWUSER | NEWNS))
    b.send(b'u')
    b.recv(1)
    socket.send_fds(b, [b'f'], [check('fsopen', libc.syscall(FSOPEN, b'nfs', 0))])
    b.recv(1)
    os._exit(0)
b.close()
a.recv(1)
for m in ('uid_map', 'gid_map'):
    with open('/proc/%d/%s' % (pid, m), 'w') as f:
        f.write('0 0 1000')
a.send(b'm')
fd = socket.recv_fds(a, 1, 1)[1][0]
for k, v in (('source', sys.argv[1]), ('vers', '4.2'), ('proto', 'tcp'),
             ('addr', '127.0.0.1'), ('clientaddr', '127.0.0.1')):
    check(k, libc.syscall(FSCONFIG, fd, SET_STRING, k.encode(), v.encode(), 0), fd)
check('nosharecache', libc.syscall(FSCONFIG, fd, SET_FLAG, b'nosharecache', None, 0), fd)
check('create', libc.syscall(FSCONFIG, fd, CREATE, None, None, 0), fd)
m = check('fsmount', libc.syscall(FSMOUNT, fd, 0, 0), fd)
check('move_mount', libc.syscall(MOVE_MOUNT, m, b'', -100, sys.argv[2].encode(), 4))
a.send(b'x')
os.waitpid(pid, 0)
