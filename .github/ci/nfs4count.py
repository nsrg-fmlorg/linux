#!/usr/bin/env python3
# Send nfsd one NFSv4.0 COMPOUND whose SETATTR carries an ACL of argv[2]
# ACEs, each the smallest nfsd's decoder allows (20 bytes on the wire), and
# print the status of the reply.  Decoding happens before any op runs, so
# the filehandle does not matter.
import socket, struct, sys

host, count = sys.argv[1], int(sys.argv[2])

def u32(v):
    return struct.pack('>I', v)

def opaque(b):
    return u32(len(b)) + b + b'\0' * (-len(b) % 4)

ace = u32(0) + u32(0) + u32(1) + opaque(b'1234')
attrs = u32(count) + ace * count
setattr = u32(34) + u32(0) + b'\0' * 12 + u32(1) + u32(1 << 12) + opaque(attrs)
args = opaque(b'') + u32(0) + u32(2) + u32(24) + setattr
cred = opaque(u32(0) + opaque(b'ci') + u32(0) + u32(0) + u32(0))
call = (u32(0x1234) + u32(0) + u32(2) + u32(100003) + u32(4) + u32(1) +
        u32(1) + cred + u32(0) + u32(0) + args)
s = socket.create_connection((host, 2049))
s.sendall(u32(0x80000000 | len(call)) + call)
buf = b''
while len(buf) < 4:
    d = s.recv(65536)
    if not d:
        break
    buf += d
if len(buf) < 4:
    print('no reply')
    sys.exit(0)
n = struct.unpack('>I', buf[:4])[0] & 0x7fffffff
while len(buf) < 4 + n:
    buf += s.recv(65536)
r = buf[4:]
# xid, REPLY, MSG_ACCEPTED, verf(flavor, len 0), SUCCESS, then COMPOUND4res
acc = struct.unpack('>I', r[20:24])[0]
status = struct.unpack('>I', r[24:28])[0] if acc == 0 else None
print('request %d bytes, accept_stat %d, compound status %s' %
      (len(call), acc, status))
