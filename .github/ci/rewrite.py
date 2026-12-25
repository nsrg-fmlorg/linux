#!/usr/bin/env python3
# Pass a TCP connection on, and change one owner in what the server sends to
# another string, of any length.
import socket, struct, sys, threading

port, old = int(sys.argv[1]), sys.argv[2].encode()
# With Python's escapes, as an argument cannot hold a NUL.
new = sys.argv[3].encode().decode('unicode_escape').encode('latin-1')

def full(s, n):
    b = b''
    while len(b) < n:
        d = s.recv(n - len(b))
        if not d:
            sys.exit()
        b += d
    return b

def opaque(s):
    return struct.pack('>I', len(s)) + s + b'\0' * (-len(s) % 4)

def change(r):
    a, b = opaque(old), opaque(new)
    at = 0
    while (p := r.find(a, at)) >= 0:
        if len(a) != len(b):
            # RFC 8881 3.3.10: fattr4 is a bitmap4 and an opaque that holds
            # the attributes; that has another length now.
            for q in range(p - 4, 11, -4):
                n = struct.unpack_from('>I', r, q)[0]
                if q + 4 + n < p + len(a) or q + 4 + n > len(r):
                    continue
                if any(q - 4 * w - 4 >= 0 and
                       struct.unpack_from('>I', r, q - 4 * w - 4)[0] == w
                       for w in (2, 3)):
                    r = r[:q] + struct.pack('>I', n + len(b) - len(a)) + r[q + 4:]
                    break
            else:
                print('rewrite: no fattr4 around the owner', flush=True)
        r = r[:p] + b + r[p + len(a):]
        at = p + len(b)
    return r

def pump(a, b, f):
    while True:
        h = full(a, 4)          # RFC 5531 11: record marking
        r = f(full(a, int.from_bytes(h, 'big') & 0x7fffffff))
        b.sendall(struct.pack('>I', 0x80000000 | len(r)) + r)

l = socket.create_server(('127.0.0.1', port))
while True:
    c, _ = l.accept()
    s = socket.create_connection(('127.0.0.1', 2049))
    threading.Thread(target=pump, args=(c, s, lambda r: r), daemon=True).start()
    threading.Thread(target=pump, args=(s, c, change), daemon=True).start()
