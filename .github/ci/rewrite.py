#!/usr/bin/env python3
# Pass a TCP connection on, and change one number in what the server sends to
# another of the same length.
import socket, sys, threading

old, new = sys.argv[1].encode(), sys.argv[2].encode()
assert len(old) == len(new)

def full(s, n):
    b = b''
    while len(b) < n:
        d = s.recv(n - len(b))
        if not d:
            sys.exit()
        b += d
    return b

def pump(a, b, change):
    while True:
        h = full(a, 4)          # RFC 5531 11: record marking
        r = full(a, int.from_bytes(h, 'big') & 0x7fffffff)
        b.sendall(h + (r.replace(old, new) if change else r))

l = socket.create_server(('127.0.0.1', 2050))
while True:
    c, _ = l.accept()
    s = socket.create_connection(('127.0.0.1', 2049))
    threading.Thread(target=pump, args=(c, s, False), daemon=True).start()
    threading.Thread(target=pump, args=(s, c, True), daemon=True).start()
