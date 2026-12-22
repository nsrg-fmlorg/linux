#!/usr/bin/env python3
# 2026-12-11.  ip link add ... type geneve ... gro-hint, for an iproute2 that
# does not know the attribute yet (IFLA_GENEVE_GRO_HINT, 16).
# usage: mkgeneve.py NAME VNI REMOTE|external PORT
import socket, struct, sys


def nla(t, payload):
    n = 4 + len(payload)
    return struct.pack("HH", n, t) + payload + b"\0" * ((4 - n % 4) % 4)


name, vni, remote, port = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
data = nla(1, struct.pack("I", vni))
data += nla(6, b"") if remote == "external" else nla(2, socket.inet_aton(remote))
data += nla(5, struct.pack("!H", port)) + nla(16, b"")
msg = struct.pack("BBHiII", 0, 0, 0, 0, 0, 0) + nla(3, name.encode() + b"\0") + \
    nla(18, nla(1, b"geneve\0") + nla(2, data))
s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
s.bind((0, 0))
s.send(struct.pack("IHHII", 16 + len(msg), 16, 0x1 | 0x4 | 0x200 | 0x400, 1, 0) + msg)
r = s.recv(65536)
ln, typ, fl, seq, pid, err = struct.unpack("IHHIIi", r[:20])
if typ == 2 and err:
    print("mkgeneve: error %d" % -err)
    sys.exit(1)
