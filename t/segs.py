#!/usr/bin/env python3
# (svcn, evcn, record) of the segments of $DATA of the files of an image, read without the kernel.
#   segs.py <image> <name>...
import os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ntfspoke import Vol, attrs

v = Vol(sys.argv[1])
for name in sys.argv[2:]:
	n, b = v.find(name); q = struct.unpack_from('<Q', b, 0x20)[0] & 0xffffffffffff; n = q or n; o = []
	for r in range(24, 4000):
		try:
			q = v.rec(r)
		except SystemExit:
			break
		if q[:4] == b'FILE' and q[0x16] & 1 and (r == n or struct.unpack_from('<Q', q, 0x20)[0] & 0xffffffffffff == n):
			o += [struct.unpack_from('<QQ', t['raw'], 0x10) + (r,) for t in attrs(q) if t['type'] == 0x80 and t['nonres']]
	print('## segments of %s: %s' % (name, sorted(o)))
