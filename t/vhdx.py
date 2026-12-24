#!/usr/bin/env python3
# Write a raw volume into a detached, fully allocated VHDX: vhdx.py <vhdx> <offset in the disk> <raw>
import struct, sys, uuid

# MS-VHDX 2.2.3 region table, 2.5 BAT, 2.6 metadata
BAT, META = '2dc27766-f623-4200-9d64-115e9bfd4a08', '8b7ca206-4790-4b9a-b8fe-575f050f886e'
FILEP, SECT = 'caa16737-fa36-4d43-b3b6-33f0aa44e76b', '8141bf1d-a96f-4709-ba47-f233a8faab5f'
guid = lambda b: str(uuid.UUID(bytes_le=bytes(b)))

def table(f, at, sig, ent, n, first):
	f.seek(at); b = f.read(65536)
	assert b[:len(sig)] == sig, b[:8]
	return [b[first + i * ent:first + (i + 1) * ent] for i in range(n(b))]

with open(sys.argv[1], 'r+b') as f:
	off = int(sys.argv[2])
	reg = {guid(e[:16]): struct.unpack('<Q', e[16:24])[0] for e in table(f, 192 << 10, b'regi', 32, lambda b: struct.unpack('<I', b[8:12])[0], 16)}
	m = reg[META]; item = {}
	for e in table(f, m, b'metadata', 32, lambda b: struct.unpack('<H', b[10:12])[0], 32):
		o, l = struct.unpack('<II', e[16:24]); f.seek(m + o); item[guid(e[:16])] = f.read(l)
	block = struct.unpack('<I', item[FILEP][:4])[0]; sector = struct.unpack('<I', item[SECT])[0]
	ratio = (sector << 23) // block		# payload blocks for each sector bitmap block, 2.5.1
	raw = open(sys.argv[3], 'rb'); done = 0
	while True:
		at = off + done; i = at // block; room = block - at % block
		d = raw.read(min(room, 1 << 20))
		if not d: break
		f.seek(reg[BAT] + 8 * (i + i // ratio)); e = struct.unpack('<Q', f.read(8))[0]
		assert e & 7 == 6, 'block %d has state %d' % (i, e & 7)
		p = (e >> 20 << 20) + at % block; f.seek(p)
		if not done: assert f.read(11)[3:7] == b'NTFS'; f.seek(p)
		f.write(d); done += len(d)
	print('  sector %d, block %d, wrote %d bytes at %d' % (sector, block, done, off))
