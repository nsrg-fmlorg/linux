#!/usr/bin/env python3
# Read MFT records of an NTFS image; $MFT is followed through its runs.
import struct, sys

class Vol:
	def __init__(self, path):
		self.f = open(path, 'rb')
		b = self.read(0, 512)
		self.bps = struct.unpack_from('<H', b, 0x0b)[0]
		self.cs = self.bps * b[0x0d]
		c = struct.unpack_from('<b', b, 0x40)[0]
		self.rs = self.cs * c if c > 0 else 1 << -c
		self.mft_lcn = struct.unpack_from('<Q', b, 0x30)[0]
		self.runs = [(0, self.mft_lcn, 16)]
		rec = self.rec(0)
		for a in attrs(rec):
			if a['type'] == 0x80 and a['nonres']:
				self.runs = runs(a['raw'])

	def read(self, off, n):
		self.f.seek(off); return self.f.read(n)

	def roff(self, n):
		byte = n * self.rs
		for vcn, lcn, ln in self.runs:
			if vcn * self.cs <= byte < (vcn + ln) * self.cs:
				return lcn * self.cs + byte - vcn * self.cs
		raise SystemExit('record %d not in $MFT runs' % n)

	def rec(self, n):
		b = bytearray(self.read(self.roff(n), self.rs))
		uo, uc = struct.unpack_from('<HH', b, 4)
		for i in range(1, uc):
			e = i * 512 - 2	# the stride does not depend on the sector size
			b[e:e + 2] = b[uo + 2 * i:uo + 2 * i + 2]
		return b

	def find(self, name):
		for n in range(16, 4096):
			try:
				b = self.rec(n)
			except SystemExit:
				break
			if b[:4] != b'FILE' or not (b[0x16] & 1):
				continue
			for a in attrs(b):
				if a['type'] == 0x30 and fname(a)[0] == name:
					return n, b
		raise SystemExit('no record named %s' % name)

def attrs(b):
	off = struct.unpack_from('<H', b, 0x14)[0]
	used = struct.unpack_from('<I', b, 0x18)[0]
	while off + 8 <= used:
		t, sz = struct.unpack_from('<II', b, off)
		if t == 0xffffffff or sz == 0:
			break
		a = {'type': t, 'off': off, 'size': sz, 'nonres': b[off + 8],
		     'raw': bytes(b[off:off + sz]),
		     'id': struct.unpack_from('<H', b, off + 0x0e)[0]}
		if not a['nonres']:
			a['dsize'], a['doff'] = struct.unpack_from('<IH', b, off + 0x10)
			a['data'] = bytes(b[off + a['doff']:off + a['doff'] + a['dsize']])
		yield a
		off += sz

def runs(raw):
	roff = struct.unpack_from('<H', raw, 0x20)[0]
	vcn = struct.unpack_from('<Q', raw, 0x10)[0]
	p, lcn, out = roff, 0, []
	while raw[p]:
		ls, os_ = raw[p] & 15, raw[p] >> 4
		ln = int.from_bytes(raw[p + 1:p + 1 + ls], 'little')
		d = int.from_bytes(raw[p + 1 + ls:p + 1 + ls + os_], 'little', signed=True)
		lcn += d
		out.append((vcn, lcn, ln))
		vcn += ln; p += 1 + ls + os_
	return out

def fname(a):
	d = a['data']
	nl = d[0x40]
	return d[0x42:0x42 + 2 * nl].decode('utf-16-le'), struct.unpack_from('<I', d, 0x38)[0]
