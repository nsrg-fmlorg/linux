#!/usr/bin/env python3
# Rewrite MFT records of a small, freshly made NTFS image, to make the
# corrupt records for the tests.
#   ntfspoke.py <image> <command> <args>
# The image is the partition itself.  $MFT is followed through its runs.
import struct, sys

class Vol:
	def __init__(self, path):
		self.f = open(path, 'r+b')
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

	def put(self, n, b):
		b = bytearray(b)
		uo, uc = struct.unpack_from('<HH', b, 4)
		usn = b[uo:uo + 2]
		for i in range(1, uc):
			e = i * 512 - 2	# the stride does not depend on the sector size
			b[uo + 2 * i:uo + 2 * i + 2] = b[e:e + 2]
			b[e:e + 2] = usn
		self.f.seek(self.roff(n)); self.f.write(b)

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

def build(b, alist):
	"""Put the attribute blobs alist back into record b."""
	first = struct.unpack_from('<H', b, 0x14)[0]
	body = b''.join(alist) + b'\xff\xff\xff\xff\0\0\0\0'
	alloc = struct.unpack_from('<I', b, 0x1c)[0]
	if first + len(body) > alloc:
		raise SystemExit('record too small: %d' % (first + len(body)))
	b = bytearray(b)
	b[first:alloc] = body + bytes(alloc - first - len(body))
	struct.pack_into('<I', b, 0x18, first + len(body))
	return b

def resident(t, aid, data, pad=0):
	sz = (0x18 + len(data) + pad + 7) & ~7
	h = struct.pack('<IIBBHHHIHBB', t, sz, 0, 0, 0x18, 0, aid, len(data), 0x18, 0, 0)
	return h + data + bytes(sz - 0x18 - len(data))

def cmd_dump(v, name):
	n, b = v.find(name)
	print('%s: record %d flags %#x' % (name, n, b[0x16]))
	for a in attrs(b):
		s = '  attr %#x id %d size %#x nonres %d' % (a['type'], a['id'], a['size'], a['nonres'])
		if a['type'] == 0x10:
			s += ' fa %#x' % struct.unpack_from('<I', a['data'], 0x20)[0]
		if a['type'] == 0x30:
			s += ' name %s fa %#x' % fname(a)
		if a['nonres'] and len(a['raw']) >= 0x22:
			s += ' run_off %#x' % struct.unpack_from('<H', a['raw'], 0x20)[0]
		elif a['nonres']:
			s += ' shorter than the non-resident header'
		print(s)

def cmd_index(v, dname):
	"""The entries of the resident $I30 of directory dname."""
	n, b = v.find(dname)
	for a in attrs(b):
		if a['type'] != 0x90:
			continue
		d = a['data']
		off = 0x10 + struct.unpack_from('<I', d, 0x10)[0]
		while off < len(d):
			sz, ks, fl = struct.unpack_from('<HHH', d, off + 8)
			if fl & 2:
				break
			k = d[off + 0x10:off + 0x10 + ks]
			nl = k[0x40]
			print('  %s/%s index fa %#x reparse %#x' % (dname,
			      k[0x42:0x42 + 2 * nl].decode('utf-16-le'),
			      struct.unpack_from('<I', k, 0x38)[0],
			      struct.unpack_from('<I', k, 0x3c)[0]))
			off += sz

def cmd_runoff(v, name, kind):
	"""e0: an empty non-resident $DATA with run_off 0x10, where svcn is 0.
	   e1: one sparse cluster, with run_off 0x0e: id 0x0101 reads as the
	   run header 0x01 and the length 1, and svcn ends it."""
	n, b = v.find(name)
	out = []
	for a in attrs(b):
		r = bytearray(a['raw'])
		if a['type'] == 0x80:
			if not a['nonres']:
				raise SystemExit('%s: $DATA is resident' % name)
			if kind == 'e0':
				struct.pack_into('<QQH', r, 0x10, 0, 2**64 - 1, 0x10)
				struct.pack_into('<QQQ', r, 0x28, 0, 0, 0)
			else:
				struct.pack_into('<H', r, 0x0e, 0x0101)
				struct.pack_into('<QQH', r, 0x10, 0, 0, 0x0e)
				struct.pack_into('<QQQ', r, 0x28, v.cs, v.cs, v.cs)
		out.append(bytes(r))
	if kind == 'e1':
		struct.pack_into('<H', b, 0x28, max(struct.unpack_from('<H', b, 0x28)[0], 0x0102))
	v.put(n, build(b, out))

def cmd_longname(v, name, other):
	"""Give the record of name (two links, name and other) a resident
	attribute list in which the $FILE_NAME of other has vcn 1, and make
	that $FILE_NAME claim 255 characters, placed so that they run past
	the end of the record."""
	n, b = v.find(name)
	seq = struct.unpack_from('<H', b, 0x10)[0]
	ref = n | (seq << 48)
	al = [a for a in attrs(b)]
	if any(a['type'] == 0x20 for a in al):
		raise SystemExit('%s already has a list' % name)
	bad = [a for a in al if a['type'] == 0x30 and fname(a)[0] == other][0]
	before = [a for a in al if a['type'] <= 0x30 and a is not bad]
	after = [a for a in al if a['type'] > 0x30]
	def ent(a, vcn):
		return struct.pack('<IHBBQQH', a['type'], 0x20, 0, 0x1a, vcn, ref, a['id']) + bytes(6)
	lst = b''.join(ent(a, 0) for a in before) + ent(bad, 1) + b''.join(ent(a, 0) for a in after)
	nid = struct.unpack_from('<H', b, 0x28)[0]
	braw = bytearray(bad['raw'])
	doff = bad['doff']
	braw[doff + 0x40] = 255
	# other is the DOS name paired with name (WIN32), so that removing
	# name makes ni_remove_name() copy other with ni_fname_type().
	braw[doff + 0x41] = 2
	for a in al:
		if a['type'] == 0x30 and a is not bad:
			r = bytearray(a['raw']); r[a['doff'] + 0x41] = 1; a['raw'] = bytes(r)
	first = struct.unpack_from('<H', b, 0x14)[0]
	std = [a for a in before if a['type'] == 0x10]
	names = [a for a in before if a['type'] == 0x30]
	tail = sum(len(a['raw']) for a in after) + 8
	head = sum(len(a['raw']) for a in std + names)
	# The bad $FILE_NAME as late as it fits, 0x10 before what follows it.
	bo = v.rs - 0x10 - tail - len(braw)
	pad = bo - first - head - (0x18 + len(lst))
	if pad < 0:
		raise SystemExit('no room')
	la = resident(0x20, nid, lst, pad)
	bo = first + len(std[0]['raw']) + len(la) + sum(len(a['raw']) for a in names)
	struct.pack_into('<H', b, 0x28, nid + 1)
	b = build(b, [a['raw'] for a in std] + [la] + [a['raw'] for a in names] +
		  [bytes(braw)] + [a['raw'] for a in after])
	print('%s: bad $FILE_NAME at %#x, name at %#x, 510 bytes reach %#x of %#x' %
	      (other, bo, bo + doff + 0x42, bo + doff + 0x42 + 510, v.rs))
	v.put(n, b)

def cmd_reparse(v, name, hexdata):
	"""Replace the resident reparse data of name."""
	n, b = v.find(name)
	out = []
	for a in attrs(b):
		if a['type'] == 0xc0:
			if a['nonres']:
				raise SystemExit('%s: reparse data is non-resident' % name)
			out.append(resident(0xc0, a['id'], bytes.fromhex(hexdata)))
		else:
			out.append(a['raw'])
	v.put(n, build(b, out))

if __name__ == '__main__':
	v = Vol(sys.argv[1])
	globals()['cmd_' + sys.argv[2]](v, *sys.argv[3:])
