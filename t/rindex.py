#!/usr/bin/env python3
# Compare $Extend/$Reparse:$R with the reparse points of the files.
#   rindex.py <image> [offset of the partition]
import struct, sys
import ntfspoke as p

def fixup(b):
	b = bytearray(b); uo, uc = struct.unpack_from('<HH', b, 4)
	for i in range(1, uc):
		b[i * 512 - 2:i * 512] = b[uo + 2 * i:uo + 2 * i + 2]
	return b

def nm(a):
	o = struct.unpack_from('<H', a['raw'], 10)[0]
	return a['raw'][o:o + 2 * a['raw'][9]].decode('utf-16-le')

def load(path, base=0):
	"""The entries (block, tag, file record, sequence number) in the order
	   of the index, and {file record: (tag, sequence number)}."""
	class V(p.Vol):
		def read(s, o, n):
			s.f.seek(o + base); return s.f.read(n)
	v = V(path); want, rx = {}, None
	for r in range(24, sum(x[2] for x in v.runs) * v.cs // v.rs):
		b = v.rec(r)
		if b[:4] != b'FILE' or not b[0x16] & 1:
			continue
		at = list(p.attrs(b))
		if any(a['type'] == 0x90 and nm(a) == '$R' for a in at):
			rx = at
		for a in at:
			if a['type'] == 0xc0:
				t = struct.unpack('<I', v.read(p.runs(a['raw'])[0][1] * v.cs, 4) if a['nonres'] else a['data'][:4])[0]
				o = struct.unpack_from('<Q', b, 0x20)[0] & 0xffffffffffff or r
				want[o] = (t, struct.unpack_from('<H', v.rec(o), 0x10)[0])
	if rx is None:
		return [], want
	root = [a for a in rx if a['type'] == 0x90][0]['data']; bs = struct.unpack_from('<I', root, 8)[0]; u = v.cs if bs >= v.cs else 512; blk, out = {}, []
	for a in rx:
		if a['type'] == 0xa0:
			for vc, c, l in p.runs(a['raw']):
				for i in range(l * v.cs // bs):
					blk[vc * v.cs + i * bs] = fixup(v.read(c * v.cs + i * bs, bs))
	def walk(d, h, tag):
		o, e = h + struct.unpack_from('<I', d, h)[0], h + struct.unpack_from('<I', d, h + 4)[0]
		while o < e:
			sz, ks, fl = struct.unpack_from('<HHH', d, o + 8)
			if fl & 1:
				x = struct.unpack_from('<Q', d, o + sz - 8)[0] * u; walk(blk[x], 0x18, x // bs)
			if fl & 2:
				break
			t, ref = struct.unpack_from('<IQ', d, o + 16); out.append((tag, t, ref & 0xffffffffffff, ref >> 48)); o += sz
	walk(root, 0x10, 'root'); v.f.close()
	return out, want

def check(path, base=0):
	out, want = load(path, base); have = {(e[2], (e[1], e[3])) for e in out}
	k = [(e[1], e[2] & 0xffffffff, e[2] >> 32 | e[3] << 16) for e in out]
	st = [(e[0], hex(e[2])) for e in out if want.get(e[2]) != (e[1], e[3])]; mi = [hex(f) for f, w in want.items() if (f, w) not in have]
	return '$R: %d entries (%d in the root), %d files; entries without a file %d %s, files without an entry %d %s, order %s' % (
		len(out), sum(e[0] == 'root' for e in out), len(want), len(st), st[:4], len(mi), mi[:4], 'right' if k == sorted(set(k)) else 'WRONG')

def root_names(path, r):
	"""The names in $INDEX_ROOT of directory r."""
	v = p.Vol(path); out = []
	for n in [r] + [n for n in range(24, sum(x[2] for x in v.runs) * v.cs // v.rs) if n != r]:
		b = v.rec(n)
		if b[:4] != b'FILE' or not b[0x16] & 1 or n != r and struct.unpack_from('<Q', b, 0x20)[0] & 0xffffffffffff != r:
			continue
		for a in p.attrs(b):
			if a['type'] == 0x90 and nm(a) == '$I30':
				x = a['data']; o = 0x10 + struct.unpack_from('<I', x, 0x10)[0]
				while not struct.unpack_from('<H', x, o + 12)[0] & 2:
					out.append(x[o + 0x52:o + 0x52 + 2 * x[o + 0x50]].decode('utf-16-le')); o += struct.unpack_from('<H', x, o + 8)[0]
	v.f.close(); return out

def blocks(v, r):
	"""$INDEX_ROOT of directory r, the size of a block and {vbn: offset}."""
	root, blk, al = None, {}, []
	for n in [r] + [n for n in range(24, sum(x[2] for x in v.runs) * v.cs // v.rs) if n != r]:
		b = v.rec(n)
		if b[:4] == b'FILE' and b[0x16] & 1 and (n == r or struct.unpack_from('<Q', b, 0x20)[0] & 0xffffffffffff == r):
			for a in p.attrs(b):
				if a['type'] == 0x90:
					root = a['data']
				if a['type'] == 0xa0:
					al += p.runs(a['raw'])
	bs = struct.unpack_from('<I', root, 8)[0]
	for vc, c, l in al:
		for i in range(l * v.cs // bs):
			blk[(vc * v.cs + i * bs) // (v.cs if bs >= v.cs else 512)] = c * v.cs + i * bs
	return root, bs, blk

def unfix(b):
	"""The block as it is on disk."""
	b = bytearray(b); uo, uc = struct.unpack_from('<HH', b, 4)
	for i in range(1, uc):
		b[uo + 2 * i:uo + 2 * i + 2] = b[i * 512 - 2:i * 512]; b[i * 512 - 2:i * 512] = b[uo:uo + 2]
	return b

def dirs(path, base=0):
	"""Compare the entries of all directories with the records."""
	class V(p.Vol):
		def read(s, o, n):
			s.f.seek(o + base); return s.f.read(n)
	v = V(path); recs, allat, ref, bad = {}, {}, {}, []
	for r in range(sum(x[2] for x in v.runs) * v.cs // v.rs):
		b = v.rec(r)
		if b[:4] == b'FILE' and b[0x16] & 1:
			recs[r] = b; allat.setdefault(struct.unpack_from('<Q', b, 0x20)[0] & 0xffffffffffff or r, []).extend(p.attrs(b))
	def names(r, dr):
		return [p.fname(a)[0] for a in allat.get(r, []) if a['type'] == 0x30 and struct.unpack_from('<Q', a['data'])[0] & 0xffffffffffff == dr]
	for dr, at in allat.items():
		root = [a for a in at if a['type'] == 0x90 and nm(a) == '$I30']
		if not root:
			continue
		bs = struct.unpack_from('<I', root[0]['data'], 8)[0]; blk = {}
		for a in at:
			if a['type'] == 0xa0 and nm(a) == '$I30':
				for vc, c, l in p.runs(a['raw']):
					for i in range(l * v.cs // bs):
						blk[(vc * v.cs + i * bs) // (v.cs if bs >= v.cs else 512)] = c * v.cs + i * bs
		def walk(x, h):
			o, e = h + struct.unpack_from('<I', x, h)[0], h + struct.unpack_from('<I', x, h + 4)[0]
			while o < e:
				f, sz, ks, fl = struct.unpack_from('<QHHH', x, o)
				if fl & 1:
					walk(fixup(v.read(blk[struct.unpack_from('<Q', x, o + sz - 8)[0]], bs)), 0x18)
				if fl & 2:
					break
				n = x[o + 0x52:o + 0x52 + 2 * x[o + 0x50]].decode('utf-16-le'); r = f & 0xffffffffffff; ref.setdefault((dr, r), []).append(n)
				if r not in recs or struct.unpack_from('<H', recs[r], 0x10)[0] != f >> 48 or n not in names(r, dr):
					bad.append(n)
				o += sz
		walk(root[0]['data'], 0x10)
	lost = [n for r in allat for a in allat[r] if a['type'] == 0x30 for n in [p.fname(a)[0]] if n not in ref.get((struct.unpack_from('<Q', a['data'])[0] & 0xffffffffffff, r), [])]
	v.f.close(); return '$I30: entries without a file %d %s, files without an entry %d %s' % (len(bad), bad[:4], len(lost), lost[:4])

def tags(path, base=0):
	"""How many entries each tag has."""
	out, _ = load(path, base); c = {}
	for e in out:
		c[hex(e[1])] = c.get(hex(e[1]), 0) + 1
	return 'tags %s' % sorted(c.items())

if __name__ == '__main__':
	print(check(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 0))
