#!/usr/bin/env python3
# Collapse of whole segments, symbolic links to directories, the clusters of
# deleted streams, streams of metadata files.
#   k7.py <out> <kernel name> <section>...
import os, struct, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ads, k5
from k5 import *
from ntfspoke import Vol, attrs, fname
from ads import pw
OUT = ads.out; LIST = kname[0] == 'l'; CLEAN = 'in use but free 0, marked but unused 0, owned twice 0'
C = 4096

def base_of(v, name):
	"""The number of the base record of a file: ntfs-3g may move the name into another record."""
	n, b = v.find(name); q = struct.unpack_from('<Q', b, 0x20)[0] & 0xffffffffffff
	return (q, v.rec(q)) if q else (n, b)

def segs(name):
	"""(svcn, evcn, record) of the segments of $DATA, read without the kernel."""
	v = Vol(IMG); n, _ = base_of(v, name); o = []
	for r in range(24, 4000):
		try:
			q = v.rec(r)
		except SystemExit:
			break
		if q[:4] == b'FILE' and q[0x16] & 1 and (r == n or struct.unpack_from('<Q', q, 0x20)[0] & 0xffffffffffff == n):
			o += [struct.unpack_from('<QQ', t['raw'], 0x10) + (r,) for t in attrs(q) if t['type'] == 0x80 and t['nonres']]
	v.f.close()
	return sorted(o)

WHAT = ('all of the first', 'the first and 10 more', 'all but one of the first', '10 around the border', 'the first two', 'the first two and 10 more', 'all but 5 of the first and the second',
	'all but 5 of the first, the second and 5', 'the second', 'all but the last cluster', 'insert at 0', 'insert at the border')

FRAG = ads.W + '/frag.raw'
def fragfree():
	"""A volume whose free space is single clusters, so that whatever is written next has a run for each cluster."""
	if not os.path.exists(FRAG):
		fresh('128M'); g3()
		for i in range(6000):
			put(M + '/z%04d' % i, b'z' * C)
		with open(M + '/fill', 'wb', 0) as f:
			for n in (1 << 20, C):
				while err(lambda: f.write(bytes(n))) == n:
					pass
		for i in range(0, 6000, 2):
			os.unlink(M + '/z%04d' % i)
		g3um(); sh('cp --sparse=always %s %s' % (IMG, FRAG))
	sh('cp --sparse=always %s %s' % (FRAG, IMG))

def sparse_stream():
	"""f with a sparse f:s: ntfs-3g marks a stream sparse when it gets a hole.  ntfs3 empties it and keeps the flag."""
	g3(); put(M + '/f', b''); fd = os.open(M + '/f:s', os.O_WRONLY | os.O_CREAT); os.pwrite(fd, b'x', 8 << 20); os.close(fd); g3um()
	mnt('ads'); os.truncate(M + '/f:s', 0); os.sync(); um()

def sflags(name):
	"""The flags of the named $DATA attributes of a file."""
	v = Vol(IMG); o = []
	n, _ = base_of(v, name)
	for r in range(24, 4000):
		try:
			q = v.rec(r)
		except SystemExit:
			break
		if q[:4] == b'FILE' and q[0x16] & 1 and (r == n or struct.unpack_from('<Q', q, 0x20)[0] & 0xffffffffffff == n):
			o += ['%#x' % struct.unpack_from('<H', t['raw'], 0x0c)[0] for t in attrs(q) if t['type'] == 0x80 and t['raw'][9] and not struct.unpack_from('<Q', t['raw'], 0x10)[0] * t['nonres']]
	v.f.close()
	return o

def collapse(kind, opt, nm):
	"""Collapse and insert ranges at the borders of the segments of a file, then grow and shrink it."""
	for what in WHAT:
		want = b''; by3g = nm != 'f' and not LIST		# ntfs3 without the patches for lists cannot write such a stream
		if 'sparse stream' == kind:
			fragfree(); sparse_stream()
		else:
			fresh('128M')
		g3() if by3g else mnt(opt); p = M + '/' + nm; err(lambda: open(M + '/f', 'x').close())
		with open(p, 'wb', 0) as f, open(M + '/g', 'wb', 0) as g:
			for i in range(900)[::-1] if kind == 'sparse stream' else range(900):		# from the end: each cluster is a run of its own
				b = A[(i * C + 7) % (1 << 19):][:C]
				for h in (f, g):
					os.pwrite(h.fileno(), b, i * C); by3g or os.fsync(h.fileno())
			want = b''.join(A[(i * C + 7) % (1 << 19):][:C] for i in range(900))
		os.sync(); g3um() if by3g else um(); s0 = segs('f')
		if nm != 'f' and what == WHAT[0]:
			note('  flags of the stream: %s' % sflags('f'))
		if len(s0) < 3:
			note('  %s: only %s' % (kind, s0)); break
		n = s0[0][1] + 1; n2 = s0[1][1] + 1
		o, l = {'all of the first': (0, n), 'the first and 10 more': (0, n + 10), 'all but one of the first': (0, n - 1), '10 around the border': (n - 5, 10), 'the first two': (0, n2), 'the first two and 10 more': (0, n2 + 10),
			'all but 5 of the first and the second': (5, n2 - 5), 'all but 5 of the first, the second and 5': (5, n2), 'the second': (n, n2 - n), 'all but the last cluster': (0, 899), 'insert at 0': (0, 3), 'insert at the border': (n, 3)}[what]
		if kind == 'sparse stream':		# ntfs-3g gave it frames of 16 clusters, and ranges have to keep to them
			o, l = o // 16 * 16, max(16, l // 16 * 16)
		ins = 'insert' in what; mnt(opt); fd = os.open(p, os.O_RDWR); r = err(lambda: d.falloc(fd, 0x20 if ins else d.COLLAPSE, o * C, l * C)); os.close(fd)
		if r in ('ok', None, 0):
			want = want[:o * C] + bytes(l * C) + want[o * C:] if ins else want[:o * C] + want[(o + l) * C:]
		rd = lambda: err(lambda: 'right' if open(p, 'rb').read() == want else 'WRONG, %d bytes for %d' % (os.stat(p).st_size, len(want)))
		a = rd(); os.sync(); um(); s1 = segs('f'); st1 = d.st(); opt2 = opt + ',force' if opt else 'force'; mnt(opt2); b = rd(); z = os.stat(p) if b == 'right' else None
		def more():
			with open(p, 'ab', 0) as f:
				for i in range(40):
					f.write(B[i * C:][:C]); os.fsync(f.fileno())
		e = err(more); want += B[:40 * C]; g1 = rd(); cut = len(want) // 2 + 100; e2 = err(lambda: os.truncate(p, cut)); want = want[:cut]; g2 = rd(); um(); mnt(opt2); g4 = rd(); um(); st2 = d.st()
		bad = (a, b, g1, g2, g4) != ('right',) * 5 or not st1.startswith(CLEAN) or not st2.startswith(CLEAN)
		note('  %s%s, %s (%d clusters at %d): %s; read %s, after a new mount %s, %s blocks; segments %s -> %s; %s; append %s %s, cut %s %s, after a new mount %s; %s' % ('BAD ' if bad else '', kind, what, l, o, r, a, b, z and z.st_blocks,
		     [q[:2] for q in s0], [q[:2] for q in s1], st1, e, g1, e2, g2, g4, st2)); dmesg(BADMSG, 6)

def s_coll(): collapse('normal', '', 'f')
def s_collsp(): collapse('sparse', 'sparse', 'f')
def s_collst(): collapse('stream', 'ads', 'f:s')

def s_collss(): collapse('sparse stream', 'ads,sparse', 'f:s')

def shole(kind, nm):
	"""Punch holes into a stream or file with many segments and write into them, each time followed by a new mount."""
	for off, l in ((-40, 20), (-20, 40), (20, 20), (-3, 1), (0, 1), (100, 10)):
		if kind == 'stream':
			fragfree(); sparse_stream()
		elif kind == 'file of ntfs-3g':		# the same without a stream: a sparse file of ntfs-3g on the same volume
			fragfree(); g3(); fd = os.open(M + '/f', os.O_WRONLY | os.O_CREAT); os.pwrite(fd, b'x', 8 << 20); os.close(fd); g3um(); mnt(); os.truncate(M + '/f', 0); os.sync(); um()
		else:
			fresh('128M')
		mnt('ads,sparse'); p = M + '/' + nm; want = bytearray(); err(lambda: open(M + '/f', 'x').close())
		with open(p, 'wb', 0) as f, open(M + '/g', 'wb', 0) as g:
			for i in range(900)[::-1] if kind != 'file' else range(900):
				b = A[(i * C + 7) % (1 << 19):][:C]
				for h in (f, g):
					os.pwrite(h.fileno(), b, i * C); os.fsync(h.fileno())
			want += b''.join(A[(i * C + 7) % (1 << 19):][:C] for i in range(900))
		os.sync(); um(); s0 = segs('f'); res = []; fl = sflags('f')
		def chk():
			a = err(lambda: open(p, 'rb').read() == bytes(want)); os.sync(); um(); st = d.st()
			if not st.startswith(CLEAN):
				note('    after %s and umount: %s' % (res[-1:] or 'the fill', st))
			r = sh('mount -t ntfs3 -o loop,ads,sparse,force %s %s' % (IMG, M), True)
			if r.returncode:
				note('    BAD mount fails after %d steps: %s; segments %s' % (len(res), r.stderr.strip()[:80], [q[:2] for q in segs('f')])); dmesg(BADMSG, 12); raise SystemExit('mount')
			return '%s, after a new mount %s' % (a, err(lambda: open(p, 'rb').read() == bytes(want)))
		mnt('ads,sparse')
		for q in s0[1:]:
			o = q[0] + off; fd = os.open(p, os.O_WRONLY); r = err(lambda: d.falloc(fd, d.KEEP | d.PUNCH, o * C, l * C)); os.close(fd)
			if r in ('ok', None, 0):
				want[o * C:(o + l) * C] = bytes(l * C)
			res.append('punch %s %s' % (r, chk()))
			for j in range(o, o + l, 2):
				fd = os.open(p, os.O_WRONLY); b = B[j * C % (1 << 18):][:C]; r = err(lambda: os.pwrite(fd, b, j * C)); os.close(fd)
				if r == C:
					want[j * C:(j + 1) * C] = b
			res.append('writes %s %s' % (r, chk()))
		um(); st = d.st(); bad = not st.startswith(CLEAN) or any('True, after a new mount True' not in x for x in res)
		note('  %s%s (flags %s), %d clusters at %d from the start of each later segment: %s -> %s; %s; %s' % ('BAD ' if bad else '', kind, fl, l, off, [q[:2] for q in s0], [q[:2] for q in segs('f')], '; '.join(res), st)); dmesg(BADMSG, 6)

def s_shole(): shole('file', 'f')
def s_sholest(): shole('stream', 'f:s')
def s_sholeg(): shole('file of ntfs-3g', 'f')

def meta():
	"""What is wrong with the boot sector and the first records of $MFT in the image, read without the kernel."""
	bad = []
	with open(IMG, 'rb') as f:
		b = f.read(512); cs = struct.unpack_from('<H', b, 0x0b)[0] * b[0x0d]; lcn = struct.unpack_from('<Q', b, 0x30)[0]
		if b[3:7] != b'NTFS':
			bad.append('boot sector begins %s' % b[:8].hex())
		for c in range(0, lcn + 8):
			f.seek(c * cs); q = f.read(cs)
			if c >= lcn and any(q[i:i + 4] != b'FILE' for i in range(0, cs, 1024)):
				bad.append('cluster %d (records %d-%d of $MFT) begins %s' % (c, (c - lcn) * cs // 1024, (c - lcn + 1) * cs // 1024 - 1, q[:8].hex()))
			for nm, s in (('A', A), ('B', B)):
				i = s.find(q[:64]) if any(q[:64]) else -1
				if i >= 0:
					bad.append('cluster %d holds the data %s[%d:]' % (c, nm, i))
	return bad

def s_smin():
	"""The first write that damages $MFT: a sparse file of ntfs-3g on a volume whose free space is single clusters,
	a hole over the border of two segments, and writes into the hole."""
	fragfree(); g3(); fd = os.open(M + '/f', os.O_WRONLY | os.O_CREAT); os.pwrite(fd, b'x', 8 << 20); os.close(fd); g3um(); mnt(); os.truncate(M + '/f', 0); os.sync(); um()
	mnt('sparse'); p = M + '/f'
	with open(p, 'wb', 0) as f:
		for i in range(900)[::-1]:
			os.pwrite(f.fileno(), A[(i * C + 7) % (1 << 19):][:C], i * C); os.fsync(f.fileno())
	os.sync(); um(); s0 = segs('f'); note('  segments %s; before: %s, %s' % ([q[:2] for q in s0], d.st(), meta() or 'boot sector and $MFT right')); n = 0
	for remount in (False, True):
		for q in s0[1:]:
			mnt('sparse'); o = q[0] - 20; fd = os.open(p, os.O_WRONLY); r = err(lambda: d.falloc(fd, d.KEEP | d.PUNCH, o * C, 40 * C)); os.close(fd); os.sync(); m = meta()
			if remount:
				um(); mnt('sparse')
			for j in range(o, o + 40, 2):
				if m:
					break
				fd = os.open(p, os.O_WRONLY); w = err(lambda: os.pwrite(fd, B[j * C % (1 << 18):][:C], j * C)); os.fsync(fd); os.close(fd); os.sync(); m = meta(); n += 1
			um()
			if m:
				note('  BAD %s: hole of 40 clusters at %d (punch %s), segment (%d, %d) begins in it; after the write of cluster %d (%s, write number %d): %s' % ('with a new mount after the punch' if remount else 'without a new mount', o, r, q[0], q[1], j, w, n, '; '.join(m[:6])))
				note('  segments now %s' % [x[:2] for x in err(lambda: segs('f'))]); dmesg(BADMSG, 8)
				v = Vol(IMG); nb, b = base_of(v, 'f')
				for r_ in sorted({x[2] for x in s0}):
					for t in attrs(v.rec(r_)):
						if t['type'] == 0x80 and t['nonres']:
							sv, ev = struct.unpack_from('<QQ', t['raw'], 0x10)
							if sv - 1 <= q[0] <= ev + 1 or sv <= o <= ev:
								ro = struct.unpack_from('<H', t['raw'], 0x20)[0]; note('    record %d segment (%d, %d) mapping pairs %s' % (r_, sv, ev, bytes(t['raw'][ro:]).hex()))
				v.f.close()
				return
		note('  %s: %d writes, boot sector and $MFT right; %s' % ('with a new mount after each punch' if remount else 'without a new mount', n, d.st()))


def s_sminc():
	"""The same as smin, and an open() that fails is counted and does not stop the test: a sparse file of ntfs-3g on a volume whose free space is single clusters,
	a hole over the border of two segments, and writes into the hole."""
	fragfree(); g3(); fd = os.open(M + '/f', os.O_WRONLY | os.O_CREAT); os.pwrite(fd, b'x', 8 << 20); os.close(fd); g3um(); mnt(); os.truncate(M + '/f', 0); os.sync(); um()
	mnt('sparse'); p = M + '/f'
	with open(p, 'wb', 0) as f:
		for i in range(900)[::-1]:
			os.pwrite(f.fileno(), A[(i * C + 7) % (1 << 19):][:C], i * C); os.fsync(f.fileno())
	os.sync(); um(); s0 = segs('f'); w = None; note('  segments %s; before: %s, %s' % ([q[:2] for q in s0], d.st(), meta() or 'boot sector and $MFT right')); n = 0
	for remount in (False, True):
		for q in s0[1:]:
			mnt('sparse'); o = q[0] - 20; fd = os.open(p, os.O_WRONLY); r = err(lambda: d.falloc(fd, d.KEEP | d.PUNCH, o * C, 40 * C)); os.close(fd); os.sync(); m = meta()
			if remount:
				um(); mnt('sparse')
			for j in range(o, o + 40, 2):
				if m:
					break
				try:
					fd = os.open(p, os.O_WRONLY)
				except OSError as e:
					note('  BAD %s: hole of 40 clusters at %d (punch %s), segment (%d, %d) begins in it; open() before the write of cluster %d failed: %s; %d writes before it, the last one %s' % ('with a new mount after the punch' if remount else 'without a new mount', o, r, q[0], q[1], j, e.strerror, n, w if n else '-'))
					dmesg(BADMSG, 8); um(); note('  %s; %s' % (d.st(), meta() or 'boot sector and $MFT right')); return
				w = err(lambda: os.pwrite(fd, B[j * C % (1 << 18):][:C], j * C)); os.fsync(fd); os.close(fd); os.sync(); m = meta(); n += 1
			um()
			if m:
				note('  BAD %s: hole of 40 clusters at %d (punch %s), segment (%d, %d) begins in it; after the write of cluster %d (%s, write number %d): %s' % ('with a new mount after the punch' if remount else 'without a new mount', o, r, q[0], q[1], j, w, n, '; '.join(m[:6])))
				note('  segments now %s' % [x[:2] for x in err(lambda: segs('f'))]); dmesg(BADMSG, 8)
				v = Vol(IMG); nb, b = base_of(v, 'f')
				for r_ in sorted({x[2] for x in s0}):
					for t in attrs(v.rec(r_)):
						if t['type'] == 0x80 and t['nonres']:
							sv, ev = struct.unpack_from('<QQ', t['raw'], 0x10)
							if sv - 1 <= q[0] <= ev + 1 or sv <= o <= ev:
								ro = struct.unpack_from('<H', t['raw'], 0x20)[0]; note('    record %d segment (%d, %d) mapping pairs %s' % (r_, sv, ev, bytes(t['raw'][ro:]).hex()))
				v.f.close()
				return
		note('  %s: %d writes, boot sector and $MFT right; %s' % ('with a new mount after each punch' if remount else 'without a new mount', n, d.st()))

def s_ncolon():
	"""nocase: names in the other case, with and without a colon, before and after a new mount.  Without ads the colon is a part of the name."""
	for opt in ('nocase,iocharset=utf8', 'ads,nocase,iocharset=utf8'):
		fresh('64M'); m = 'mount -t ntfs3 -o loop,%s %s %s' % (opt, IMG, M); run(m); os.mkdir(M + '/nn')
		for n, b in (('car', b'base'), ('car:p', b'data p'), ('\u00e9', b'base 2'), ('\u00e9:s', b'data s'), ('\u00e9:t', b'data t')):
			put(M + '/nn/' + n, b)
		look = lambda: ['%s: %s' % (n, err(lambda: open(M + '/nn/' + n, 'rb').read())) for n in ('CAR:p', '\u00c9', '\u00c9:s', '\u00c9:t', '\u00e9:s')]
		a = look(); run('umount ' + M); run(m); b = look(); l = sorted(os.listdir(M + '/nn')); run('umount ' + M)
		note('  %s-o %s: %s; after a new mount %s; names %s' % ('BAD ' if a != b or 'No such' in str(a) else '', opt, a, 'the same' if a == b else b, l)); dmesg(BADMSG, 4)

def s_tag():
	"""readdir() for symlinks with short and long targets after touch -h, chown -h and a rename, and a new mount."""
	fresh('64M'); mnt(); L = (10, 100, 200, 500, 1000); os.mkdir(M + '/d')
	for n in L:
		os.symlink('a' * n, M + '/d/l%d' % n)
	types = lambda: {e.name: 'DT_LNK' if e.is_symlink() else 'DT_REG' if e.is_file(follow_symlinks=False) else 'other' for e in os.scandir(M + '/d')}
	os.sync(); um(); mnt(); a = types()
	for n in L:
		os.utime(M + '/d/l%d' % n, follow_symlinks=False)
	os.sync(); um(); mnt(); b = types()
	for n in L:
		os.chown(M + '/d/l%d' % n, 1, 1, follow_symlinks=False); os.rename(M + '/d/l%d' % n, M + '/d/r%d' % n)
	os.sync(); um(); mnt(); c = types(); ls = {n: stat_kind(M + '/d/r%d' % n) for n in L}; um()
	bad = any(v != 'DT_LNK' for x in (a, b, c) for v in x.values())
	note('  %snew: %s; after touch -h: %s; after chown -h and rename: %s; lstat %s; %s' % ('BAD ' if bad else '', a, b, c, ls, d.st())); dmesg(BADMSG, 4)

def stat_kind(p):
	import stat
	m = os.lstat(p).st_mode
	return 'symlink' if stat.S_ISLNK(m) else 'file' if stat.S_ISREG(m) else 'other'

def run(c):
	"""Without the options that sh() adds."""
	r = subprocess.run(c, shell=True, capture_output=True, text=True, stdin=subprocess.DEVNULL)
	if r.returncode:
		raise SystemExit('%s: %s' % (c, r.stderr))

def fa(p):
	return err(lambda: '%08x' % struct.unpack('<I', os.getxattr(p, 'system.ntfs_attrib', follow_symlinks=False))[0])

def ondisk(names):
	"""name -> 'directory' or 'file', from the flags of the record."""
	v = Vol(IMG); o = {}
	for r in range(24, 400):
		try:
			b = v.rec(r)
		except SystemExit:
			break
		if b[:4] != b'FILE' or not b[0x16] & 1:
			continue
		for a in attrs(b):
			if a['type'] == 0x30 and not a['nonres'] and fname(a)[0] in names:
				o[fname(a)[0]] = 'directory' if b[0x16] & 2 else 'file'
	v.f.close()
	return o

def s_dlink():
	"""What a new symbolic link is made as, and whether that stays after a new mount, utimes() and rename()."""
	T = ('d', 'd/e', 'd/f', 'd/', 'd/e/', './d', '../t/d', '..', 'd/..', '/x/y/', '/x/y', 'missing', 'missing/', 'f', 'f:s', 'd:s', 'k', 'k/e', 'loop')
	for opt in ('ads', 'ads=0'):
		fresh('64M'); mo = lambda: run('mount -o loop,%s -t ntfs3 %s %s' % (opt, IMG, M)); mo(); t = M + '/t'
		os.makedirs(t + '/d/e'); put(t + '/d/f', b'f in d'); put(t + '/f', b'file'); r0 = err(lambda: put(t + '/f:s', b'stream')); os.symlink('d', t + '/k'); os.symlink('loop', t + '/loop'); L = ['l%02d' % i for i in range(len(T))]
		mk = [err(lambda: os.symlink(x, t + '/' + l)) for x, l in zip(T, L)]; isd = [os.path.isdir(t + '/' + l) for l in L]; a0 = [fa(t + '/' + l) for l in L]
		os.sync(); um(); d0 = ondisk(L); s0 = d.st(); mo(); a1 = [fa(t + '/' + l) for l in L]; rl = [err(lambda: os.readlink(t + '/' + l)) for l in L]
		ut = [err(lambda: os.utime(t + '/' + l, (1, 2), follow_symlinks=False)) for l in L]; rn = [err(lambda: os.rename(t + '/' + l, t + '/r' + l)) for l in L]; R = ['r' + l for l in L]
		os.sync(); um(); d1 = ondisk(R); mo(); a2 = [fa(t + '/' + l) for l in R]; thru = [err(lambda: sorted(os.listdir(t + '/' + l))) for l in R]; um()
		g3(); g = [(err(lambda: os.readlink(t + '/' + l)), os.path.isdir(t + '/' + l)) for l in R]; g3um(); mo(); rm = [err(lambda: os.unlink(t + '/' + l)) for l in R]; left = sorted(os.listdir(t)); os.sync(); um()
		note('## -o %s; create f:s: %s' % (opt, r0))
		for i, x in enumerate(T):
			bad = d0.get(L[i]) != d1.get(R[i]) or not a0[i] == a1[i] == a2[i] or rl[i] != x and mk[i] == 'ok' or (rm[i] == 'ok') != (mk[i] == 'ok') or (d0.get(L[i]) == 'directory') > isd[i]
			note('  %ssymlink to %r: %s, the target is %s; made as a %s (%s), after a new mount %s, after utimes (%s) and rename (%s) a %s (%s); readlink %r; listing through it %s; ntfs-3g reads %r, a directory %s; unlink %s' % (
			     'BAD ' if bad else '', x, mk[i], 'a directory' if isd[i] else 'no directory', d0.get(L[i]), a0[i], a1[i], ut[i], rn[i], d1.get(R[i]), a2[i], rl[i], thru[i], g[i][0], g[i][1], rm[i]))
		note('  left in the directory: %s; %s; at the end %s' % (left, s0, d.st())); dmesg(BADMSG, 6)

def s_gone():
	"""unlink() of a stream whose data is in clusters: are they free after?"""
	for size, pads in ((110060, 0), (110060, 24), (5 << 20, 0)):
		for how in ('closed', 'open', 'open, then written', 'open in two places'):
			fresh('64M'); g3(); put(M + '/f', b'base'); put(M + '/f:s', A[:size]); put(M + '/k', b'keep'); put(M + '/k:s', B[:size])
			for i in range(pads):
				put(M + '/f:pad%02d' % i, b'pad%02d' % i * 40)
			g3um(); mnt(); p = M + '/f:s'; f0 = os.statvfs(M).f_bfree; fds = [os.open(p, os.O_RDONLY if j else os.O_WRONLY) for j in range({'closed': 0, 'open in two places': 2}.get(how, 1))]
			r = err(lambda: os.unlink(p)); w = err(lambda: os.pwrite(fds[0], B[:8192], 4096)) if 'written' in how else '-'; see = err(lambda: os.stat(p).st_size); f1 = os.statvfs(M).f_bfree; [os.close(q) for q in fds]
			os.sync(); f2 = os.statvfs(M).f_bfree; again = err(lambda: put(p, B[:300])); os.sync(); um(); x = cat(IMG, 'f', 's'); k = cat(IMG, 'k', 's'); pd = ads.pads(IMG, 'f') if pads else 0; st1 = d.st()
			mnt('force'); r2 = err(lambda: os.unlink(p)); r3 = err(lambda: os.unlink(M + '/f')); os.sync(); um(); st2 = d.st(); need = -(-min(size, len(A)) // C)
			bad = f2 - f0 < need or not st1.startswith(CLEAN) or not st2.startswith(CLEAN) or x != B[:300] or k != B[:size] or pd != pads or r != 'ok'
			note('  %s%d bytes, %d other streams, %s: unlink %s, write %s, stat of the name %s; free clusters %+d while open, %+d after close and sync (the stream had %d); a new f:s: %s, reads %s; k:s %s; other streams right %d; %s; then unlink f:s %s, f %s; %s' % (
			     'BAD ' if bad else '', size, pads, how, r, w, see, f1 - f0, f2 - f0, need, again, diff(B[:300], x), diff(B[:size], k), pd, st1, r2, r3, st2)); dmesg(BADMSG, 6)

def s_samelen():
	"""Three streams with many segments and names of one length: unlink one after the other."""
	def frag(p, q, n):
		if not LIST:		# ntfs3 without the patches for lists cannot write such streams; ntfs-3g gives them one segment each
			return d.frag(p, q, n)
		mnt(); a = os.open(p, os.O_WRONLY | os.O_CREAT); b = os.open(q, os.O_WRONLY | os.O_CREAT)
		for i in range(n):
			o = i * C % (1 << 20); pw(a, A[o:o + C], i * C); os.fsync(a); pw(b, B[o:o + C], i * C); os.fsync(b)
		os.close(a); os.close(b); um()
	fresh('128M'); g3(); put(M + '/f', b'base'); g3um(); frag(M + '/f:s', M + '/f:u', 600); frag(M + '/f:t', M + '/g', 400)
	want = {'s': d.want_frag(A, 600), 'u': d.want_frag(B, 600), 't': d.want_frag(A, 400)}; g = d.want_frag(B, 400)
	note('  segments of the streams of f: %d; %s' % (len(segs('f')), d.st()))
	for n in 'tus':
		mnt(); f0 = os.statvfs(M).f_bfree; r = err(lambda: os.unlink(M + '/f:' + n)); os.sync(); f1 = os.statvfs(M).f_bfree; live = {q: err(lambda: open(M + '/f:' + q, 'rb').read() == want[q]) for q in want}; um(); want[n] = None
		got = {q: diff(want[q], cat(IMG, 'f', q)) for q in want}; st = d.st(); bad = any(v != 'ok' for v in got.values()) or not st.startswith(CLEAN) or cat(IMG, 'g', '') != g or f1 - f0 < (400 if n == 't' else 600) or r != 'ok'
		note('  %sunlink f:%s: %s, free clusters %+d; before umount %s; after %s; g %s; segments left %d; %s' % ('BAD ' if bad else '', n, r, f1 - f0, live, got, diff(g, cat(IMG, 'g', '')), len(segs('f')), st)); dmesg(BADMSG, 6)
	mnt('force'); r = err(lambda: os.unlink(M + '/f')); os.sync(); um(); note('  unlink f: %s; %s' % (r, d.st()))

def s_newst():
	"""Is a new stream, and one made after the unlink of another, on the disk after umount?"""
	for first in (None, 300, 110060):
		fresh('64M'); g3(); put(M + '/f', b'base'); first and put(M + '/f:s', A[:first]); g3um(); mnt(); r = '-'
		if first:
			r = err(lambda: os.unlink(M + '/f:s'))
		w = err(lambda: put(M + '/f:s', B[:300])); w2 = err(lambda: put(M + '/f:t', B[:200])); os.sync(); um(); x, y = cat(IMG, 'f', 's'), cat(IMG, 'f', 't')
		note('  %sf:s of %s bytes first: unlink %s, create f:s %s and f:t %s; after umount f:s %s, f:t %s; %s' % ('BAD ' if (x, y) != (B[:300], B[:200]) else '', first, r, w, w2, diff(B[:300], x), diff(B[:200], y), d.st())); dmesg(BADMSG, 4)

def s_meta():
	"""Streams of the files that the driver keeps for itself."""
	def rd(p):
		with open(p, 'rb') as f:
			return '%d bytes read' % len(f.read(100))
	def new(p):
		fd = os.open(p, os.O_CREAT | os.O_EXCL | os.O_WRONLY); os.write(fd, b'x' * 9000); os.close(fd)
	for opt in ('', 'showmeta'):
		fresh('64M'); mnt(); os.mkdir(M + '/dir'); put(M + '/file', b'file'); um(); st0 = d.st(); mnt(opt); note('## -o %s' % (opt or 'defaults'))
		for n in ('$Secure:$SDS', '$BadClus:$Bad', '$UpCase:$Info', '$MFT:$BITMAP', '$Extend/$UsnJrnl:$J'):
			note('  open %s: %s' % (n, err(lambda: rd(M + '/' + n))))
		for n in ('$MFT', '$Volume', '$Secure', '$Bitmap', '$Extend/$Reparse', '.', 'dir', 'file'):
			p = M + '/' + n + ':x'; a = err(lambda: new(p)); b = err(lambda: rd(p)); c = err(lambda: os.unlink(p)); note('  %s:x: create %s, open %s, unlink %s' % (n, a, b, c))
		os.sync(); um(); st1 = d.st(); mnt(opt); e = err(lambda: sorted(os.listdir(M))); um()
		r = sh('ntfsfix -n %s' % IMG, True); note('  before %s; after %s; a new mount lists %s; ntfsfix -n: rc %d %s' % (st0, st1, e, r.returncode, (r.stdout + r.stderr).strip().splitlines()[-1:])); dmesg(BADMSG, 8)

def border_file():
	"""f, sparse, made by ntfs-3g on the volume whose free space is single clusters; ntfs3 writes its 900 clusters from the end. Returns the contents."""
	fragfree(); g3(); fd = os.open(M + '/f', os.O_WRONLY | os.O_CREAT); os.pwrite(fd, b'x', 8 << 20); os.close(fd); g3um(); mnt(); os.truncate(M + '/f', 0); os.sync(); um()
	mnt('sparse')
	with open(M + '/f', 'wb', 0) as f:
		for i in range(900)[::-1]:
			os.pwrite(f.fileno(), A[(i * C + 7) % (1 << 19):][:C], i * C); os.fsync(f.fileno())
	os.sync(); um(); return bytearray(b''.join(A[(i * C + 7) % (1 << 19):][:C] for i in range(900)))

def s_fnosp():
	"""No room for the frame: a hole over the border of two segments, the volume filled up, then writes into the hole."""
	want = border_file(); s0 = segs('f'); p = M + '/f'; q = s0[1]; o = q[0] - 20
	mnt('sparse'); fd = os.open(p, os.O_WRONLY); r = err(lambda: d.falloc(fd, d.KEEP | d.PUNCH, o * C, 40 * C)); os.close(fd); want[o * C:(o + 40) * C] = bytes(40 * C); os.sync()
	with open(M + '/fill2', 'wb', 0) as f:
		for n in (1 << 20, C):
			while err(lambda: f.write(bytes(n))) == n:
				pass
		err(lambda: os.fsync(f.fileno()))
	os.sync(); note('  segments %s; hole of 40 clusters at %d: %s; free after filling the volume: %d clusters' % ([x[:2] for x in s0], o, r, os.statvfs(M).f_bfree))
	def look(j, b):
		g = err(lambda: open(p, 'rb').read())
		if not isinstance(g, bytes):
			return g
		rest = g[:j * C] + g[(j + 1) * C:] == bytes(want[:j * C] + want[(j + 1) * C:]); c = g[j * C:(j + 1) * C]
		return '%s, the rest %s' % ('the new data' if c == b else 'still a hole' if c == bytes(C) else 'WRONG', 'right' if rest else 'WRONG')
	for j in (q[0] + 1, q[0] - 3, q[0] + 17, q[0] - 19):
		fd = os.open(p, os.O_WRONLY); b = B[j * C % (1 << 18):][:C]; w = err(lambda: os.pwrite(fd, b, j * C)); e = err(lambda: os.fsync(fd)); os.close(fd); x = look(j, b); err(os.sync); um(); st = d.st(); m = meta(); mnt('sparse,force'); y = look(j, b)
		if 'new data' in y:
			want[j * C:(j + 1) * C] = b
		bad = 'WRONG' in x + y or not st.startswith(CLEAN) or m or not ('rest' in x and 'rest' in y)
		note('  %swrite of cluster %d (segment (%d, %d)): %s, fsync %s; read: %s; after a new mount: %s; %s; %s' % ('BAD ' if bad else '', j, q[0], q[1], w, e, x, y, st, m or 'boot sector and $MFT right')); dmesg(BADMSG, 6)
	um()

def s_collfail():
	"""Each allocation of a collapse or an insertion fails in turn. The file has to be as before or as after it, and nothing may be reported."""
	import ctypes
	failinit()
	for kind, ins in (('normal', False), ('sparse', False), ('sparse', True)):
		if kind == 'normal':
			fresh('128M'); mnt()
			with open(M + '/f', 'wb', 0) as f, open(M + '/g', 'wb', 0) as g:
				for i in range(900):
					b = A[(i * C + 7) % (1 << 19):][:C]
					for h in (f, g):
						os.pwrite(h.fileno(), b, i * C); os.fsync(h.fileno())
			os.sync(); um(); want = b''.join(A[(i * C + 7) % (1 << 19):][:C] for i in range(900))
		else:
			want = bytes(border_file())
		s0 = segs('f'); n = s0[0][1] + 1; n2 = s0[1][1] + 1; o, l = (n, 3) if ins else (0, n2 + 10)
		if kind == 'sparse':
			o, l = o // 16 * 16, max(16, l // 16 * 16)
		new = want[:o * C] + bytes(l * C) + want[o * C:] if ins else want[:o * C] + want[(o + l) * C:]; keep(); res = {}; opt = 'sparse' if kind == 'sparse' else ''; p = M + '/f'
		def state():
			g = err(lambda: open(p, 'rb').read())
			return g if not isinstance(g, bytes) else 'as before' if g == want else 'as after' if g == new else 'WRONG, %d bytes' % len(g)
		for k in range(1, 300):
			again(opt); fd = os.open(p, os.O_RDWR); r, e, more = nth(k, 'fallocate', fd, 0x20 if ins else d.COLLAPSE, ctypes.c_long(o * C), ctypes.c_long(l * C)); os.close(fd)
			a = state(); err(os.sync); um(); st = d.st(); mnt(opt + ',force' if opt else 'force'); b = state(); um()
			res.setdefault((e, a, b, st if not st.startswith(CLEAN) else 'clusters right'), []).append(k); dmesg('KASAN|BUG:|NULL|WARNING|Oops', 6)
			if not more:
				break
		note('  %s file, %s of %d clusters at %d, segments %s: %d allocations' % (kind, 'insertion' if ins else 'collapse', l, o, [x[:2] for x in s0], k))
		for t, ks in res.items():
			note('    %sfallocate %s; read: %s; after a new mount: %s; %s: allocations %s' % ('BAD ' if 'WRONG' in t[1] + t[2] else '', *t, ks if len(ks) < 12 else '%s ... %s (%d)' % (ks[:5], ks[-3:], len(ks))))

def map_or_why():
	"""The state of $Bitmap against the records, or why it cannot be told."""
	try:
		return d.st()
	except Exception as e:
		return 'the records and $Bitmap cannot be compared (%s: %s)' % (type(e).__name__, e)

def s_collrace():
	"""Collapse, insert, punch, write and read at the same time in a sparse file with many segments."""
	import random, threading, time
	border_file(); s0 = segs('f'); mnt('sparse'); p = M + '/f'; stop = time.time() + 90; cnt = {}
	def fa(mode):
		def f(r):
			fd = os.open(p, os.O_RDWR)
			try:
				d.falloc(fd, mode, r.randrange(0, max(1, os.fstat(fd).st_size // C // 16 - 1)) * 16 * C, 16 * C)
			finally:
				os.close(fd)
		return f
	def wr(r):
		fd = os.open(p, os.O_WRONLY)
		try:
			os.pwrite(fd, B[:C], r.randrange(900) * C)
		finally:
			os.close(fd)
	def loop(name, fn):
		r = random.Random(name)
		while time.time() < stop:
			e = err(lambda: fn(r)); k = (name, e if isinstance(e, str) else 'ok'); cnt[k] = cnt.get(k, 0) + 1
	th = [threading.Thread(target=loop, args=a) for a in (('collapse', fa(d.COLLAPSE)), ('insert', fa(0x20)), ('punch', fa(d.KEEP | d.PUNCH)), ('write', wr), ('write 2', wr), ('read', lambda r: len(open(p, 'rb').read())))]
	[t.start() for t in th]; [t.join() for t in th]
	a = err(lambda: len(open(p, 'rb').read())); err(os.sync); um(); note('  before the checks: %s' % sorted(cnt.items())); m = meta(); note('  %s' % (m or 'boot sector and $MFT right')); st = map_or_why(); s1 = err(lambda: [x[:2] for x in segs('f')]); mnt('sparse,force'); b = err(lambda: len(open(p, 'rb').read())); um()
	note('  %s90 s: %s' % ('BAD ' if not st.startswith(CLEAN) or m or a != b or isinstance(a, str) else '', sorted(cnt.items())))
	note('  segments %d -> %s; read %s bytes, after a new mount %s; %s; %s' % (len(s0), len(s1) if isinstance(s1, list) else s1, a, b, st, m or 'boot sector and $MFT right')); dmesg(BADMSG, 12)

for _i in range(1, 9):
	globals()['s_collrace%d' % _i] = s_collrace

CL = ''
def fresh(size='128M'):
	sh('rm -f %s; truncate -s %s %s; mkntfs -F -Q -q %s -L T %s' % (IMG, size, IMG, CL, IMG))

def s_coll512():
	global C, CL
	C, CL = 512, '-c 512'; collapse('normal, clusters of 512 bytes', '', 'f'); C, CL = 4096, ''

def s_coll16k():
	global C, CL
	C, CL = 16384, '-c 16384'; collapse('normal, clusters of 16384 bytes', '', 'f'); C, CL = 4096, ''

def s_ncase():
	"""Names in the other case with nocase, before and after a new mount. Without nocase they are not found."""
	for opt in ('nocase', 'nocase,iocharset=utf8', 'iocharset=utf8'):
		fresh('64M'); m = 'mount -t ntfs3 -o loop,%s %s %s' % (opt, IMG, M); run(m); os.mkdir(M + '/Dir')
		for n in ('file', 'Mixed', '\u00e9t\u00e9', 'Dir/inner'):
			put(M + '/' + n, n.encode())
		os.link(M + '/file', M + '/Second')
		names = ('file', 'FILE', 'File', 'mixed', 'MIXED', '\u00c9T\u00c9', 'DIR/inner', 'dir/INNER', 'SECOND')
		look = lambda: ['%s: %s' % (n, err(lambda: open(M + '/' + n, 'rb').read().decode())) for n in names]
		a = look(); run('umount ' + M); run(m); b = look(); c = err(lambda: os.close(os.open(M + '/FILE', os.O_CREAT | os.O_EXCL | os.O_WRONLY))); l = sorted(os.listdir(M)); run('umount ' + M)
		bad = a != b or ('nocase' in opt and any('No such' in x for x in b))
		note('  %s-o %s: %s; after a new mount %s; creating FILE with O_EXCL: %s; names %s' % ('BAD ' if bad else '', opt, a, 'the same' if a == b else b, c, l)); dmesg(BADMSG, 4)

def s_ncase5():
	"""Names of one directory that differ only in case, made without nocase, then used with nocase: two names of one file, and two files."""
	plain = 'mount -t ntfs3 -o loop %s %s' % (IMG, M); m = 'mount -t ntfs3 -o loop,nocase %s %s' % (IMG, M)
	rd = lambda n: err(lambda: open(M + '/' + n, 'rb').read().decode())
	def state():
		"""Without nocase: what the directory lists, and what each of those names opens."""
		run(plain); o = {n: rd(n) for n in sorted(os.listdir(M)) if n != 'System Volume Information'}; l = {n: os.lstat(M + '/' + n).st_nlink for n in o if 'No such' not in str(o[n])}; run('umount ' + M)
		return 'listed and opened without nocase %s, link counts %s; %s' % (o, l, d.st())
	def two_names(what, warm, f):
		fresh('64M'); run(plain); put(M + '/file', b'x'); os.link(M + '/file', M + '/FILE'); run('umount ' + M); run(m)
		w = [rd(n) for n in warm]; r = err(f); left = sorted(n for n in os.listdir(M) if n != 'System Volume Information'); run('umount ' + M)
		note('  one file named file and FILE; %s%s: %s; nocase lists %s; %s' % ('after reading %s, ' % '/'.join(warm) if warm else 'after a new mount, ', what, r, left, state())); dmesg(BADMSG, 6)
	for warm in ((), ('file',), ('FILE',), ('file', 'FILE')):
		two_names('unlink FILE', warm, lambda: os.unlink(M + '/FILE'))
		two_names('unlink file', warm, lambda: os.unlink(M + '/file'))
	two_names('unlink File', (), lambda: os.unlink(M + '/File'))
	two_names('rename FILE to other', (), lambda: os.rename(M + '/FILE', M + '/other'))
	two_names('rename file to other', (), lambda: os.rename(M + '/file', M + '/other'))
	for first in ('a', 'A'):
		fresh('64M'); run(plain)
		for n in (first, 'aA'.replace(first, '')):
			put(M + '/' + n, b'the file ' + n.encode())
		run('umount ' + M); run(m); cold = {n: rd(n) for n in ('A', 'a')}; again = {n: rd(n) for n in ('A', 'a')}; r = err(lambda: os.unlink(M + '/A')); run('umount ' + M)
		note('  two files a and A (%s made first); after a new mount with nocase: %s, again %s; unlink A: %s; %s' % (first, cold, again, r, state())); dmesg(BADMSG, 6)
		fresh('64M'); run(plain)
		for n in (first, 'aA'.replace(first, '')):
			put(M + '/' + n, b'the file ' + n.encode())
		run('umount ' + M); run(m); cold = {n: rd(n) for n in ('a', 'A')}; r = err(lambda: os.unlink(M + '/a')); run('umount ' + M)
		note('  two files a and A (%s made first); after a new mount with nocase, a first: %s; unlink a: %s; %s' % (first, cold, r, state())); dmesg(BADMSG, 6)

def s_ncase6():
	"""Two files a and A of one directory, made without nocase. After a new mount with nocase, one action by one spelling on a fresh volume each time; then which file it reached."""
	plain = 'mount -t ntfs3 -o loop %s %s' % (IMG, M); m = 'mount -t ntfs3 -o loop,nocase %s %s' % (IMG, M)
	rd = lambda n: err(lambda: open(M + '/' + n, 'rb').read().decode())
	def wr(n):
		fd = os.open(M + '/' + n, os.O_WRONLY | os.O_TRUNC); os.write(fd, b'new'); os.close(fd)
	def state():
		dirty = ''
		try:
			run(plain)
		except SystemExit:
			dirty = 'volume dirty, mounted with force; '; run(plain.replace('loop', 'loop,force'))
		o = {n: rd(n) for n in sorted(os.listdir(M)) if n != 'System Volume Information'}; run('umount ' + M)
		return '%swithout nocase %s; %s' % (dirty, o, d.st())
	acts = [('read %s', lambda n: rd(n)), ('unlink %s', lambda n: os.unlink(M + '/' + n)),
		('rename %s to other', lambda n: os.rename(M + '/' + n, M + '/other')),
		('write new to %s', wr), ('rename n over %s', lambda n: os.rename(M + '/n', M + '/' + n))]
	for first in ('a', 'A'):
		for warm in ((), ('A',), ('a',)):
			for what, f in acts:
				for n in ('a', 'A'):
					fresh('64M'); run(plain)
					for x in (first, 'aA'.replace(first, '')):
						put(M + '/' + x, b'the file ' + x.encode())
					put(M + '/n', b'the file n'); run('umount ' + M); run(m)
					w = [rd(x) for x in warm]; r = err(lambda: f(n)); run('umount ' + M)
					note('  %s made first; %s%s: %s; %s' % (first, 'after reading %s %s, ' % (warm[0], w) if warm else 'after a new mount, ', what % n, r, state())); dmesg(BADMSG, 6)

def s_ncase7():
	"""With nocase: names of DOS, many pairs of names that differ only in case, creating a name in the other case, the time of lookups; and two such files without nocase."""
	import time
	plain = 'mount -t ntfs3 -o loop %s %s' % (IMG, M); m = 'mount -t ntfs3 -o loop,nocase %s %s' % (IMG, M)
	rd = lambda n: err(lambda: open(M + '/' + n, 'rb').read().decode())
	def after():
		dirty = ''
		try:
			run(plain)
		except SystemExit:
			dirty = 'volume dirty, mounted with force; '; run(plain.replace('loop', 'loop,force'))
		o = {n: rd(n) for n in sorted(os.listdir(M)) if n != 'System Volume Information'}; run('umount ' + M)
		r = sh('ntfsfix -n %s' % IMG, True)
		return '%swithout nocase %s; %s; ntfsfix -n: rc %d' % (dirty, o, d.st(), r.returncode)
	# a file with a name of DOS beside its long name, from ntfs-3g
	L = 'A Long Name.text'; D = 'ALONGN~1.TEX'
	fresh('64M'); g3(); put(M + '/' + L, b'long'); put(M + '/n', b'the file n')
	r = sh("cd %s; setfattr -h -n system.ntfs_dos_name -v '%s' '%s'" % (M, D, L), True); g3um(); keep()
	note('  name of DOS set: rc %d %s' % (r.returncode, r.stderr.strip()))
	for what, f in (('read %s' % L.upper(), lambda: rd(L.upper())), ('unlink %s' % L.upper(), lambda: os.unlink(M + '/' + L.upper())),
			('unlink %s' % L, lambda: os.unlink(M + '/' + L)), ('unlink %s' % D.lower(), lambda: os.unlink(M + '/' + D.lower())),
			('rename %s to x' % L.lower(), lambda: os.rename(M + '/' + L.lower(), M + '/x')),
			('rename n over %s' % L.lower(), lambda: os.rename(M + '/n', M + '/' + L.lower())),
			('touch %s' % L.upper(), lambda: os.utime(M + '/' + L.upper()))):
		sh('cp --sparse=always %s %s' % (T, IMG)); run(m); r = err(f); os.sync(); run('umount ' + M)
		note('  long and DOS name; after a new mount with nocase, %s: %s; %s' % (what, r, after())); dmesg(BADMSG, 6)
	# many pairs, so that the two names of a pair are often in different index buffers
	N = 1500; fresh('256M'); run(plain); os.mkdir(M + '/d')
	for i in range(N):
		for n in ('name%04d' % i, 'NAME%04d' % i):
			put(M + '/d/' + n, n.encode())
	run('umount ' + M); run(m)
	# one spelling of each pair in this mount: the dentry of a name stands for the other case as well
	s1 = lambda i: ('NAME%04d' if i % 2 else 'name%04d') % i; s2 = lambda i: ('name%04d' if i % 2 else 'NAME%04d') % i
	bad = [s1(i) for i in range(N) if rd('d/' + s1(i)) != s1(i)]
	ex = [err(lambda: os.close(os.open(M + '/d/' + n, os.O_WRONLY | os.O_CREAT | os.O_EXCL))) for n in ('Name0000', 'nAME0749', 'name0001')]
	rm = [err(lambda: os.unlink(M + '/d/' + s1(i))) for i in range(0, N, 3)]
	rn = [err(lambda: os.rename(M + '/d/' + s1(i), M + '/d/' + ('moved%04d' % i))) for i in range(1, N, 3)]
	run('umount ' + M); run(m)
	bad2 = [s2(i) for i in range(N) if rd('d/' + s2(i)) != s2(i)]; run('umount ' + M)
	dirty = ''
	try:
		run(plain)
	except SystemExit:
		dirty = 'volume dirty, mounted with force; '; run(plain.replace('loop', 'loop,force'))
	want = {}
	for i in range(N):
		want[s2(i)] = s2(i)
		if i % 3 == 1:
			want['moved%04d' % i] = s1(i)
		elif i % 3 == 2:
			want[s1(i)] = s1(i)
	got = {n: rd('d/' + n) for n in os.listdir(M + '/d')}; run('umount ' + M)
	note('  %d pairs of names that differ only in case; after a new mount with nocase, one name of each pair: %d of %d read the other file %s; creating a third spelling or an existing one: %s; unlink of every third: %s; rename of every third: %s; after another mount with nocase, the other name of each pair: %d of %d read another file %s; %sthen without nocase the directory is as expected: %s (%d names, %d expected); %s' % (N, len(bad), N, bad[:4], ex, sorted(set(rm)), sorted(set(rn)), len(bad2), N, bad2[:4], dirty, got == want, len(got), len(want), d.st())); dmesg(BADMSG, 6)
	# the time of lookups in a large directory
	N = 20000; fresh('256M'); run(m); os.mkdir(M + '/d')
	for i in range(N):
		os.close(os.open(M + '/d/file%05d' % i, os.O_WRONLY | os.O_CREAT))
	run('umount ' + M); t = {}
	for what, fmt in (('names that are not there', 'miss%05d'), ('names in the other case', 'FILE%05d'), ('names in the same case', 'file%05d')):
		for opt, mnt_ in (('nocase', m), ('no option', plain)):
			run(mnt_); os.listdir(M + '/d'); t0 = time.monotonic(); n = 0
			for i in range(N):
				try:
					os.lstat(M + '/d/' + fmt % i); n += 1
				except OSError:
					pass
			t['%s, %s' % (what, opt)] = '%d found in %.2f s' % (n, time.monotonic() - t0); run('umount ' + M)
	note('  lstat of %d names in a directory of %d, each after a new mount: %s' % (N, N, t))
	# without nocase nothing changes
	for what, f in (('read', lambda n: rd(n)), ('unlink', lambda n: os.unlink(M + '/' + n)), ('rename to other', lambda n: os.rename(M + '/' + n, M + '/other')), ('rename n over', lambda n: os.rename(M + '/n', M + '/' + n))):
		for n in ('a', 'A', 'b', 'B'):
			fresh('64M'); run(plain)
			for x in ('a', 'A', 'b', 'n'):
				put(M + '/' + x, b'the file ' + x.encode())
			run('umount ' + M); run(plain); r = err(lambda: f(n)); run('umount ' + M)
			note('  without nocase, files a, A, b, n; %s %s: %s; %s' % (what, n, r, after()))

def s_ncase8():
	"""With nocase: a rename over one of two files whose names differ only in case, and making the name a where only A is."""
	import ctypes
	plain = 'mount -t ntfs3 -o loop %s %s' % (IMG, M); m = 'mount -t ntfs3 -o loop,nocase %s %s' % (IMG, M)
	rd = lambda n: err(lambda: open(M + '/' + n, 'rb').read().decode())
	libc = ctypes.CDLL(None, use_errno=True)
	def noreplace(a, b):
		if libc.renameat2(-100, a.encode(), -100, b.encode(), 1):		# AT_FDCWD, RENAME_NOREPLACE
			raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
	def after():
		dirty = ''
		try:
			run(plain)
		except SystemExit:
			dirty = 'volume dirty, mounted with force; '; run(plain.replace('loop', 'loop,force'))
		o = {n: (rd(n) if not os.path.isdir(M + '/' + n) else 'a directory') if not os.path.islink(M + '/' + n) else 'a symlink' for n in sorted(os.listdir(M)) if n != 'System Volume Information'}; run('umount ' + M)
		r = sh('ntfsfix -n %s' % IMG, True)
		return '%swithout nocase %s; %s; ntfsfix -n: rc %d' % (dirty, o, d.st(), r.returncode)
	for names in (('a', 'A', 'n'), ('A', 'a', 'n')):
		for warm in ((), ('a',), ('A',)):
			for t in ('a', 'A'):
				fresh('64M'); run(plain)
				for x in names:
					put(M + '/' + x, b'the file ' + x.encode())
				run('umount ' + M); run(m); w = [rd(x) for x in warm]; r = err(lambda: os.rename(M + '/n', M + '/' + t)); os.sync(); run('umount ' + M)
				note('  files %s; %s, rename n over %s: %s; %s' % ('/'.join(names), 'after reading %s %s' % (warm[0], w) if warm else 'after a new mount with nocase', t, r, after())); dmesg(BADMSG, 6)
	acts = (('create a with O_EXCL', lambda: os.close(os.open(M + '/a', os.O_WRONLY | os.O_CREAT | os.O_EXCL))), ('mkdir a', lambda: os.mkdir(M + '/a')),
		('link n a', lambda: os.link(M + '/n', M + '/a')), ('symlink n a', lambda: os.symlink('n', M + '/a')),
		('rename n a without replacing', lambda: noreplace(M + '/n', M + '/a')), ('rename n a', lambda: os.rename(M + '/n', M + '/a')),
		('open a for writing with O_CREAT', lambda: os.close(os.open(M + '/a', os.O_WRONLY | os.O_CREAT))))
	for opt, mn in (('nocase', m), ('no option', plain)):
		for what, f in acts:
			fresh('64M'); run(plain); put(M + '/A', b'the file A'); put(M + '/n', b'the file n'); run('umount ' + M)
			run(mn); r = err(f); os.sync(); run('umount ' + M)
			note('  files A and n; after a new mount with %s, %s: %s; %s' % (opt, what, r, after())); dmesg(BADMSG, 6)

def s_ncase9():
	"""With nocase and windows_names: a rename that fails after the target has been removed, where the target has a twin in the other case."""
	plain = 'mount -t ntfs3 -o loop %s %s' % (IMG, M)
	rd = lambda n: err(lambda: open(M + '/' + n, 'rb').read().decode())
	def after():
		dirty = ''
		try:
			run(plain)
		except SystemExit:
			dirty = 'volume dirty, mounted with force; '; run(plain.replace('loop', 'loop,force'))
		o = {n: rd(n) for n in sorted(os.listdir(M)) if n != 'System Volume Information'}; run('umount ' + M)
		r = sh('ntfsfix -n %s' % IMG, True)
		return '%swithout the options %s; %s; ntfsfix -n: rc %d' % (dirty, o, d.st(), r.returncode)
	for names in (('aux', 'AUX', 'x'), ('aux', 'x')):
		for opt in ('nocase,windows_names', 'windows_names'):
			for t in names[:-1]:
				fresh('64M'); run(plain)
				for n in names:
					put(M + '/' + n, b'the file ' + n.encode())
				run('umount ' + M); run('mount -t ntfs3 -o loop,%s %s %s' % (opt, IMG, M)); r = err(lambda: os.rename(M + '/x', M + '/' + t)); now = {n: rd(n) for n in names}; os.sync(); run('umount ' + M)
				note('  files %s; with %s, rename x over %s: %s; then %s; %s' % ('/'.join(names), opt, t, r, now, after())); dmesg(BADMSG, 6)

def s_ncase2():
	"""After a new mount with nocase, a cold lookup by the other case, then unlink, rename and an overwriting rename; a hard-linked alias must keep its other name."""
	m = 'mount -t ntfs3 -o loop,nocase %s %s' % (IMG, M)
	ok = lambda v: 'ok' if isinstance(v, (bytes, bytearray)) else v
	out = []
	# unlink by the other case and by the on-disk name, after a cold lookup
	fresh('64M'); run(m); put(M + '/file', b'x'); run('umount ' + M)
	run(m)						# cold: the inode is not cached
	look = err(lambda: open(M + '/FILE', 'rb').read())	# a cold lookup by the other case
	rm_other = err(lambda: os.unlink(M + '/FILE'))		# unlink by the same (other) case
	rm_disk = err(lambda: os.unlink(M + '/file'))		# unlink by the on-disk name
	left = sorted(os.listdir(M)); run('umount ' + M)
	out.append('cold open FILE %s; unlink FILE %s; then unlink file %s; left %s' % (ok(look), rm_other, rm_disk, left))
	# rename by the other case
	fresh('64M'); run(m); put(M + '/file', b'x'); run('umount ' + M); run(m)
	look = err(lambda: open(M + '/FILE', 'rb').read())
	mv = err(lambda: os.rename(M + '/FILE', M + '/other'))
	left = sorted(os.listdir(M)); run('umount ' + M)
	out.append('cold open FILE %s; rename FILE->other %s; left %s' % (ok(look), mv, left))
	# an overwriting rename by the other case (both names are on disk)
	fresh('64M'); run(m); put(M + '/file', b'x'); put(M + '/dest', b'z'); run('umount ' + M); run(m)
	look = err(lambda: open(M + '/FILE', 'rb').read())
	mv = err(lambda: os.rename(M + '/FILE', M + '/DEST'))
	left = sorted(os.listdir(M)); run('umount ' + M)
	out.append('cold open FILE %s; rename FILE->DEST (over dest) %s; left %s' % (ok(look), mv, left))
	# a hard-linked alias: remove one name by the other case; the other name must stay
	fresh('64M'); run(m); put(M + '/file', b'x'); os.link(M + '/file', M + '/Second'); run('umount ' + M); run(m)
	look = err(lambda: open(M + '/SECOND', 'rb').read())	# cold lookup of the alias by the other case
	rm = err(lambda: os.unlink(M + '/SECOND'))		# remove that alias
	rest = err(lambda: open(M + '/file', 'rb').read())	# the first name must still open
	left = sorted(os.listdir(M)); run('umount ' + M)
	out.append('cold open SECOND %s; unlink SECOND %s; open file after %s; left %s' % (ok(look), rm, ok(rest), left))
	for x in out:
		note('  ' + x)
	dmesg(BADMSG, 10)

def s_ncase3():
	"""The ni_fname_name() side alone: with the inode already cached (hard-link alias), remove and rename by the other case."""
	m = 'mount -t ntfs3 -o loop,nocase %s %s' % (IMG, M)
	ok = lambda v: 'ok' if isinstance(v, (bytes, bytearray)) else v
	out = []
	# alias cached under the on-disk name, then unlink by the other case (no new mount)
	fresh('64M'); run(m); put(M + '/file', b'x'); os.link(M + '/file', M + '/Second')
	warm = err(lambda: open(M + '/Second', 'rb').read())	# cache the inode under the on-disk name
	rm = err(lambda: os.unlink(M + '/SECOND'))		# other-case unlink of the cached inode
	rest = err(lambda: open(M + '/file', 'rb').read())	# the other name must still open
	left = sorted(os.listdir(M)); run('umount ' + M)
	out.append('warm open Second %s; unlink SECOND %s; open file after %s; left %s' % (ok(warm), rm, ok(rest), left))
	# cached inode, rename by the other case
	fresh('64M'); run(m); put(M + '/file', b'x'); os.link(M + '/file', M + '/Second')
	warm = err(lambda: open(M + '/Second', 'rb').read())
	mv = err(lambda: os.rename(M + '/SECOND', M + '/third'))
	left = sorted(os.listdir(M)); run('umount ' + M)
	out.append('warm open Second %s; rename SECOND->third %s; left %s' % (ok(warm), mv, left))
	for x in out:
		note('  ' + x)
	dmesg(BADMSG, 10)

def s_ncase4():
	"""The ni_fname_name() side alone: the inode stays in the cache through an open file, its other dentry is dropped, then remove and rename by the other case."""
	m = 'mount -t ntfs3 -o loop,nocase %s %s' % (IMG, M); out = []
	for what in ('unlink SECOND', 'rename SECOND->third', 'unlink FILE (one name)'):
		fresh('64M'); run(m); put(M + '/file', b'x'); one = 'one name' in what
		if not one:
			os.link(M + '/file', M + '/Second')
		os.sync(); fd = os.open(M + ('/file' if not one else '/file'), os.O_RDONLY); other = None
		if one:		# hold the inode without its dentry: open by handle is not there, so keep it by a second mount point of the same dentry tree
			os.close(fd); fd = None
		put('/proc/sys/vm/drop_caches', b'2')
		r = err(lambda: os.unlink(M + '/SECOND') if what.startswith('unlink S') else os.rename(M + '/SECOND', M + '/third') if not one else os.unlink(M + '/FILE'))
		if fd is not None:
			os.close(fd)
		left = sorted(os.listdir(M)); run('umount ' + M); out.append('%s after drop_caches%s: %s; left %s' % (what, '' if one else ' with file held open', r, left))
	for x in out:
		note('  ' + x)
	dmesg(BADMSG, 10)

def s_punchal():
	"""Holes that do not fill a frame, at the start of a frame and elsewhere: zero now and after a new mount?"""
	for kind in ('made by ntfs3 with sparse', 'made sparse by ntfs-3g'):
		u = C if 'ntfs3' in kind else 16 * C; size = 4 * u; data = (A[:u - 1] + b'\n') * 4; res = []
		for off, ln in ((u, 100), (u, u - 1), (2 * u, 1), (u + 4, 100), (0, 100), (u - 100, 200), (u, u + 100), (u - 100, u + 200), (u, C) if u > C else (u, 2048), (u + C, C) if u > C else (u + 2048, 100)):
			fresh('64M')
			if 'ntfs3' in kind:
				mnt('sparse'); put(M + '/f', data)
			else:
				g3(); put(M + '/f', data); fd = os.open(M + '/f', os.O_WRONLY); os.pwrite(fd, b'x', 8 << 20); os.close(fd); g3um(); mnt(); os.truncate(M + '/f', size)
			os.sync(); um(); fl = sflags('f') if not res else fl; mnt('sparse'); fd = os.open(M + '/f', os.O_RDWR); r = err(lambda: d.falloc(fd, d.KEEP | d.PUNCH, off, ln)); os.close(fd)
			want = data[:off] + bytes(ln) + data[off + ln:] if r == 'ok' else data
			def state():
				g = err(lambda: open(M + '/f', 'rb').read())
				return g if not isinstance(g, bytes) else 'right' if g == want else 'the old data' if g == data else 'WRONG'
			a = state(); os.sync(); um(); mnt('sparse'); b = state(); um(); bad = (a, b) != ('right', 'right')
			res.append('%s%d bytes at %d: %s, read %s, after a new mount %s' % ('BAD ' if bad else '', ln, off, r, a, b))
		note('  %s (flags %s), frame %d bytes:' % (kind, fl, u))
		for x in res:
			note('    ' + x)
		dmesg(BADMSG, 6)
	# as in the message of the patch
	fresh('64M'); mnt('sparse'); r = sh("cd %s && yes | head -c 16384 > f && fallocate -p -o 4096 -l 100 f; echo fallocate $?; yes | head -c 16384 | cmp f - && echo same; od -c -j 4090 -N 16 f | head -2" % M, True); note('  yes | head -c 16384 > f; fallocate -p -o 4096 -l 100 f; cmp: %s %s' % (r.stdout.strip(), r.stderr.strip())); um()

if __name__ == '__main__':
	cur = sys.argv[3]
	for k, v in list(vars(k5).items()) + list(vars(k5.k4).items()) + list(vars(rework).items()) + list(vars(d).items()) + list(globals().items()):
		if k.startswith('s_'):
			setattr(ads, k, v)
	ads.main()
