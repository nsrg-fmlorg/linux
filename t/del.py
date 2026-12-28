#!/usr/bin/env python3
# More cases for the stream patches, and the clusters of a deleted stream.
#   del.py <out> <kernel name> <section>...
# $Bitmap is compared with the runs of every record in use by the code below,
# which shares nothing with ntfs3 or ntfs-3g.
import ctypes, glob, os, shutil, struct, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import ads
from ads import A, B, IMG, M, SNAP, W, Img, cat, desc, diff, dmesg, fresh, fsck, g3, g3um, mm, mnt, note, out, kname, put, pw, sh, um

libc = ctypes.CDLL(None, use_errno=True)
KEEP, PUNCH, COLLAPSE = 1, 2, 8
def falloc(fd, mode, off, ln):
	if libc.fallocate(fd, mode, ctypes.c_long(off), ctypes.c_long(ln)):
		e = ctypes.get_errno(); raise OSError(e, os.strerror(e))

def runs(raw):
	"""(vcn, lcn or None, length)"""
	p = struct.unpack_from('<H', raw, 0x20)[0]; vcn = struct.unpack_from('<Q', raw, 0x10)[0]; lcn = 0
	while p < len(raw) and raw[p]:
		ls, os_ = raw[p] & 15, raw[p] >> 4
		ln = int.from_bytes(raw[p + 1:p + 1 + ls], 'little')
		if os_:
			lcn += int.from_bytes(raw[p + 1 + ls:p + 1 + ls + os_], 'little', signed=True)
		yield vcn, lcn if os_ else None, ln
		vcn += ln; p += 1 + ls + os_

class Map(Img):
	def check(self):
		"""(in use but free in $Bitmap, marked but nobody's, owned twice), number of records and runs of streams"""
		v = self.v; own, twice, self.recs, self.sruns, self.flags = {}, 0, 0, 0, 0
		nrec = sum(l for _, _, l in v.runs) * v.cs // v.rs
		total = struct.unpack_from('<Q', v.read(0, 512), 0x28)[0] // (v.cs // v.bps)
		bm = b''
		for r in range(nrec):
			b = v.rec(r)
			if b[:4] != b'FILE' or not b[0x16] & 1:
				continue
			for a in self.p.attrs(b):
				if r == 3 and a['type'] == 0x70:
					self.flags = struct.unpack_from('<H', a['data'], 10)[0]
				if not a['nonres']:
					continue
				nm = self.name(a['raw']); st = a['type'] == 0x80 and nm and r >= 24
				self.recs += 1 if st else 0
				for vcn, lcn, ln in runs(a['raw']):
					self.sruns += 1 if st else 0
					if lcn is None:
						continue
					if r == 6 and a['type'] == 0x80 and not nm:
						bm += v.read(lcn * v.cs, ln * v.cs)
					for c in range(lcn, lcn + ln):
						if c in own:
							twice += 1
						own[c] = r
		used = {c for c in range(total) if bm[c >> 3] >> (c & 7) & 1}
		o = {c for c in own if c < total}
		v.f.close()
		return len(o - used), len(used - o), twice

def state(img=IMG):
	m = Map(img); r = m.check()
	return r, m

def st(img=IMG):
	(f, l, t), m = state(img)
	return 'in use but free %d, marked but unused %d, owned twice %d%s' % (f, l, t, ', volume dirty' if m.flags & 1 else '')

def frag(p, q, n, opt='prealloc=0'):
	"""Two streams that grow in turn, one cluster at a time."""
	g = kname[-1] == 'm'		# there ntfs3 itself fails to write such streams
	g3() if g else mnt(opt)
	a = os.open(p, os.O_RDWR | os.O_CREAT); b = os.open(q, os.O_RDWR | os.O_CREAT)
	for i in range(n):
		o = i * 4096 % (1 << 20)
		pw(a, A[o:o + 4096], i * 4096); os.fsync(a); pw(b, B[o:o + 4096], i * 4096); os.fsync(b)
	os.close(a); os.close(b); g3um() if g else um()

def want_frag(x, n):
	return (x[:1 << 20] * (n * 4096 // (1 << 20) + 1))[:n * 4096]

# --- part 1: what fsync() of a stream has to write
def s_more():
	def snap():
		sh('cp --sparse=always %s %s' % (IMG, SNAP))
	note('## the file and its directory are new, 1 MiB in the file, fsync() of the stream only; old junk on the free clusters')
	for ctl in (False, True):
		fresh('64M'); mnt()
		junk = b'JUNK' * 1024
		with open(M + '/junk', 'wb') as f:
			try:
				while True:
					f.write(junk * 16)
			except OSError:
				pass
		os.sync(); os.unlink(M + '/junk'); os.sync(); os.mkdir(M + '/d'); os.sync()
		fd = os.open(M + '/d/f', os.O_RDWR | os.O_CREAT); pw(fd, A[:1 << 20], 0)
		s = os.open(M + '/d/f:s', os.O_RDWR | os.O_CREAT); pw(s, B[:20000], 0)
		if ctl:
			os.fchmod(fd, 0o600); note('  the same, but sync() instead'); os.sync()
		else:
			os.fsync(s)
		snap()
		note('  d/f:s: %s' % diff(B[:20000], cat(SNAP, 'd/f', 's')))
		g = cat(SNAP, 'd/f', '')
		note('  d/f (never fsync()ed): %s, bytes of old junk in it: %s' % (desc(g), g.count(b'JUNK') * 4 if isinstance(g, bytes) else '-'))
		os.close(fd); os.close(s); um(); dmesg()
	note('## the file is old, its 1 MiB of new data was not written yet, fsync() of the stream only; old junk on the free clusters')
	for first in (0, 5000):
		fresh('64M'); mnt()
		put(M + '/f', A[:first]); put(M + '/f:s', b's'); os.sync()
		with open(M + '/junk', 'wb') as f:
			try:
				while True:
					f.write(junk * 16)
			except OSError:
				pass
		os.sync(); os.unlink(M + '/junk'); os.sync()
		fd = os.open(M + '/f', os.O_RDWR); pw(fd, A[first:1 << 20], first)
		s = os.open(M + '/f:s', os.O_RDWR); pw(s, B[:300], 0); os.fsync(s); snap()
		g = cat(SNAP, 'f', '')
		note('  file had %d bytes: f:s %s; f: %s, bytes of old junk in it: %s' % (first, diff(B[:300], cat(SNAP, 'f', 's')), desc(g), g.count(b'JUNK') * 4 if isinstance(g, bytes) else '-'))
		os.close(fd); os.close(s); um(); dmesg()
	note('## valid size of a stream moves, its size does not')
	def wr(fd): pw(fd, B[:5000], 500000)
	def mmw(fd): mm(fd, 1 << 20, 500000, B[:5000])
	for how in ('fsync', 'fdatasync', 'O_DSYNC', 'sync', 'drop_caches', 'remount'):
		for nm, w in (('write', wr), ('mmap', mmw)):
			fresh('64M'); mnt(); put(M + '/f', b'f'); fd = os.open(M + '/f:s', os.O_RDWR | os.O_CREAT); pw(fd, A[:20000], 0); os.ftruncate(fd, 1 << 20)
			os.fsync(fd); os.close(fd); um(); mnt()
			fd = os.open(M + '/f:s', os.O_RDWR | (os.O_DSYNC if how == 'O_DSYNC' else 0)); w(fd)
			if how in ('fsync', 'fdatasync'):
				getattr(os, how)(fd)
			elif how == 'sync':
				os.sync()
			if how == 'O_DSYNC' and nm == 'mmap':
				os.close(fd); um(); continue
			if how in ('drop_caches', 'remount'):
				os.close(fd); fd = -1
			if how == 'drop_caches':
				for i in range(3):
					open('/proc/sys/vm/drop_caches', 'w').write('3')
				x = open(M + '/f:s', 'rb').read(); um(); r = cat(IMG, 'f', 's')
				r = r if x == r else 'ntfs3 reads ' + desc(x)
			elif how == 'remount':
				um(); r = cat(IMG, 'f', 's')
			else:
				snap(); r = cat(SNAP, 'f', 's'); os.close(fd); um()
			note('  %s, %s: %s' % (nm, how, diff(A[:20000] + bytes(480000) + B[:5000] + bytes((1 << 20) - 505000), r)))
	dmesg()
	note('## a stream that is made and never written')
	for how in ('fsync', 'sync', 'drop_caches', 'remount', 'fsync of the file'):
		for new in (False, True):
			fresh('64M'); mnt()
			if not new:
				put(M + '/f', b'f'); os.sync()
			fd = os.open(M + '/f', os.O_RDWR | os.O_CREAT); s = os.open(M + '/f:s', os.O_RDWR | os.O_CREAT)
			if how == 'fsync':
				os.fsync(s)
			elif how == 'sync':
				os.sync()
			elif how == 'fsync of the file':
				os.fsync(fd)
			if 'sync' in how:
				snap(); r = cat(SNAP, 'f', 's'); os.close(s); os.close(fd); um()
			else:
				os.close(s); os.close(fd)
				if how == 'drop_caches':
					for i in range(3):
						open('/proc/sys/vm/drop_caches', 'w').write('3')
				um(); r = cat(IMG, 'f', 's')
			note('  %s, %s file: %s' % (how, 'new' if new else 'old', diff(b'', r)))
	dmesg()
	note('## a file with two names, the stream changed through the second')
	fresh('64M'); mnt(); os.mkdir(M + '/d'); put(M + '/d/f', b'f'); put(M + '/d/f:s', A[:100]); os.sync(); os.link(M + '/d/f', M + '/g')
	s = os.open(M + '/g:s', os.O_RDWR); pw(s, B[:9000], 0); os.fsync(s); snap(); os.close(s); um()
	note('  through d/f: %s; through g: %s' % (diff(B[:9000], cat(SNAP, 'd/f', 's')), diff(B[:9000], cat(SNAP, 'g', 's'))))
	note('## a stream spread over several records')
	fresh('64M'); mnt(); put(M + '/f', b'f'); um(); frag(M + '/f:s', M + '/f:t', 1500); m = state()[1]
	note('  %d records, %d runs; s %s, t %s; %s' % (m.recs, m.sruns, diff(want_frag(A, 1500), cat(IMG, 'f', 's')), diff(want_frag(B, 1500), cat(IMG, 'f', 't')), st()))
	mnt(); fd = os.open(M + '/f:s', os.O_RDWR); pw(fd, B[:4096], 1500 * 4096); os.fsync(fd); snap()
	note('  append and fsync(): %s' % diff(want_frag(A, 1500) + B[:4096], cat(SNAP, 'f', 's')))
	os.ftruncate(fd, 700 * 4096); os.fsync(fd); snap()
	note('  cut and fsync(): %s' % diff(want_frag(A, 700), cat(SNAP, 'f', 's')))
	os.close(fd); um(); fsck(IMG, 'after'); dmesg()

# --- part 2: the clusters of a deleted stream
def tryit(l, w, f):
	try:
		r = f(); l.append('%s ok' % w if r is None else '%s %s' % (w, r))
	except OSError as e:
		l.append('%s %s' % (w, e.strerror))

def other():
	"""Take clusters while the deleted stream is still open."""
	put(M + '/other', B * 4); os.sync()

def variants():
	"""name -> what to do with f:s; each closes what it opened."""
	f, s = M + '/f', M + '/f:s'
	ul = lambda: os.unlink(s)
	def op(): return os.open(s, os.O_RDWR)
	def v_closed(l, w): ul()
	def v_open(l, w):
		fd = op(); ul(); other(); os.sync()
		for i in range(2):
			open('/proc/sys/vm/drop_caches', 'w').write('3')
		l.append('read while open ' + ('right' if os.pread(fd, len(w) + 1, 0) == w else 'WRONG')); os.close(fd)
	def v_write(l, w):
		fd = op(); ul(); tryit(l, 'overwrite', lambda: pw(fd, B[:5000], 0)); tryit(l, 'append', lambda: pw(fd, B[:50000], len(w))); tryit(l, 'fsync', lambda: os.fsync(fd)); other(); os.close(fd)
	def v_overwrite(l, w):
		fd = op(); ul(); tryit(l, 'overwrite', lambda: pw(fd, B[:5000], 0)); other(); os.sync(); os.close(fd)
	def v_trunc(l, w):
		for n in (len(w) + 100000,):
			fd = op(); ul(); tryit(l, 'truncate up', lambda: os.ftruncate(fd, n)); other(); os.close(fd)
	def v_cut(l, w):
		fd = op(); ul(); tryit(l, 'truncate down', lambda: os.ftruncate(fd, len(w) // 2)); tryit(l, 'truncate 0', lambda: os.ftruncate(fd, 0)); other(); os.close(fd)
	def v_falloc(l, w):
		fd = op(); ul(); tryit(l, 'fallocate', lambda: falloc(fd, 0, 0, len(w) + 200000)); tryit(l, 'punch', lambda: falloc(fd, KEEP | PUNCH, 0, 65536)); tryit(l, 'collapse', lambda: falloc(fd, COLLAPSE, 0, 65536)); other(); os.close(fd)
	def v_dirty(l, w):
		fd = op(); pw(fd, B[:300000], len(w)); ul(); os.sync(); other(); os.close(fd)
	def v_dirtyclose(l, w):
		fd = op(); pw(fd, B[:300000], len(w)); ul(); os.close(fd)
	def v_mmap(l, w):
		fd = op(); m = __import__('mmap').mmap(fd, len(w)); m[0:5000] = B[:5000]; ul(); m[5000:9000] = B[5000:9000]; os.sync(); other(); m.close(); os.close(fd)
	def v_basefirst(l, w):
		fd = op(); os.unlink(f); other(); l.append('read ' + ('right' if os.pread(fd, len(w) + 1, 0) == w else 'WRONG'))
		tryit(l, 'append', lambda: pw(fd, B[:200000], len(w))); tryit(l, 'fsync', lambda: os.fsync(fd)); os.close(fd)
	def v_baseopen(l, w):
		b = os.open(f, os.O_RDWR); fd = op(); os.unlink(f); tryit(l, 'then unlink the stream', ul); other(); os.close(b); l.append('read ' + ('right' if os.pread(fd, len(w) + 1, 0) == w else 'WRONG')); os.close(fd)
	def v_streamfirst(l, w):
		fd = op(); ul(); os.unlink(f); other(); l.append('read ' + ('right' if os.pread(fd, len(w) + 1, 0) == w else 'WRONG')); os.close(fd)
	def v_streamfirst2(l, w):
		b = os.open(f, os.O_RDWR); fd = op(); ul(); os.unlink(f); os.close(fd); other(); os.close(b)
	def v_link(l, w):
		os.link(f, M + '/h'); fd = op(); os.unlink(M + '/h:s'); tryit(l, 'the first name still opens', lambda: os.close(op())); other(); os.close(fd)
	def v_again(l, w):
		for i in range(3):
			ul(); tryit(l, 'make it again', lambda: put(s, B[:100000]))
			if not os.path.exists(s):
				break
	return [(k[2:], v) for k, v in locals().items() if k.startswith('v_')]

def one(img, opts, what):
	"""img holds f and f:s."""
	w = cat(img, 'f', 's'); b0 = cat(img, 'f', ''); (f0, l0, t0), m = state(img)
	note('# %s: f:s %s in %d records, %d runs; before: %s' % (what, desc(w), m.recs, m.sruns, st(img)))
	if not isinstance(w, bytes):
		return 1
	sh('cp --sparse=always %s %s' % (img, IMG)); mnt()
	try:
		x = open(M + '/f:s', 'rb').read()
	except OSError as e:
		x = e.strerror
	um(); note('  ntfs3 reads it %s' % ('right' if x == w else 'WRONG: %s' % desc(x))); dmesg('KASAN|BUG|WARNING', 4)
	bad = 0
	for opt in opts:
		for n, v in variants():
			sh('cp --sparse=always %s %s' % (img, IMG)); mnt(opt); l = []
			try:
				v(l, w)
			except (OSError, AssertionError) as e:
				l.append('FAILED %s' % e)
			for q in os.listdir('/proc/self/fd'):		# what the failed case left open
				try:
					if os.readlink('/proc/self/fd/' + q).startswith(M + '/'):
						l.append('left open'); os.close(int(q))
				except OSError:
					pass
			try:
				um()
			except SystemExit as e:
				l.append(str(e)); time.sleep(1); um()
			(f, x, t), m = state()
			gone = cat(IMG, 'f', 's'); r = sh('ntfsresize -i -f -f -P %s' % IMG, True).returncode
			b = cat(IMG, 'f', '')
			ok = (f, t) == (f0, t0) and x <= l0 and (n in ('basefirst', 'again') or not isinstance(gone, bytes)) and (n in ('basefirst', 'baseopen', 'streamfirst', 'streamfirst2') or b == b0)
			bad += not ok
			note('  %s %-13s -o %-9s %s%s; ntfsresize rc %d; %s' % ('ok ' if ok else 'BAD', n, opt or 'defaults', st(), '' if n in ('basefirst', 'again') or not isinstance(gone, bytes) else ', f:s STILL THERE', r, ', '.join(l)))
			dmesg('KASAN|BUG|WARNING|deadlock|UBSAN|Oops|refcount|hung', 12)
	sh('dmesg -C'); note('  %d bad' % bad)
	return bad

def s_del():
	T = W + '/t.raw'
	def keep():
		sh('mv %s %s' % (IMG, T))
	bad = 0
	fresh('64M'); g3(); put(M + '/f', b'base'); put(M + '/f:s', A[:1 << 20]); g3um(); keep()
	bad += one(T, ('', 'delalloc', 'discard'), 'one run')
	fresh('64M'); g3(); put(M + '/f', b'base'); put(M + '/f:s', A[:20000]); [put('%s/f:pad%02d' % (M, i), b'p' * 60) for i in range(24)]; g3um(); keep()
	bad += one(T, ('', 'delalloc'), 'small, beside 24 streams (attribute list)')
	fresh('64M'); mnt(); put(M + '/f', b'base'); os.sync(); um(); frag(M + '/f:s', M + '/f:t', 1500); mnt(); put(M + '/f:u', A[:9000]); um(); keep()
	bad += one(T, ('', 'delalloc'), 'spread over records')
	fresh('64M'); mnt('sparse'); put(M + '/f', b'base'); fd = os.open(M + '/f:s', os.O_RDWR | os.O_CREAT); os.ftruncate(fd, 3 << 20)
	for i in range(0, 40, 2):
		pw(fd, A[:9000], i * 65536)
	os.fsync(fd); os.close(fd); um(); keep()
	bad += one(T, ('', 'sparse', 'sparse,delalloc'), 'sparse, made by ntfs3')
	for v in sorted(glob.glob(HERE + '/win-*.raw') + glob.glob(out + '/win-*.raw')):
		bad += one(v, ('', 'delalloc'), 'made by Windows, ' + os.path.basename(v)[4:-4])
		if 'compressed' in v or 'sparse' in v:
			sh('cp --sparse=always %s %s' % (v, IMG)); mnt(); os.unlink(M + '/f:s'); os.sync(); um()
			shutil.copyfile(IMG, '%s/left-%s-%s.raw' % (out, os.path.basename(v)[4:-4], kname))
	note('TOTAL bad: %d' % bad)

def s_nomem():
	"""Fail the n-th allocation in unlink() and the eviction of the stream."""
	T = W + '/t.raw'; D = '/sys/kernel/debug/failslab/'
	sh('mount -t debugfs none /sys/kernel/debug', True)
	fresh('64M'); mnt(); put(M + '/f', b'base'); os.sync(); um(); frag(M + '/f:s', M + '/f:t', 900); sh('mv %s %s' % (IMG, T))
	(f0, l0, t0), m = state(T); w = cat(T, 'f', 's'); t = cat(T, 'f', 't'); note('  %d records, before: %s' % (m.recs, st(T)))
	open(D + 'ignore-gfp-wait', 'w').write('N')
	for x in ('cache-filter',):
		open(D + x, 'w').write('N')
	open(D + 'verbose', 'w').write('0'); p = M.encode() + b'/f:s'; res = {}; bad = n = 0
	while n < 400:
		n += 1
		sh('cp --sparse=always %s %s' % (T, IMG)); mnt(); os.stat(M + '/f:s')
		fd = os.open('/proc/thread-self/fail-nth', os.O_RDWR); nb = str(n).encode()
		os.write(fd, nb); r = libc.unlink(p); e = ctypes.get_errno() if r else 0
		left = os.pread(fd, 20, 0).split(b'\0')[0].strip(); os.pwrite(fd, b'0', 0); os.close(fd)
		os.sync(); live = os.path.exists(M + '/f:s'); um()
		(f, x, tw), m = state(); g = cat(IMG, 'f', 's')
		ok = (f, tw) == (f0, t0) and x <= l0 and cat(IMG, 'f', 't') == t and (g == w if e else g is None)
		bad += not ok; res.setdefault((os.strerror(e) if e else 'done', ok), []).append(n)
		if not ok and bad < 8:
			note('  allocation %d: %s, on disk f:s %s, there %s; %s' % (n, os.strerror(e) if e else 'unlink returned 0', desc(g), live, st()))
			dmesg('KASAN|BUG|WARNING|ntfs3', 6)
		if left != b'0':
			break
	for k, v in res.items():
		note('  %s, %s: %d times (allocations %d to %d)' % (k[0], 'consistent' if k[1] else 'NOT consistent', len(v), v[0], v[-1]))
	note('  %d allocations tried, %d bad' % (n, bad)); dmesg('KASAN|BUG|WARNING|deadlock|Oops', 12)

def s_log():
	"""Every state of the disk between two writes, from dm-log-writes."""
	T, L, N = W + '/t.raw', W + '/log.raw', W + '/n.raw'
	fresh('64M'); g3()
	for x in 'fg':
		put(M + '/' + x, b'base ' + x.encode())
	put(M + '/f:s', A[:1 << 20]); put(M + '/p', A[:1 << 20]); g3um(); sh('mv %s %s' % (IMG, T))
	def do(what, act):
		sh('cp --sparse=always %s %s; rm -f %s; truncate -s 1G %s; cp --sparse=always %s %s' % (T, IMG, L, L, T, N))
		a, b = sh('losetup -f --show ' + IMG).stdout.strip(), None
		b = sh('losetup -f --show ' + L).stdout.strip()
		sec = os.path.getsize(IMG) // 512
		sh('dmsetup create --noudevsync lw --table "0 %d log-writes %s %s"' % (sec, a, b))
		dm = '/dev/' + os.path.basename(os.path.realpath(glob.glob('/sys/block/dm-*')[0])); sh('mount -t ntfs3 %s %s' % (dm, M))
		os.sync(); sh('dmsetup message lw 0 mark start'); act(); um(); sh('dmsetup remove --noudevsync lw; losetup -d %s; losetup -d %s' % (a, b))
		lf = open(L, 'rb'); s = lf.read(4096); magic, ver, nent, ss = struct.unpack_from('<QQQI', s); assert magic == 0x6a736677736872, hex(magic)
		img = open(N, 'r+b'); pos, on, n, c = ss, False, 0, {}
		for i in range(nent):
			lf.seek(pos); sect, ns, fl, dl = struct.unpack('<QQQQ', lf.read(32)); pos += ss
			if fl & 8:
				lf.seek(pos - ss + 32); on = on or lf.read(dl).startswith(b'start'); continue
			if fl & 4:
				img.seek(sect * ss); img.write(bytes(ns * ss))
			elif ns:
				lf.seek(pos); img.seek(sect * ss); img.write(lf.read(ns * ss)); pos += ns * ss
			if on and ns:
				img.flush(); r = state(N)[0]; n += 1
				k = ('in use but free' if r[0] else '') + (' marked but unused' if r[1] else '') + (' owned twice' if r[2] else '') or 'consistent'
				c.setdefault(k, []).append(n)
		img.close(); lf.close()
		note('  %s: %d writes; %s; at the end %s' % (what, n, '; '.join('%s after %d of them (%d..%d)' % (k, len(v), v[0], v[-1]) for k, v in c.items()), st(N)))
	def nw(): put(M + '/new', B[:1 << 20])
	do('delete the stream, sync()', lambda: (os.unlink(M + '/f:s'), os.sync()))
	do('delete a file of the same size, sync()', lambda: (os.unlink(M + '/p'), os.sync()))
	def fs(p):
		fd = os.open(p, os.O_RDONLY); os.fsync(fd); os.close(fd)
	do('delete the stream, fsync() of the file', lambda: (os.unlink(M + '/f:s'), fs(M + '/f')))
	do('truncate a file to 0, fsync()', lambda: (os.truncate(M + '/p', 0), fs(M + '/p')))
	do('delete the stream, write a new file, sync()', lambda: (os.unlink(M + '/f:s'), nw(), os.sync()))
	do('delete a file, write a new file, sync()', lambda: (os.unlink(M + '/p'), nw(), os.sync()))
	dmesg()

if __name__ == '__main__':
	for k, v in list(globals().items()):
		if k.startswith('s_'):
			setattr(ads, k, v)
	ads.main()
