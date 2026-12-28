#!/usr/bin/env python3
# Is a change to a named stream on disk after umount, sync() or fsync()?
#   ads.py <out> <kernel name> <section>...
# The volumes are filled by ntfs-3g and read back by ntfscat, so that only
# the change itself goes through ntfs3.
import fcntl, hashlib, mmap, os, random, shutil, struct, subprocess, sys, threading, time

out, kname = sys.argv[1:3]
W = '/run/w'
IMG, M, SNAP = W + '/d.raw', W + '/m', W + '/snap.raw'
rnd = random.Random(1)
A, B = rnd.randbytes(2 << 20), rnd.randbytes(2 << 20)
log = None

def note(s):
	print(s, flush=True)
	log.write(s + '\n'); log.flush()

def sh(c, ok=False):
	if kname[-1] == 'm':		# there ads is not the default, setuid needs permissions, and prealloc is gone
		c = c.replace('mount -t ntfs3 ', 'mount -t ntfs3 -o ads,permissions ').replace(',prealloc=0', '')
	r = subprocess.run(c, shell=True, capture_output=True, text=True, stdin=subprocess.DEVNULL)
	if r.returncode and not ok:
		raise SystemExit('%s: %d %s %s' % (c, r.returncode, r.stdout, r.stderr))
	return r

def dmesg(pat='KASAN|ntfs_bad_inode|CPU:|attr_|BUG|WARNING|possible|deadlock|UBSAN|Oops|Call Trace| ntfs3\\(|ni_|al_|ntfs_', n=40):
	r = sh("dmesg | grep -E '%s' | grep -v 'is not supported' | head -%d; dmesg -C" % (pat, n), True)
	for l in r.stdout.splitlines():
		note('  dmesg: ' + l)

def fresh(size='128M'):
	sh('rm -f %s; truncate -s %s %s; mkntfs -F -Q -q -L T %s' % (IMG, size, IMG, IMG))

def mnt(opt=''):
	sh('mount -t ntfs3 -o loop%s %s %s' % (',' + opt if opt else '', IMG, M))

def um():
	sh('umount ' + M)

def g3():
	sh('ntfs-3g -o streams_interface=windows %s %s' % (IMG, M))

def g3um():
	sh('umount %s' % M)
	for i in range(100):		# the daemon closes the image after umount
		if sh('fuser %s' % IMG, True).returncode:
			return
		time.sleep(.05)
	raise SystemExit('ntfs-3g still holds the image')

def cat(img, path, stream):
	"""None: no such stream."""
	r = subprocess.run(['ntfscat', '-f', '-n', stream, img, path] if stream else ['ntfscat', '-f', img, path],
	                   capture_output=True, stdin=subprocess.DEVNULL)
	if r.returncode:
		return None if b'annot find attribute' in r.stderr else 'ntfscat: ' + r.stderr.decode().strip()[:120]
	return r.stdout

def desc(x):
	if x is None:
		return 'absent'
	if isinstance(x, str):
		return x
	return '%d:%s' % (len(x), hashlib.sha1(x).hexdigest()[:6])

def diff(want, got):
	if want == got:
		return 'ok'
	s = 'LOST want %s got %s' % (desc(want), desc(got))
	if isinstance(want, bytes) and isinstance(got, bytes) and len(want) == len(got):
		i = next(i for i in range(len(want)) if want[i] != got[i])
		s += ' (first difference at %d, there %s)' % (i, 'zeros' if not any(got[i:i + 16]) else 'other data')
	return s

def pw(fd, b, off):
	assert os.pwrite(fd, b, off) == len(b)

# --- the operations.  Each has the first contents (None: no stream) and a
# function that takes an fd and gives the contents that are expected after.
def o_create(fd): return b''
def o_new(fd): pw(fd, B[:200], 0); return B[:200]
def o_newbig(fd): pw(fd, B[:20000], 0); return B[:20000]
def o_overres(fd): pw(fd, B[:50], 10); return A[:10] + B[:50] + A[60:200]
def o_grow(fd): pw(fd, B[:20000], 200); return A[:200] + B[:20000]
def o_app(fd): pw(fd, B[:9000], 20000); return A[:20000] + B[:9000]
def o_over(fd): pw(fd, B[:4096], 4096); return A[:4096] + B[:4096] + A[8192:20000]
def o_up(fd): os.ftruncate(fd, 60000); return A[:20000] + bytes(40000)
def o_upwr(fd):
	os.ftruncate(fd, 1 << 20); pw(fd, B[:5000], 500000)
	return A[:20000] + bytes(480000) + B[:5000] + bytes((1 << 20) - 505000)
def o_down(fd): os.ftruncate(fd, 5000); return A[:5000]
def o_zero(fd): os.ftruncate(fd, 0); return b''
def o_otrunc(fd): pw(fd, B[:300], 0); return B[:300]
def mm(fd, size, off, b):
	m = mmap.mmap(fd, size); m[off:off + len(b)] = b; m.flush(); m.close()
def o_mmres(fd): mm(fd, 200, 20, B[:30]); return A[:20] + B[:30] + A[50:200]
def o_mm(fd): mm(fd, 20000, 10000, B[:30]); return A[:10000] + B[:30] + A[10030:20000]
def o_mmtail(fd):
	os.ftruncate(fd, 50000); mm(fd, 50000, 45000, B[:30])
	return A[:20000] + bytes(25000) + B[:30] + bytes(4970)
def o_falloc(fd): os.posix_fallocate(fd, 0, 100000); return A[:200] + bytes(99800)

OPS = [('create', None, o_create), ('new', None, o_new), ('newbig', None, o_newbig),
       ('overres', 200, o_overres), ('grow', 200, o_grow), ('app', 20000, o_app),
       ('over', 20000, o_over), ('up', 20000, o_up), ('upwr', 20000, o_upwr),
       ('down', 20000, o_down), ('zero', 20000, o_zero), ('otrunc', 20000, o_otrunc),
       ('mmres', 200, o_mmres), ('mm', 20000, o_mm), ('mmtail', 20000, o_mmtail),
       ('falloc', 200, o_falloc),
       ('delres', 200, None), ('delbig', 20000, None), ('del1m', 1 << 20, None)]

def put(p, b):
	with open(p, 'wb') as f:
		f.write(b)

def fill(lst):
	fresh(); g3()
	for n, first, f in OPS:
		p = '%s/%s' % (M, n)
		put(p, b'base file ' + n.encode())
		if first is not None:
			put(p + ':s', A[:first])
		if lst:
			for i in range(24):
				put('%s:pad%02d' % (p, i), b'pad%02d' % i * 40)
	g3um()

class Img:
	"""MFT records of an image, read without any NTFS library."""
	def __init__(self, img):
		import ntfspoke
		self.p = ntfspoke; self.v = ntfspoke.Vol(img)
	def name(self, raw):
		return raw[struct.unpack_from('<H', raw, 10)[0]:][:2 * raw[9]].decode('utf-16-le', 'replace')
	def lists(self):
		"""Attribute lists that disagree with the records they describe."""
		bad, n, ext = [], 0, 0
		for r in range(24, self.v.runs[-1][0] * self.v.cs // self.v.rs + self.v.runs[-1][2] * self.v.cs // self.v.rs):
			b = self.v.rec(r)
			if b[:4] != b'FILE' or not b[0x16] & 1 or struct.unpack_from('<Q', b, 0x20)[0]:
				continue
			base = list(self.p.attrs(b)); al = [a for a in base if a['type'] == 0x20]
			if not al:
				continue
			n += 1; a = al[0]
			if a['nonres']:
				d = b''.join(self.v.read(l * self.v.cs, c * self.v.cs) for _, l, c in self.p.runs(a['raw']))
				d = d[:struct.unpack_from('<Q', a['raw'], 0x30)[0]]
			else:
				d = a['data']
			ents, o = set(), 0
			while o + 0x1a <= len(d):
				t, sz, nl, no = struct.unpack_from('<IHBB', d, o); ref, i = struct.unpack_from('<QH', d, o + 0x10)
				if not sz:
					break
				ents.add((ref & 0xffffffffffff, t, d[o + no:o + no + 2 * nl].decode('utf-16-le', 'replace'), i)); o += sz
			have = {(r, a['type'], self.name(a['raw']), a['id']) for a in base if a['type'] != 0x20}
			for x in {e[0] for e in ents} - {r}:
				e = self.v.rec(x)
				if e[:4] == b'FILE' and e[0x16] & 1 and struct.unpack_from('<Q', e, 0x20)[0] & 0xffffffffffff == r:
					have |= {(x, a['type'], self.name(a['raw']), a['id']) for a in self.p.attrs(e)}
			ext += sum(1 for h in have if h[2] == 's' and h[0] != r)
			for w, z in (('listed but missing', ents - have), ('there but not listed', have - ents)):
				bad += ['record %d: %s: %s' % (r, w, sorted('%#x "%s" in %d' % (q[1], q[2], q[0]) for q in z)[:3])] if z else []
		self.v.f.close()
		return n, ext, bad

def pads(img, n):
	return sum(cat(img, n, 'pad%02d' % i) == b'pad%02d' % i * 40 for i in range(24))

def fsck(img, tag):
	n, ext, bad = Img(img).lists()
	note('  attribute lists: %d, streams "s" in an extension record: %d, lists that are wrong: %d' % (n, ext, len(bad)))
	for l in bad[:6]:
		note('    ' + l)
	r = sh('ntfsresize -i -f -f -P %s' % img, True)
	bad = [l for l in (r.stdout + r.stderr).splitlines() if 'ERROR' in l or 'mismatch' in l or 'orrupt' in l or 'nconsist' in l]
	note('  ntfsresize -i %s: rc %d%s' % (tag, r.returncode, ''.join('\n    ' + l for l in bad[:4])))
	if shutil.which('ntfsck'):
		c = W + '/ck.raw'; sh('cp --sparse=always %s %s' % (img, c))
		r = sh('ntfsck -n %s' % c, True)
		t = [l for l in (r.stdout + r.stderr).splitlines() if l.strip()]
		note('  ntfsck -n %s: rc %d' % (tag, r.returncode))
		if r.returncode:
			for l in [x for x in t if 'Inode' in x or 'inode' in x or 'errors left' in x or 'orphan' in x and 'Found' in x][:10]:
				note('    ' + l[:160])
		os.unlink(c)

def matrix(mode, lst, held, opt, plain=False):
	note('## %s, %s%s, base file %s, -o %s' % (mode, 'THE UNNAMED DATA, ' if plain else '', 'attribute list' if lst else 'one record',
	     'open' if held else 'not opened', opt or 'defaults'))
	S, st = ('', '') if plain else (':s', 's')
	fill(lst)
	if plain:
		g3()
		for n, first, f in OPS:
			if f and first is not None:
				put('%s/%s' % (M, n), A[:first])
			elif f:
				os.unlink('%s/%s' % (M, n))
		g3um()
	mnt(opt); dmesg()
	res, want, bases = {}, {}, []
	for n, first, f in [x for x in OPS if x[2] or not plain]:
		p = '%s/%s' % (M, n)
		if held:
			bases.append(os.open(p, os.O_RDONLY))
		try:
			if f is None:
				os.unlink(p + S); want[n] = None
				fd = os.open(p, os.O_RDONLY) if mode == 'fsync' else -1	# only the base is left to sync
			else:
				fd = os.open(p + S, os.O_RDWR | os.O_CREAT | (os.O_TRUNC if n == 'otrunc' else 0), 0o644)
				want[n] = f(fd)
			if mode == 'fsync':
				os.fsync(fd)
				sh('cp --sparse=always %s %s' % (IMG, SNAP))
				res[n] = cat(SNAP, n, st)
				if lst and pads(SNAP, n) != 24:
					note('  %s: %d of 24 other streams left in the snapshot' % (n, pads(SNAP, n)))
			if fd >= 0:
				os.close(fd)
		except OSError as e:
			note('  %s: %s' % (n, e)); want.setdefault(n, None)
	if mode in ('sync', 'drop'):
		os.sync()
	if mode == 'sync':
		sh('cp --sparse=always %s %s' % (IMG, SNAP))
		res = {n: cat(SNAP, n, st) for n in want}
	if mode == 'drop':
		for i in range(3):
			open('/proc/sys/vm/drop_caches', 'w').write('3')
	for b in bases:
		os.close(b)
	um()
	last = {n: cat(IMG, n, st) for n in want}
	left = {n: pads(IMG, n) for n in want} if lst else {}
	mnt(opt)
	re = {}
	for n in want:
		try:
			re[n] = open('%s/%s%s' % (M, n, S), 'rb').read()
		except FileNotFoundError:
			re[n] = None
		except OSError as e:
			re[n] = str(e)
	um()
	nbad = 0
	for n in want:
		r = []
		if n in res and res[n] != want[n]:
			r.append('at %s: %s' % (mode, diff(want[n], res[n])))
		if last[n] != want[n]:
			r.append('after umount: ' + diff(want[n], last[n]))
		if re[n] != last[n]:
			r.append('ntfs3 reads %s' % desc(re[n]))
		if lst and left[n] != 24:
			r.append('%d of 24 other streams left' % left[n])
		if r:
			nbad += 1
			note('  %-8s %s' % (n, '; '.join(r)))
	note('  %d of %d operations wrong' % (nbad, len(want)))
	fsck(IMG, 'after umount')
	dmesg()

def s_matrix(opts=('', 'delalloc')):
	for mode in ('remount', 'drop', 'sync', 'fsync'):
		for lst in (False, True):
			for held in (False, True):
				for opt in opts:
					if opt and (held or mode == 'drop'):
						continue
					matrix(mode, lst, held, opt)
	shutil.copyfile(IMG, '%s/img-matrix-%s.raw' % (out, kname))

def s_plain():
	for mode in ('sync', 'fsync'):
		for opt in ('', 'delalloc'):
			matrix(mode, False, False, opt, True)

def s_again():
	note('## make a stream whose name was looked up or deleted before')
	fresh(); mnt(); put(M + '/f', b'f'); put(M + '/g', b'g'); put(M + '/g:s', b's')
	for w, c in (('stat f:s, which is not there', lambda: os.path.exists(M + '/f:s')), ('then create it', lambda: put(M + '/f:s', b'1')),
	             ('delete g:s', lambda: os.unlink(M + '/g:s')), ('then create it', lambda: put(M + '/g:s', b'2'))):
		try:
			note('  %s: %s' % (w, c()))
		except OSError as e:
			note('  %s: %s' % (w, e))
	um(); dmesg()

def s_newfile():
	note('## a new file and a stream of it, fsync() on the stream only')
	fresh(); mnt(); os.mkdir(M + '/d'); os.sync()
	put(M + '/d/f', b'base'); fd = os.open(M + '/d/f:s', os.O_RDWR | os.O_CREAT)
	pw(fd, B[:200], 0); os.fsync(fd)
	sh('cp --sparse=always %s %s' % (IMG, SNAP)); os.close(fd)
	note('  in the snapshot d/f:s is %s' % diff(B[:200], cat(SNAP, 'd/f', 's')))
	note('  d/f is %s' % diff(b'base', cat(SNAP, 'd/f', '')))
	um(); dmesg()

class Mft:
	"""The first record of a file in the image, for a look right after fsync()."""
	def __init__(self):
		import ntfspoke
		self.p = ntfspoke
	def data(self, ino, name=''):
		v = self.p.Vol(IMG); b = v.rec(ino); v.f.close()
		for a in self.p.attrs(b):
			raw = a['raw']
			nm = raw[struct.unpack_from('<H', raw, 10)[0]:][:2 * raw[9]].decode('utf-16-le')
			if a['type'] == 0x80 and nm == name:
				return None if a['nonres'] else a['data']

def s_contend():
	note('## fsync() while another thread changes the same file (resident data, 3000 rounds)')
	m = Mft()
	for kind in ('stream, other stream busy', 'stream, xattr busy', 'plain file, xattr busy', 'plain file, idle', 'stream, idle'):
		fresh(); mnt()
		put(M + '/f', bytes(8)); s = '' if kind.startswith('plain') else 's'
		fd = os.open(M + '/f' + (':s' if s else ''), os.O_RDWR | os.O_CREAT); pw(fd, bytes(8), 0)
		fd2 = os.open(M + '/f:t', os.O_RDWR | os.O_CREAT)
		bfd = os.open(M + '/f', os.O_RDWR); os.sync()
		ino, stop, n = os.fstat(fd).st_ino, [], [0]
		def busy():
			while not stop:
				if 'other stream' in kind:
					os.ftruncate(fd2, 0); os.pwrite(fd2, b'x' * (n[0] % 40), 0)
				else:
					os.setxattr(bfd, 'user.x', b'y' * (n[0] % 40 + 1))
				n[0] += 1
		t = threading.Thread(target=busy)
		if 'idle' not in kind:
			t.start()
		miss, first = 0, None
		for i in range(1, 3001):
			b = struct.pack('<Q', i); pw(fd, b, 0); os.fsync(fd)
			g = m.data(ino, s)
			if g != b:
				miss += 1; first = first or (i, g)
		stop.append(1)
		if t.ident:
			t.join()
		note('  %s: %d of 3000 fsync() returned 0 with the write not on disk (%d changes beside it)' % (kind, miss, n[0]))
		for x in (fd, fd2, bfd):
			os.close(x)
		um(); dmesg(n=12)

def s_unlink():
	note('## clusters of a deleted 1 MiB stream')
	fresh(); g3(); put(M + '/f', b'f'); put(M + '/f:s', A[:1 << 20]); put(M + '/g', b'g'); put(M + '/g:s', A[:1 << 20]); g3um()
	mnt(); free = lambda: os.statvfs(M).f_bfree
	a = free(); os.unlink(M + '/f:s'); os.sync(); b = free(); um(); mnt(); c = free()
	note('  free clusters: before %d, after unlink %d, after remount %d' % (a, b, c))
	os.truncate(M + '/g:s', 0); os.unlink(M + '/g:s'); os.sync(); d = free()
	note('  the same with truncate(0) before the unlink: %d' % d)
	um(); note('  f:s %s, g:s %s' % (desc(cat(IMG, 'f', 's')), desc(cat(IMG, 'g', 's')))); fsck(IMG, 'after')
	note('## a stream deleted while it is open')
	fresh(); mnt(); put(M + '/f', b'f'); put(M + '/f:s', A[:20000]); os.sync()
	fd = os.open(M + '/f:s', os.O_RDWR); os.unlink(M + '/f:s')
	for w, g in (('read', lambda: os.pread(fd, 100, 0) == A[:100]), ('write', lambda: os.pwrite(fd, b'zz', 30000)),
	             ('fsync', lambda: os.fsync(fd)), ('create it again', lambda: put(M + '/f:s', b'again')),
	             ('read it', lambda: open(M + '/f:s', 'rb').read(8)), ('close', lambda: os.close(fd))):
		try:
			note('  %s: %s' % (w, g()))
		except OSError as e:
			note('  %s: %s' % (w, e))
	try:
		um()
	except SystemExit as e:
		note(str(e))
	note('  f:s after umount: %s, f: %s' % (desc(cat(IMG, 'f', 's')), desc(cat(IMG, 'f', '')))); fsck(IMG, 'after')
	dmesg()

def s_sonly():
	for r in range(4):
		try:
			s_stress(None, r, '-only')	# not the name of the volume of s_stress()
		except SystemExit as e:
			note('STOPPED: %s' % str(e)[:60]); dmesg('refus|dirty|KASAN|BUG|ntfs3', 6); sh('umount -l %s' % M, True)

def s_stress(fss=os.environ.get('FSS'), seed=0, tag=''):
	note('## %s six processes that change streams of shared files' % ('fsstress, with' if fss else 'only'))
	fresh('2G'); mnt()
	for i in range(8):
		put('%s/f%d' % (M, i), b'%d' % i)
	os.sync()
	p = subprocess.Popen([fss, '-d', M + '/fss', '-n', '3000', '-p', '3', '-s', str(1 + seed), '-f', 'resvsp=0', '-f', 'fallocate=0'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) if fss else None
	kids = []
	for k in range(6):
		pid = os.fork()
		if not pid:
			r, st, rc, w, no = random.Random(k + 100 * seed), {}, 0, '', 0
			try:
				for i in range(1500):
					c = r.randrange(9)
					if len(st) < 6 or c == 8 and len(st) < 12:
						n = 'f%d:p%ds%d' % (r.randrange(8), k, no); no += 1	# never a name that was looked up before
					else:
						n = r.choice(sorted(st))
					q = M + '/' + n
					if c == 0 and n in st:
						w = 'unlink ' + n; os.unlink(q); del st[n]; continue
					cur = st.get(n, b''); w = 'open ' + n; fd = os.open(q, os.O_RDWR | os.O_CREAT); st[n] = cur
					w = 'op %d on %s, %d bytes' % (c, n, len(cur))
					if c < 5:
						o, l = r.randrange(len(cur) + 1), r.choice((10, 300, 5000, 60000))
						b = B[i:i + l]; pw(fd, b, o); cur = cur[:o] + b + cur[o + l:]
					elif c < 7:
						l = r.choice((0, 100, 3000, 90000)); os.ftruncate(fd, l); cur = cur[:l] + bytes(max(0, l - len(cur)))
					elif c == 7:
						os.fsync(fd)
					if os.pread(fd, 200000, 0) != cur:
						print(n, 'wrong before remount', flush=True); rc = 1
					os.close(fd); st[n] = cur
			except OSError as e:
				print('p%d: %s at %d, %s' % (k, e, i, w), flush=True); rc = 2
			with open('%s/st%d' % (W, k), 'w') as f:
				for n in st:
					f.write('%s %s\n' % (n, desc(st[n])))
			os._exit(rc)
		kids.append(pid)
	stop = []
	def flush():
		while not stop:
			os.sync(); open('/proc/sys/vm/drop_caches', 'w').write('3'); time.sleep(.2)
	t = threading.Thread(target=flush); t.start()
	rcs = [os.waitstatus_to_exitcode(os.waitpid(x, 0)[1]) for x in kids]
	if p:
		p.wait()
	stop.append(1); t.join()
	note('  fsstress exit %s, stream processes exit %s' % (p.returncode if p else '-', rcs))
	um(); mnt(); bad = tot = 0; want = {}
	for k in range(6):
		for l in open('%s/st%d' % (W, k)):
			n, d = l.split(); want[n] = d
	for n in want:
		tot += 1
		try:
			g = desc(open(M + '/' + n, 'rb').read())
		except OSError as e:
			g = str(e)
		if g != want[n]:
			bad += 1
			if bad < 6:
				note('  %s: want %s got %s' % (n, want[n], g))
	have = set()
	for i in range(8):
		try:
			q = open('%s/f%d:query_streams' % (M, i), 'rb').read().replace(b'\0', b'\n').decode(errors='replace').split()
			have |= {'f%d:%s' % (i, x.split(':')[1] if ':' in x else x) for x in q}
		except OSError as e:
			note('  query_streams f%d: %s' % (i, e))
	note('  after remount: %d of %d streams wrong, %d deleted streams back' % (bad, tot, len({x for x in have if ':p' in x} - set(want))))
	note('  back: %s' % sorted({x for x in have if ':p' in x} - set(want))[:5])
	um(); import rindex; note('  ' + rindex.check(IMG)); fsck(IMG, 'after stress'); dmesg(); shutil.copyfile(IMG, '%s/img-stress%s-%s.raw' % (out, tag, kname))

# A real crash in two boots: crash1 changes streams on the disk given by $DISK
# and resets the machine; crash2 reads that disk.
CR = ['create', 'new', 'newbig', 'overres', 'grow', 'app', 'upwr', 'down', 'zero', 'mmres', 'mmtail']
def s_crash1():
	d = '/dev/vda' if os.path.exists('/dev/vda') else '/dev/sda'; sh('mount -t ntfs3 %s %s' % (d, M))
	for n, first, f in OPS:
		if n in CR:
			fd = os.open('%s/%s:s' % (M, n), os.O_RDWR | os.O_CREAT); f(fd); os.fsync(fd)
	note('  resetting'); log.close(); time.sleep(1)
	open('/proc/sys/kernel/sysrq', 'w').write('1'); open('/proc/sysrq-trigger', 'w').write('b'); time.sleep(60)
def s_crash2():
	d = '/dev/vda' if os.path.exists('/dev/vda') else '/dev/sda'; bad = 0
	fd = os.open(W + '/x', os.O_RDWR | os.O_CREAT)
	for n, first, f in OPS:
		if n in CR:
			os.ftruncate(fd, 0); pw(fd, A[:first or 0], 0); w = f(fd); g = cat(d, n, 's')
			if g != w:
				bad += 1; note('  %s: %s' % (n, diff(w, g)))
	note('  after the reset: %d of %d fsync()ed changes lost' % (bad, len(CR)))
def s_mkcrash():
	fill(False); shutil.copyfile(IMG, out + '/crash.raw')

def main():
	global log
	os.makedirs(out, exist_ok=True); os.makedirs(W, exist_ok=True)
	sh('mount -t tmpfs -o size=3g none ' + W); os.makedirs(M)
	open('/proc/sys/vm/dirty_writeback_centisecs', 'w').write('0')
	sh('dmesg -C')
	for s in sys.argv[3:]:
		log = open('%s/%s-%s.txt' % (out, s, kname), 'w')
		note('# %s %s kernel %s' % (s, kname, os.uname().release)); t0 = time.time()
		try:
			globals()['s_' + s]()
		except (SystemExit, Exception) as e:
			import traceback
			note('STOPPED: %s' % traceback.format_exc()); dmesg()
		note('END %d s' % (time.time() - t0)); log.close()
		sh('umount -l %s; losetup -D' % M, True)

if __name__ == '__main__':
	main()
