#!/usr/bin/env python3
# Cases found by reading the first version of the patch that frees the
# clusters of a deleted stream.
#   rework.py <out> <kernel name> <section>...
import ctypes, fcntl, os, random, re, struct, subprocess, sys, threading, time
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import ads, rindex
import importlib; d = importlib.import_module('del')
from ads import A, B, IMG, M, SNAP, W, cat, desc, diff, dmesg, fresh, g3, g3um, mnt, note, put, pw, sh, um, kname
import ntfspoke
from ntfspoke import Vol, attrs
BADMSG = 'KASAN|BUG|WARNING|possible|deadlock|UBSAN|Oops|refcount|hung|circular|recursive|ntfs3|=>|lock\\)|lock\\}|lockdep'
T = W + '/t.raw'

def err(f):
	try:
		r = f(); return 'ok' if r is None else r
	except OSError as e:
		return e.strerror

def drop(n='3'):
	open('/proc/sys/vm/drop_caches', 'w').write(n)

def keep():
	sh('mv %s %s' % (IMG, T))

def again(opt=''):
	sh('cp --sparse=always %s %s' % (T, IMG)); mnt(opt)

def race(a, b, flags, delay):
	"""Descriptors (or -errno) for a[i] and b[i], opened at the same moment."""
	so = ctypes.CDLL(W + '/race.so'); n = len(a); P = ctypes.c_char_p * n; I = ctypes.c_int * n; x, y = I(), I()
	assert not so.race(P(*[q.encode() for q in a]), P(*[q.encode() for q in b]), n, flags, ctypes.c_uint(delay), x, y)
	return list(zip(x, y))

def two(fds):
	"""Do the descriptors have an inode each?  One of them grows."""
	n = os.fstat(fds[0]).st_size
	os.ftruncate(fds[0], n + 1); r = os.fstat(fds[1]).st_size != n + 1
	os.ftruncate(fds[0], n)
	return r

def s_dup():
	"""The first lookup of one stream through two directories."""
	N = 400; sh('gcc -O2 -shared -fPIC -pthread -o %s/race.so %s/race.c' % (W, HERE))
	fresh('128M'); g3(); os.mkdir(M + '/a'); os.mkdir(M + '/b')
	for i in range(N):
		put(M + '/a/%d' % i, b'base'); put(M + '/a/%d:s' % i, A[i * 4096:][:65536])
	g3um(); mnt(); [os.link(M + '/a/%d' % i, M + '/b/%d' % i) for i in range(N)]; um(); keep()
	C = os.O_CREAT; shown = False
	for opt in ('', 'nocase'):
		for what, x, y, fl in (('s and s', 's', 's', 0), ('s and S', 's', 'S', 0), ('n and n, O_CREAT', 'n', 'n', C), ('n and N, O_CREAT', 'n', 'N', C)):
			dup = both = 0; res = {}
			for rnd in range(6):
				again(opt)
				for i in range(N):
					os.stat(M + '/a/%d' % i); os.stat(M + '/b/%d' % i)
				r = race([M + '/a/%d:%s' % (i, x) for i in range(N)], [M + '/b/%d:%s' % (i, y) for i in range(N)], os.O_RDWR | fl, (0, 0, 20, 60, 150, 400)[rnd])
				hit = None
				for i, q in enumerate(r):
					k = ', '.join('ok' if z >= 0 else os.strerror(-z) for z in q); res[k] = res.get(k, 0) + 1
					if min(q) >= 0:
						both += 1
						if two(q):
							dup += 1; hit = i
				if hit is not None and x == y == 's' and not shown:
					shown = True; stale(r, hit)
				for q in r:
					for z in q:
						try:
							os.close(z) if z >= 0 else None
						except OSError:
							pass
				um()
			note('  %s, -o %s: both opened %d times, two inodes %d times; %s; %s' % (what, opt or 'defaults', both, dup, res, d.st())); dmesg(BADMSG, 30)
	note('## a stream of a directory')
	again(); note('  open a:s: %s; create a:s: %s' % (err(lambda: os.close(os.open(M + '/a:s', os.O_RDONLY))), err(lambda: os.close(os.open(M + '/a:s', os.O_RDWR | os.O_CREAT))))); um(); dmesg(BADMSG, 12)

def stale(r, i):
	"""r[i]: two inodes of one stream.  Unlink one, give its clusters away, use the other."""
	os.close(r[i][0]); fd = r[i][1]; want = A[i * 4096:][:65536]; os.unlink(M + '/a/%d:s' % i); os.sync()
	with open(M + '/new', 'wb') as f:
		try:
			while True:
				f.write(b'NEWFILE.' * 8192)
		except OSError:
			pass
	os.sync(); os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED); x = err(lambda: os.pread(fd, 65536, 0))
	note('  two inodes, one is unlinked, a new file fills the volume; read through the other: %s' % ('right' if x == want else x if isinstance(x, str) else 'WRONG, %d bytes of the new file' % (x.count(b'NEWFILE.') * 8)))
	note('  write through it: %s' % err(lambda: pw(fd, b'stale!!!' * 512, 8192))); os.sync(); drop()
	y = open(M + '/new', 'rb').read(); note('  the new file: %s' % ('right' if not y.count(b'stale!!!') else 'WRONG, %d bytes that were written to the stream' % (y.count(b'stale!!!') * 8)))

def names(p):
	return ', '.join('%s (%d links, %d bytes)' % (n, os.stat(p + '/' + n).st_nlink, os.stat(p + '/' + n).st_size) for n in sorted(os.listdir(p)) if not n.startswith('$'))

def s_ln():
	"""A hard link to a stream."""
	fresh('64M'); g3(); put(M + '/f', b'base'); put(M + '/f:s', A[:1 << 20]); g3um(); keep()
	s, g = M + '/f:s', M + '/g'
	for what, acts in (('ln f:s g', ()), ('ln f:s g; rm f:s', (s,)), ('ln f:s g; rm g', (g,)), ('ln f:s g; rm f:s g', (s, g)), ('ln f:s g; rm g f:s', (g, s))):
		again(); l = [err(lambda: os.link(s, g))]
		for p in acts:
			l.append(err(lambda: os.unlink(p)))
		os.sync(); um(); r = d.st(); mnt(); n = names(M); um()
		note('  %s: %s; stream %s; after a new mount %s; %s' % (what, ', '.join(l), desc(cat(IMG, 'f', 's')), n, r)); dmesg(BADMSG, 10)

def poke(kind):
	"""Make the sizes or the runs of f:s wrong."""
	v = Vol(IMG); n = 0; seg = []
	for r in range(24, sum(x[2] for x in v.runs) * v.cs // v.rs):
		b = v.rec(r)
		if b[:4] != b'FILE' or not b[0x16] & 1:
			continue
		for a in attrs(b):
			if a['type'] == 0x80 and a['nonres'] and a['raw'][9] == 1 and a['raw'][struct.unpack_from('<H', a['raw'], 10)[0]:][:2] == b's\0':
				seg.append((struct.unpack_from('<Q', a['raw'], 0x10)[0], r, a['off'], struct.unpack_from('<H', a['raw'], 0x20)[0]))
	seg.sort(); svcn, r, off, ro = seg[-1 if kind == 'badrun' else 0]; b = v.rec(r)
	al = struct.unpack_from('<Q', b, off + 0x28)[0]
	if kind == 'more':
		struct.pack_into('<Q', b, off + 0x28, al + 16 * v.cs)
	elif kind == 'less':
		struct.pack_into('<QQQ', b, off + 0x28, al // 2, al // 2, al // 2)
	else:
		b[off + ro] = b[off + ro] & 0xf0 | 9	# size of the length: at most 8
	v.put(r, b); v.f.close()
	return '%d segments, from %s' % (len(seg), [x[0] for x in seg])

def s_alloc():
	"""alloc_size does not agree with the runs."""
	for shape in ('one run', 'spread over records'):
		if shape == 'one run':
			fresh('64M'); g3(); put(M + '/f', b'base'); put(M + '/f:s', A[:1 << 20]); g3um()
		else:
			fresh('64M'); mnt(); put(M + '/f', b'base'); os.sync(); um(); d.frag(M + '/f:s', M + '/f:t', 1500)
		keep(); note('# %s, before: %s' % (shape, d.st(T))); t = cat(T, 'f', 't')
		for kind in ('more', 'less') + (('badrun',) if shape != 'one run' else ()):
			sh('cp --sparse=always %s %s' % (T, IMG)); n = poke(kind); mnt()
			o = err(lambda: os.stat(M + '/f:s').st_size); u = err(lambda: os.unlink(M + '/f:s')); os.sync(); um(); r = d.st(); mnt(); e = os.path.exists(M + '/f:s'); um()
			note('  %s (%s): size %s; unlink: %s; there after a new mount: %s; %s; f:t %s' % (kind, n, o, u, e, r, 'right' if cat(IMG, 'f', 't') == t else 'WRONG')); dmesg(BADMSG, 6)

EAT = '''
import mmap, sys
import time
open('/proc/self/oom_score_adj', 'w').write('1000')
l = []
while True:		# until the OOM killer takes it: before that the shrinkers get all
	m = mmap.mmap(-1, 8 << 20, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
	for i in range(0, 8 << 20, 4096): m[i] = 1
	l.append(m)
'''
def s_reclaim():
	"""A deleted stream whose inode is held only by the dentry of another
	directory: the shrinker of the dentry cache evicts it."""
	N = 300; open('/proc/self/oom_score_adj', 'w').write('-1000')
	open('/proc/sys/vm/min_free_kbytes', 'w').write('200000')	# so that reclaim starts long before the memory is gone
	fresh('128M'); g3(); os.mkdir(M + '/a'); os.mkdir(M + '/b')
	for i in range(N):
		put(M + '/a/%d' % i, b'base'); put(M + '/a/%d:s' % i, A[i * 4096:][:65536])
	g3um(); mnt(); [os.link(M + '/a/%d' % i, M + '/b/%d' % i) for i in range(N)]; um(); keep()
	free = lambda: os.statvfs(M).f_bfree
	for opt in ('discard', ''):
		for how in ('umount', 'drop_caches', 'memory pressure'):
			again(opt); f0 = free()
			for i in range(N):
				os.stat(M + '/a/%d:s' % i); os.stat(M + '/b/%d:s' % i)
			for i in range(N):
				os.unlink(M + '/a/%d:s' % i)
			os.sync(); f1 = free(); still = err(lambda: len(open(M + '/b/0:s', 'rb').read())); f2 = '-'; r = '-'
			if how == 'drop_caches':
				drop('2'); f2 = free()
			elif how != 'umount':
				stop = False
				def wr(k):
					while not stop:		# somebody else allocates and frees meanwhile
						put(M + '/w%d' % k, B[:300000]); fd = os.open(M + '/w%d' % k, os.O_RDWR); os.fsync(fd); os.close(fd)
				th = [threading.Thread(target=wr, args=(i,)) for i in range(3)]; [x.start() for x in th]
				r = [subprocess.run([sys.executable, '-c', EAT]).returncode for i in range(3)]
				stop = True; [x.join() for x in th]; [os.unlink(M + '/w%d' % k) for k in range(4) if os.path.exists(M + '/w%d' % k)]; os.sync(); f2 = free()
			um(); note('  -o %s, %s: free clusters %d at first, %d after unlink, %s after it (eater %s); b/0:s after the unlink: %s; at the end %s' % (opt or 'defaults', how, f0, f1, f2, r, still, d.st())); dmesg(BADMSG, 40)

def s_freeze():
	"""The last close of a deleted file or stream while the volume is frozen
	(by the suspend of a dm device: ntfs3 has no FIFREEZE)."""
	fresh('64M'); g3(); put(M + '/f', b'base'); put(M + '/f:s', A[:1 << 20]); put(M + '/p', A[:1 << 20]); g3um(); keep()
	open('/proc/sys/vm/dirty_writeback_centisecs', 'w').write('500')
	for n in ('p', 'f:s'):
		sh('cp --sparse=always %s %s' % (T, IMG)); lo = sh('losetup -f --show ' + IMG).stdout.strip()
		sh('dmsetup create --noudevsync fz --table "0 %d linear %s 0"' % (os.path.getsize(IMG) // 512, lo))
		dm = '/dev/' + os.path.basename(os.path.realpath([x for x in map(lambda q: '/sys/block/' + q, os.listdir('/sys/block')) if '/dm-' in x][0])); sh('mount -t ntfs3 %s %s' % (dm, M))
		fd = os.open(M + '/' + n, os.O_RDWR); os.unlink(M + '/' + n); os.sync()
		sh('dmsetup suspend --noudevsync fz'); sh('cp --sparse=always %s %s' % (IMG, SNAP)); fr = d.st(SNAP)
		th = threading.Thread(target=os.close, args=(fd,)); t = time.time(); th.start(); th.join(40); held = th.is_alive()
		time.sleep(20); c = sh('cmp -l %s %s | wc -l' % (IMG, SNAP)).stdout.strip()
		sh('dmsetup resume --noudevsync fz'); th.join(); os.sync(); um(); sh('dmsetup remove --noudevsync fz; losetup -d ' + lo)
		note('  %s: close waited for the resume: %s; the frozen volume: %s; bytes that changed on it: %s; at the end %s' % (n, held, fr, c, d.st())); dmesg(BADMSG, 30)

def rle(l):
	"""Mapping pairs of (lcn or None, length)."""
	o, p = b'', 0
	for lcn, n in l:
		e = n.to_bytes(n.bit_length() // 8 + 1, 'little')
		if lcn is None:
			o += bytes([len(e)]) + e
		else:
			x = lcn - p; p = lcn; y = x.to_bytes(x.bit_length() // 8 + 1, 'little', signed=True); o += bytes([len(e) | len(y) << 4]) + e + y
	return o + b'\0'

def s_meta():
	"""Streams of the metadata files."""
	fresh('64M'); v = Vol(IMG); total = struct.unpack_from('<Q', v.read(0, 512), 0x28)[0] // (v.cs // v.bps); L = total * 3 // 4
	b = v.rec(8)
	for a in attrs(b):		# two bad clusters
		if a['type'] == 0x80 and a['nonres']:
			last = struct.unpack_from('<Q', a['raw'], 0x18)[0]; ro = struct.unpack_from('<H', a['raw'], 0x20)[0]; q = rle([(None, L), (L, 2), (None, last + 1 - L - 2)])
			note('  $Bad: flags %#x, %d clusters, room %d, new runs %d bytes' % (struct.unpack_from('<H', a['raw'], 12)[0], last + 1, a['size'] - ro, len(q)))
			grow = (max(0, len(q) - (a['size'] - ro)) + 7) & ~7; used = struct.unpack_from('<I', b, 0x18)[0]; end = a['off'] + a['size']
			b[end:] = bytes(grow) + b[end:len(b) - grow]; b[a['off'] + ro:a['off'] + ro + len(q)] = q
			struct.pack_into('<I', b, 0x18, used + grow); struct.pack_into('<I', b, a['off'] + 4, a['size'] + grow)
	v.put(8, b); b = v.rec(6)
	for a in attrs(b):
		if a['type'] == 0x80:
			for vcn, lcn, n in d.runs(a['raw']):
				if vcn * v.cs <= L >> 3 < (vcn + n) * v.cs:
					o = lcn * v.cs + (L >> 3) - vcn * v.cs; x = int.from_bytes(v.read(o, 2), 'little') | 3 << (L & 7); v.f.seek(o); v.f.write(x.to_bytes(2, 'little'))
	v.f.close(); keep(); note('  two bad clusters at %d; before: %s' % (L, d.st(T)))
	def own():
		m = d.Map(IMG); q = [(a['type'], m.name(a['raw'])) for r in (8, 9, 10) for a in m.p.attrs(m.v.rec(r)) if a['raw'][9]]; m.v.f.close(); return ', '.join('%#x %s' % x for x in q)
	for opt in ('', 'showmeta'):
		for n in ('$BadClus:$Bad', '$Secure:$SDS', '$UpCase:$Info'):
			again(opt); o = err(lambda: '%d bytes' % os.stat(M + '/' + n).st_size); u = err(lambda: os.unlink(M + '/' + n)); os.sync()
			with open(M + '/new', 'wb') as f:
				try:
					while True:
						f.write(b'NEWFILE.' * 8192)
				except OSError:
					pass
			os.sync(); um()
			m = d.Map(IMG); r = m.check(); m = d.Map(IMG); nr = m.v.find('new')[0]; m.v.f.close()
			v = Vol(IMG); hit = any(lcn is not None and lcn < L + 2 and L < lcn + k for a in attrs(v.rec(nr)) if a['nonres'] for _, lcn, k in d.runs(a['raw'])); v.f.close()
			note('  -o %s %s: %s; unlink: %s; a new file got the bad clusters: %s; %s; named attributes of records 8 to 10: %s' % (opt or 'defaults', n, o, u, hit, d.st(), own())); dmesg(BADMSG, 6)

def s_stale():
	"""Fail the n-th allocation of an operation on an open stream, then
	delete it.  Clusters that were not lost before must not be free."""
	sh('mount -t debugfs none /sys/kernel/debug', True); D = '/sys/kernel/debug/failslab/'
	open(D + 'ignore-gfp-wait', 'w').write('N'); open(D + 'cache-filter', 'w').write('N'); open(D + 'verbose', 'w').write('0')
	fresh('64M'); mnt(); put(M + '/f', b'base'); os.sync(); um(); N = 900; d.frag(M + '/f:s', M + '/f:t', N); keep(); L = N * 4096
	note('  before: %s' % d.st(T)); t = cat(T, 'f', 't')
	INSERT = 0x20
	ops = (('append', lambda fd: (os.pwrite(fd, B[:300000], L), os.fsync(fd))), ('truncate up', lambda fd: os.ftruncate(fd, L + 300000)), ('truncate down', lambda fd: os.ftruncate(fd, L // 3)),
	       ('fallocate', lambda fd: d.falloc(fd, 0, L, 1 << 20)), ('punch', lambda fd: d.falloc(fd, d.KEEP | d.PUNCH, L // 4, L // 2)), ('collapse', lambda fd: d.falloc(fd, d.COLLAPSE, L // 4 & ~65535, 1 << 20)),
	       ('insert', lambda fd: d.falloc(fd, INSERT, L // 4 & ~65535, 1 << 20)))
	for opt in ('', 'sparse'):
		for what, op in ops:
			res = {}; n = 0; step = 1
			while n < 400:
				n += step if n < 60 else 7
				r = []
				for rm in (False, True):
					again(opt); fd = os.open(M + '/f:s', os.O_RDWR); fn = os.open('/proc/thread-self/fail-nth', os.O_RDWR)
					os.write(fn, str(n).encode()); e = err(lambda: op(fd) and None); left = os.pread(fn, 20, 0).split(b'\0')[0].strip(); os.pwrite(fn, b'0', 0); os.close(fn)
					u = err(lambda: os.unlink(M + '/f:s')) if rm else '-'
					os.close(fd); os.sync(); um(); s, m = d.state(); r.append((s, e, u, cat(IMG, 'f', 't') == t)); q = sh("dmesg | grep -cE 'KASAN|BUG|WARNING|Oops'", True).stdout.strip()
					if q != '0':
						note('  %s, allocation %d%s:' % (what, n, ', then unlink' if rm else '')); dmesg(BADMSG, 12)
					sh('dmesg -C')
				(a, e, _, ta), (b, _, u, tb) = r
				k = ('%s, unlink %s' % (e, u), 'free but in use %s, twice %s, f:t %s' % ('no' if not b[0] else 'as without unlink' if b[0] <= a[0] else 'NEW', 'no' if not b[2] else 'as without unlink' if b[2] <= a[2] else 'NEW', 'right' if tb else 'WRONG'), 'lost %s' % ('none' if not b[1] else 'as without unlink' if b[1] <= a[1] else 'more'))
				res.setdefault(k, []).append(n)
				if left != b'0':
					break
			for k, l in res.items():
				note('  -o %s, %s: %s: %d times (%d..%d)' % (opt or 'defaults', what, '; '.join(k), len(l), l[0], l[-1]))

def s_stress2(): ads.s_stress(seed=1, tag='2')
def s_stress3(): ads.s_stress(seed=2, tag='3')

def s_links():
	"""Symlinks only, and nothing else that fsstress does."""
	fresh('2G'); mnt(); os.mkdir(M + '/d'); n = 0
	for i in range(400):
		ln = 10 + i * 10
		os.symlink('x' * 200 + '/' * (ln > 200) + 'y' * max(0, ln - 201), M + '/d/l%04d' % i) if ln < 250 else os.symlink('/'.join('x' * 200 for _ in range(ln // 201 + 1))[:ln], M + '/d/l%04d' % i)
	os.sync(); um(); note('  ' + d.st()); mnt()
	bad = sum(len(os.readlink(M + '/d/l%04d' % i)) == 0 for i in range(400)); um()
	note('  400 symlinks, %d empty after a new mount' % bad); d.shutil.copyfile(IMG, '%s/img-links-%s.raw' % (ads.out, kname)); dmesg(BADMSG, 10)

def owners(p):
	return err(lambda: len(open(p, 'rb').read()))

def s_rename():
	"""The target of a rename is a stream, or looks like one."""
	fresh('64M'); g3(); os.mkdir(M + '/a'); put(M + '/a/file', b'base'); put(M + '/a/file:s', A[:1 << 20]); put(M + '/a/x', b'the x'); g3um(); mnt(); os.link(M + '/a/file', M + '/link'); um(); keep()
	a = M + '/a/'
	def ren(p, q, fl=0):
		if ads_libc.renameat2(-100, p.encode(), -100, q.encode(), fl):
			e = ctypes.get_errno(); raise OSError(e, os.strerror(e))
	ads_libc = ctypes.CDLL(None, use_errno=True)
	for what, p, q, fl, warm in (('x to file:s', 'x', 'file:s', 0, 1), ('x to file:s, never looked up', 'x', 'file:s', 0, 0), ('x to file:s, NOREPLACE', 'x', 'file:s', 1, 1), ('x and file:s, EXCHANGE', 'x', 'file:s', 2, 1),
	                             ('x to file:s, WHITEOUT', 'x', 'file:s', 4, 1), ('x to ../link:s', 'x', '../link:s', 0, 1), ('file to file:s', 'file', 'file:s', 0, 1), ('file:s to x', 'file:s', 'x', 0, 1), ('file:s to file:t', 'file:s', 'file:t', 0, 1),
	                             ('x to file:new', 'x', 'file:new', 0, 1), ('x to absent:s', 'x', 'absent:s', 0, 1)):
		again()
		if warm:
			err(lambda: os.stat(a + q))
		r = err(lambda: ren(a + p, a + q, fl)); os.sync(); put(M + '/new', B * 2); os.sync(); um(); s = d.st(); mnt()
		try:
			l = open(a + 'file:query_streams', 'rb').read().replace(b'\0', b'\n').decode().split() if os.path.exists(a + 'file') else []
		except OSError as e:
			l = e.strerror
		r = '%s, streams of file %s' % (r, l)
		note('  %s: %s; a: %s; root: %s; link:s %s; %s' % (what, r, names(M + '/a'), names(M), 'right' if err(lambda: open(M + '/link:s', 'rb').read()) == A[:1 << 20] else 'WRONG', s)); um(); dmesg(BADMSG, 8)
	for what, f in (('mkdir absent:s', lambda: os.mkdir(a + 'absent:s')), ('mkdir file:n', lambda: os.mkdir(a + 'file:n')), ('symlink file:n', lambda: os.symlink('x', a + 'file:n')), ('symlink absent:s', lambda: os.symlink('x', a + 'absent:s')),
	                ('link x absent:s', lambda: os.link(a + 'x', a + 'absent:s')), ('link x file:n', lambda: os.link(a + 'x', a + 'file:n')), ('open absent:s O_CREAT', lambda: os.close(os.open(a + 'absent:s', os.O_RDWR | os.O_CREAT))),
	                ('stat file:n, then open O_CREAT', lambda: (err(lambda: os.stat(a + 'file:n')), os.close(os.open(a + 'file:n', os.O_RDWR | os.O_CREAT)))[1])):
		again(); r = err(f); os.sync(); um(); s = d.st(); mnt(); note('  %s: %s; a: %s; %s' % (what, r, names(M + '/a'), s)); um(); dmesg(BADMSG, 8)

def s_reopen():
	"""A stream is deleted while it is open, then its name is used again."""
	fresh('64M'); g3(); os.mkdir(M + '/a'); os.mkdir(M + '/b'); put(M + '/a/f', b'base'); put(M + '/a/f:s', A[:1 << 20]); g3um(); mnt(); os.link(M + '/a/f', M + '/b/f'); um(); keep()
	RW, CR = os.O_RDWR, os.O_RDWR | os.O_CREAT
	for opt in ('', 'delalloc'):
		for hold in ('nothing', 'open', 'the dentry of b/f:s', 'b/f:s open'):
			for p in ('a/f:s', 'b/f:s'):
				for size in (200, 300000):
					again(opt); fd = os.open(M + ('/b/f:s' if 'b/' in hold else '/a/f:s'), RW); l = []
					if hold == 'the dentry of b/f:s' or hold == 'nothing':
						os.close(fd); fd = -1
					os.unlink(M + '/a/f:s'); l.append('open %s: %s' % (p, err(lambda: os.close(os.open(M + '/' + p, RW)))))
					n = -1
					try:
						n = os.open(M + '/' + p, CR); l.append('create ok, size %d' % os.fstat(n).st_size); l.append('write %s' % err(lambda: pw(n, B[:size], 0)))
					except OSError as e:
						l.append('create ' + e.strerror)
					if fd >= 0:		# the old one must not touch the new one
						l.append('old: read %s' % ('right' if err(lambda: os.pread(fd, 1 << 20, 0)) == A[:1 << 20] else 'WRONG'))
						l.append('write %s' % err(lambda: pw(fd, b'old.' * 1024, 4096))); l.append('extend %s' % err(lambda: pw(fd, b'old.' * 5000, 1 << 20)))
						l.append('truncate %s' % err(lambda: os.ftruncate(fd, 5000))); l.append('fsync %s' % err(lambda: os.fsync(fd))); l.append('punch %s' % err(lambda: d.falloc(fd, d.KEEP | d.PUNCH, 0, 4096))); l.append('mmap %s' % err(lambda: ads.mm(fd, 4096, 0, b'old!')))
						os.sync(); os.close(fd)
					if n >= 0:
						l.append('new: close %s' % err(lambda: os.close(n)))
					os.sync(); um(); g = cat(IMG, 'a/f', 's'); s = d.st()
					ok = g == B[:size] and '0, marked but unused 0, owned twice 0' in s and 'dirty' not in s
					note('  %s -o %s, held: %s, again %s, %d bytes: %s; on disk %s; %s' % ('ok ' if ok else 'BAD', opt or 'defaults', hold, p, size, ', '.join(l), 'right' if g == B[:size] else desc(g), s)); dmesg(BADMSG, 6)
	note('## 300 rounds with the old ones kept open')
	again(); fds = []; w = 0
	for i in range(300):
		x = err(lambda: fds.append(os.open(M + '/%s/f:s' % 'ab'[i % 2], CR)))
		if x != 'ok':
			w += 1; continue
		pw(fds[-1], bytes([i % 251 + 1]) * 20000, 0)
		if i % 3 == 0:
			os.fsync(fds[-1])
		if i < 299:
			err(lambda: os.unlink(M + '/%s/f:s' % 'ba'[i % 2]))
	r = sum(os.pread(q, 20000, 0) != bytes([(i if i < 299 else 299) % 251 + 1]) * 20000 for i, q in enumerate(fds)) if not w else '-'
	[err(lambda: os.close(q)) for q in fds]; um(); note('  creations that failed %d, old ones with other contents %s; on disk %s; %s' % (w, r, 'right' if cat(IMG, 'a/f', 's') == bytes([299 % 251 + 1]) * 20000 else 'WRONG', d.st())); dmesg(BADMSG, 12)

def s_order():
	order(False); order(True)

def order(base):
	"""The attribute list is not sorted: al_find_ex() stops before the entry of the stream."""
	fresh('64M'); g3(); put(M + '/f', b'base'); put(M + '/f:s', A[:1 << 20]); g3um(); mnt()
	os.setxattr(M + '/f', 'user.x', b'v' * 60)
	for i in range(24):
		put(M + '/f:z%02d' % i, b'p' * 60)
	os.sync(); um(); v = Vol(IMG); r, b = v.find('f'); la = [a for a in attrs(b) if a['type'] == 0x20][0]
	if la['nonres']:
		off = d.runs(la['raw']); off = next(off)[1] * v.cs; v.f.seek(off); l = v.f.read(struct.unpack_from('<Q', la['raw'], 0x30)[0])
	else:
		l = la['data']
	e, o = [], 0
	while o + 0x1a <= len(l):
		sz = struct.unpack_from('<H', l, o + 4)[0]
		if not sz:
			break
		e.append(l[o:o + sz]); o += sz
	ty = lambda x: struct.unpack_from('<I', x)[0]
	ea = [x for x in e if ty(x) > 0x80]; rest = [x for x in e if ty(x) <= 0x80]; i = next(i for i, x in enumerate(rest) if ty(x) == 0x80 and x[6] == 1)
	home = struct.unpack_from('<Q', rest[i], 0x10)[0] & 0xffffffffffff
	new = b''.join(rest[:i] + ea + rest[i:]) + l[o:]; assert len(new) == len(l)
	if la['nonres']:
		v.f.seek(off); v.f.write(new)
	else:
		p = la['off'] + la['doff']; b[p:p + len(new)] = new; v.put(r, b)
	if base:
		note('  ## the stream is in the base record'); stream_to_base(v, r, home, la, off if la['nonres'] else None); home = r
	v.f.close(); keep(); note('  %d entries, %d of them moved before the stream; the stream is in record %d of file %d; before: %s' % (len(e), len(ea), home, r, d.st(T)))
	again(); z = err(lambda: os.stat(M + '/f:s').st_size); u = err(lambda: os.unlink(M + '/f:s')); os.sync(); um()
	m = d.Map(IMG); m2 = [a for a in m.p.attrs(m.v.rec(home)) if a['type'] == 0x80 and m.name(a['raw']) == 's']; m.v.f.close()
	note('  size %s; unlink: %s; attribute still in the record: %s; %s' % (z, u, bool(m2), d.st())); dmesg(BADMSG, 8)

def stream_to_base(v, r, home, la, off):
	"""Move the attribute of f:s from record home to the base record r; streams z* make room."""
	if home == r:
		return
	b = v.rec(r); z = [nam(a) for a in attrs(b) if a['type'] == 0x80 and nam(a)[:1] == 'z'][-1:]
	h = v.rec(home); s = [a for a in attrs(h) if a['type'] == 0x80 and nam(a) == 's'][0]; v.put(home, ntfspoke.build(h, [a['raw'] for a in attrs(h) if a['raw'] != s['raw']]))
	for n in z:
		b = v.rec(r); a = [a for a in attrs(b) if a['type'] == 0x80 and nam(a) == n][0]; v.put(r, ntfspoke.build(b, [x['raw'] for x in attrs(b) if x['raw'] != a['raw']])); place(v, r, home, a, off)
	place(v, r, r, s, off); note('  moved out of the base record: %s' % z)

def nam(a):
	return a['raw'][a['raw'][10]:][:2 * a['raw'][9]].decode('utf-16-le')

def place(v, r, to, a, off):
	"""Put the $DATA attribute a into record to, and point the list of file r there."""
	b = v.rec(to); aid = struct.unpack_from('<H', b, 0x28)[0]; raw = bytearray(a['raw']); struct.pack_into('<H', raw, 14, aid); k = lambda t, n: (t, len(n) > 0, n)
	b = ntfspoke.build(b, [x[1] for x in sorted([(k(x['type'], nam(x)), x['raw']) for x in attrs(b)] + [(k(0x80, nam(a)), bytes(raw))], key=lambda x: x[0])])
	struct.pack_into('<H', b, 0x28, aid + 1); seq = struct.unpack_from('<H', b, 0x10)[0]; v.put(to, b); b = v.rec(r)
	if off is None:
		x = [x for x in attrs(b) if x['type'] == 0x20][0]; q = x['off'] + x['doff']; l = bytearray(x['data'])
	else:
		v.f.seek(off); l = bytearray(v.f.read(v.cs))
	o = 0; n = nam(a).encode('utf-16-le')
	while o + 0x1a <= len(l) and struct.unpack_from('<H', l, o + 4)[0]:
		if l[o] == 0x80 and l[o + l[o + 7]:][:2 * l[o + 6]] == n:
			struct.pack_into('<QH', l, o + 0x10, to | seq << 48, aid); break
		o += struct.unpack_from('<H', l, o + 4)[0]
	else:
		raise SystemExit('no list entry of ' + nam(a))
	if off is None:
		b[q:q + len(l)] = l; v.put(r, b)
	else:
		v.f.seek(off); v.f.write(l)

def s_rroot():
	"""Remove the symlink whose entry is in the root of $R: an entry of a leaf takes its place."""
	N = 300; fresh('64M'); mnt(); os.mkdir(M + '/d'); [os.symlink('t', M + '/d/%d' % i) for i in range(N)]; os.sync(); um(); ino = {}
	note('  %d symlinks: %s' % (N, rindex.check(IMG))); keep()
	for how in ('unlink', 'rename over it', 'unlink, then a new one', 'unlink, then all the others'):
		again(); ino = {os.lstat(M + '/d/%d' % i).st_ino: M + '/d/%d' % i for i in range(N)}; e = [x for x in rindex.load(T)[0] if x[0] == 'root'][0]; f = ino[e[2]]
		if how == 'rename over it':
			open(M + '/x', 'w').close(); r = err(lambda: os.rename(M + '/x', f))
		else:
			r = err(lambda: os.unlink(f))
		if how == 'unlink, then a new one':
			um(); mnt(); os.symlink('t', M + '/new')
		elif how == 'unlink, then all the others':
			um(); mnt(); [os.unlink(q) for q in ino.values() if q != f]
		um(); note('  %s: %s; %s; %s' % (how, r, rindex.check(IMG), d.st())); sh('cp --sparse=always %s %s/img-rroot%d-%s.raw' % (IMG, ads.out, len(how), kname)); dmesg(BADMSG, 6)
	R = random.Random(1); note('## random symlinks, unlinks and renames, 40 new mounts'); bad = 0
	fresh('64M'); names, n = [], 0
	for rnd in range(40):
		mnt()
		for i in range(60):
			c = R.randrange(5)
			if c < 3 or len(names) < 200:
				q = '%s/r%d' % (M, n); n += 1; os.symlink('t' * R.randrange(1, 900), q); names.append(q)
			else:
				os.unlink(names.pop(R.randrange(len(names)))) if c == 3 else os.rename(names.pop(R.randrange(len(names) - 1)), names[-1])
		um(); x = rindex.check(IMG); ok = 'a file 0' in x and 'an entry 0' in x and 'right' in x; bad += not ok
		if not ok and bad < 4:
			note('  round %d: %s' % (rnd, x))
	note('  rounds that end with a wrong $R: %d of 40; %s; %s' % (bad, x, d.st())); sh('cp --sparse=always %s %s/img-rrandom-%s.raw' % (IMG, ads.out, kname)); dmesg(BADMSG, 10)

def move(v, r, src, dst, ty, name, off):
	"""Move an attribute of file r from record src to record dst."""
	b = v.rec(src); a = [a for a in attrs(b) if a['type'] == ty and nam(a) == name][0]
	v.put(src, ntfspoke.build(b, [x['raw'] for x in attrs(b) if x['off'] != a['off']]))
	b = v.rec(dst); aid = struct.unpack_from('<H', b, 0x28)[0]; raw = bytearray(a['raw']); struct.pack_into('<H', raw, 14, aid); k = lambda t, n: (t, len(n) > 0, n)
	b = ntfspoke.build(b, [x[1] for x in sorted([(k(x['type'], nam(x)), x['raw']) for x in attrs(b)] + [(k(ty, name), bytes(raw))], key=lambda x: x[0])])
	struct.pack_into('<H', b, 0x28, aid + 1); seq = struct.unpack_from('<H', b, 0x10)[0]; v.put(dst, b); b = v.rec(r)
	if off is None:
		x = [x for x in attrs(b) if x['type'] == 0x20][0]; q = x['off'] + x['doff']; l = bytearray(x['data'])
	else:
		v.f.seek(off); l = bytearray(v.f.read(v.cs))
	o = 0; n = name.encode('utf-16-le')
	while o + 0x1a <= len(l) and struct.unpack_from('<H', l, o + 4)[0]:
		if struct.unpack_from('<I', l, o)[0] == ty and l[o + l[o + 7]:][:2 * l[o + 6]] == n:
			struct.pack_into('<QH', l, o + 0x10, dst | seq << 48, aid); break
		o += struct.unpack_from('<H', l, o + 4)[0]
	else:
		raise SystemExit('no list entry')
	if off is None:
		b[q:q + len(l)] = l; v.put(r, b)
	else:
		v.f.seek(off); v.f.write(l)

def where(v, r):
	"""{record: attributes} of file r, and where a non-resident list is."""
	b = v.rec(r); la = [a for a in attrs(b) if a['type'] == 0x20]; res = {r: list(attrs(b))}; off = None
	if la and la[0]['nonres']:
		off = next(iter(d.runs(la[0]['raw'])))[1] * v.cs
	for n in range(24, sum(x[2] for x in v.runs) * v.cs // v.rs):
		b = v.rec(n)
		if b[:4] == b'FILE' and b[0x16] & 1 and struct.unpack_from('<Q', b, 0x20)[0] & 0xffffffffffff == r:
			res[n] = list(attrs(b))
	return res, off

def s_iroot():
	"""Remove the file whose entry is in $INDEX_ROOT of a directory, with the root in the base record or not."""
	N = 400
	for ext in (0, 1):
		fresh('64M'); sh('ntfs-3g -o streams_interface=xattr %s %s' % (IMG, M)); os.mkdir(M + '/d'); [os.setxattr(M + '/d', 'user.z%02d' % i, b'p' * 60) for i in range(24 * ext)]; g3um(); keep()
		v = Vol(T); r, b = v.find('d'); r = struct.unpack_from('<Q', b, 0x20)[0] & 0xffffffffffff or r; at, off = where(v, r); isroot = lambda a: a['type'] == 0x90 and nam(a) == '$I30'
		home = [n for n in at if any(isroot(a) for a in at[n])][0]; note('## $INDEX_ROOT of file %d is in record %d; records %s' % (r, home, sorted(at)))
		if ext != (home != r):
			dst = r if home != r else max((n for n in at if n != r), key=lambda n: -sum(a['size'] for a in at[n]))
			z = [nam(a) for a in at[dst] if a['type'] == 0x80 and nam(a)[:1] == 'z']; need = [a['size'] for a in at[home] if isroot(a)][0]; have = v.rs - struct.unpack_from('<I', v.rec(dst), 0x18)[0]
			b = v.rec(home); raw = [a for a in attrs(b) if isroot(a)][0]
			while have < need + 16 and z:	# streams make room, in a record that has some
				n = z.pop(); sz = [a['size'] for a in at[dst] if nam(a) == n][0]
				to = [q for q in at if q not in (dst, home) and v.rs - struct.unpack_from('<I', v.rec(q), 0x18)[0] >= sz + 8]
				if not to:
					break
				move(v, r, dst, to[0], 0x80, n, off); have += sz
			move(v, r, home, dst, 0x90, '$I30', off); home = dst; z = [nam(a) for a in where(v, r)[0][home] if a['type'] == 0x80 and nam(a)[:1] == 'z']; note('  moved to record %d; remove the streams %s there, so that the root can grow' % (home, z))
			sh('cp --sparse=always %s %s; ntfs-3g -o streams_interface=xattr %s %s' % (T, IMG, IMG, M)); [os.removexattr(M + '/d', 'user.' + n) for n in z]; g3um(); sh('cp --sparse=always %s %s' % (IMG, T)); v.f.close(); v = Vol(T); at, off = where(v, r); home = [n for n in at if any(isroot(a) for a in at[n])][0]; note('  root in record %d; records %s' % (home, sorted(at)))
		v.f.close(); sh('cp --sparse=always %s %s/empty' % (T, W))
		for N in range(40, 400, 10):	# the root is split when it is full: stop while it has entries
			sh('cp --sparse=always %s/empty %s' % (W, IMG)); mnt(); [open(M + '/d/file%04d' % i, 'w').close() for i in range(N)]; os.sync(); um()
			if len(rindex.root_names(IMG, r)) > 1:
				break
		keep()
		v = Vol(T); at, off = where(v, r); home = [n for n in at if any(isroot(a) for a in at[n])][0]; v.f.close(); note('  %d files: root in record %d, %d entries in it; %s' % (N, home, len(rindex.root_names(T, r)), rindex.dirs(T)))
		for rnd in range(3):
			root = rindex.root_names(T, r)
			if not root:
				break
			f = root[min(rnd, len(root) - 1)]; again(); x = err(lambda: os.unlink(M + '/d/' + f)); y = err(lambda: len(os.listdir(M + '/d'))); um()
			note('  unlink %s, one of %d in the root: %s, %s names left; %s; %s' % (f, len(root), x, y, rindex.dirs(IMG), d.st())); dmesg(BADMSG, 6)
			mnt(); y = err(lambda: len(os.listdir(M + '/d'))); z = err(lambda: os.stat(M + '/d/' + f)); bad = sum(isinstance(err(lambda: os.stat(M + '/d/' + q)), str) for q in ['file%04d' % i for i in range(N)] if q != f); um()
			note('    after a new mount: %s names, stat of the deleted one: %s, other files that cannot be opened by name: %d' % (y, z if isinstance(z, str) else 'found', bad)); dmesg(BADMSG, 6)
			if not rnd:
				sh('cp --sparse=always %s %s/img-iroot%d-%s.raw' % (IMG, ads.out, ext, kname))

def slow(f):
	"""Run f in a process that the kernel of the test delays."""
	pid = os.fork()
	if not pid:
		open('/proc/self/comm', 'w').write('ntfsslow'); r = err(f); open(W + '/slow', 'w').write(str(r)); os._exit(0)
	return pid

def s_race():
	"""A second unlink() gets the inode of a deleted stream, after a new one has the name."""
	old, new = A[:1 << 20], B[:1 << 19]; T0 = time.time
	def base():
		fresh('64M'); g3()
		for x in 'abc':
			os.mkdir(M + '/' + x)
		put(M + '/a/f', b'base'); put(M + '/a/f:s', old); g3um(); mnt(); [os.link(M + '/a/f', M + '/%s/f' % x) for x in 'bc']; um(); mnt()
	def end(what, l):
		c = err(lambda: open(M + '/c/f:s', 'rb').read()); os.sync(); put(M + '/fill', B * 2); os.sync(); um(); g = cat(IMG, 'c/f', 's')
		note('  %s: %s; the new stream: %s, on disk %s; %s' % (what, ', '.join(l), 'right' if c == new else c if isinstance(c, str) else 'WRONG, %d bytes' % len(c), 'right' if g == new else desc(g), d.st())); dmesg(BADMSG, 12)
	for again_ in (0, 1):
		base(); [os.stat(M + '/' + x) for x in 'abc']; p = slow(lambda: os.stat(M + '/b/f:s').st_size); time.sleep(.3); l = ['unlink a/f:s %s' % err(lambda: os.unlink(M + '/a/f:s')), 'create a/f:s %s' % err(lambda: put(M + '/a/f:s', new))]
		os.waitpid(p, 0); l.append('the slow lookup of b/f:s: %s' % open(W + '/slow').read())
		if again_:
			l.append('stat b/f:s: %s' % err(lambda: os.stat(M + '/b/f:s').st_size))
		else:
			l.append('unlink b/f:s: %s' % err(lambda: os.unlink(M + '/b/f:s')))
		end('lookup beside unlink', l)
	base(); [os.stat(M + '/%s/f:s' % x) for x in 'ab']; p = slow(lambda: os.unlink(M + '/a/f:s')); time.sleep(.3); q = os.fork()
	if not q:
		r = err(lambda: os.unlink(M + '/b/f:s')); open(W + '/two', 'w').write(str(r)); os._exit(0)
	time.sleep(1.1); l = ['create c/f:s %s' % err(lambda: put(M + '/c/f:s', new))]; os.waitpid(p, 0); os.waitpid(q, 0)
	end('two unlinks', ['unlink a/f:s %s' % open(W + '/slow').read(), 'unlink b/f:s %s' % open(W + '/two').read()] + l)

def s_late():
	"""open() through a second link, whose lookup is slow, while the stream is unlinked through the first."""
	old, new, x = A[:1 << 20], B[:1 << 19], b'written by the slow one'
	def wr(fl):
		fd = os.open(M + '/b/f:s', fl, 0o644); os.pwrite(fd, x, 0); os.fsync(fd); os.close(fd)
	for what, fl, again_ in (('O_CREAT', os.O_RDWR | os.O_CREAT, False), ('no O_CREAT', os.O_RDWR, False), ('no O_CREAT, a new stream', os.O_RDWR, True), ('O_CREAT, a new stream', os.O_RDWR | os.O_CREAT, True)):
		fresh('64M'); g3()
		for q in 'abc':
			os.mkdir(M + '/' + q)
		put(M + '/a/f', b'base'); put(M + '/a/f:s', old); g3um(); mnt(); [os.link(M + '/a/f', M + '/%s/f' % q) for q in 'bc']; um(); mnt(); [os.stat(M + '/' + q) for q in 'abc']
		p = slow(lambda: wr(fl)); time.sleep(.3); l = 'unlink a/f:s %s' % err(lambda: os.unlink(M + '/a/f:s'))
		if again_:
			l += ', create a/f:s %s' % err(lambda: put(M + '/a/f:s', new))
		os.waitpid(p, 0); r = open(W + '/slow').read(); c = err(lambda: open(M + '/c/f:s', 'rb').read()); os.sync(); um()
		try:
			g = cat(IMG, 'c/f', 's')
		except Exception as e:
			g = repr(e)
		h = lambda b: 'has it' if isinstance(b, bytes) and b[:len(x)] == x else 'LOST it, %s' % (desc(b) if isinstance(b, bytes) else str(b)[:80])
		note('  %s: %s; open, write, fsync: %s; the stream %s; on disk %s; %s' % (what, l, r, *((h(c), h(g)) if r in ('ok', 'None', '0') else (c if isinstance(c, str) else '%d bytes' % len(c),) * 2), d.st())); dmesg(BADMSG, 12)

def s_deadfd():
	"""What an open deleted stream answers, and does the volume get dirty; a mount on a dentry of it."""
	libc = ctypes.CDLL(None, use_errno=True); libc.fallocate.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_long, ctypes.c_long]
	def fa(fd, m, o, n):
		if libc.fallocate(fd, m, o, n):
			raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
	for size in (200, 1 << 20):
		for what, m, o, n in (('allocate', 0, 0, 1 << 21), ('keep size', 1, 0, 1 << 21), ('punch', 3, 4096, 8192), ('zero', 0x10, 4096, 8192), ('collapse', 8, 0, 4096), ('insert', 0x20, 0, 4096)):
			fresh('64M'); g3(); put(M + '/f', b'base'); put(M + '/f:s', A[:size]); g3um(); mnt(); fd = os.open(M + '/f:s', os.O_RDWR); os.unlink(M + '/f:s')
			r = err(lambda: fa(fd, m, o, n)); os.close(fd); os.sync(); um(); note('  %d bytes, %s: %s; %s' % (size, what, r, d.st())); dmesg(BADMSG, 4)
	fresh('64M'); g3(); [os.mkdir(M + '/' + x) for x in 'ab']; put(M + '/a/f', b'base'); put(M + '/a/f:s', A[:5000]); g3um(); mnt(); os.link(M + '/a/f', M + '/b/f'); os.stat(M + '/b/f:s')
	open(W + '/over', 'w').write('over'); sh('mount --bind %s/over %s/b/f:s' % (W, M)); r = err(lambda: os.unlink(M + '/a/f:s')); n = open('/proc/self/mountinfo').read().count('/b/f:s')
	note('  a mount on b/f:s, unlink a/f:s: %s; mounts left on it: %d; open b/f:s: %s' % (r, n, err(lambda: open(M + '/b/f:s').read())))
	x = sh('umount %s/b/f:s' % M, True).returncode; y = sh('umount %s' % M, True).returncode; note('  umount of it: rc %d, umount of the volume: rc %d' % (x, y))
	if y:
		sh('umount -R %s || umount -l %s' % (M, M), True)
	dmesg(BADMSG, 6)

def s_neg():
	"""The name of a stream that was looked up before it exists, or that means another file now."""
	def rd(p):
		r = err(lambda: open(p, 'rb').read()); return repr(r[:20].decode()) if isinstance(r, bytes) else r
	def start():
		fresh('64M'); g3(); [os.mkdir(M + '/' + x) for x in 'ab']; put(M + '/a/f', b'base'); put(M + '/a/f:s', b'old stream'); g3um(); mnt(); os.link(M + '/a/f', M + '/b/f')
	def end(what, l):
		os.sync(); um(); note('  %s: %s; %s' % (what, '; '.join(l), d.st())); dmesg(BADMSG, 6)
	start(); l = ['open a/f:n %s' % rd(M + '/a/f:n'), 'create %s' % err(lambda: put(M + '/a/f:n', b'new')), 'read %s' % rd(M + '/a/f:n')]; end('negative, the same name', l)
	start(); l = ['open b/f:n %s' % rd(M + '/b/f:n'), 'create a/f:n %s' % err(lambda: put(M + '/a/f:n', b'new')), 'read b/f:n %s' % rd(M + '/b/f:n')]; end('negative, another link', l)
	fresh('64M'); mnt(); l = ['read f:n without f: %s' % rd(M + '/f:n'), 'create f %s' % err(lambda: put(M + '/f', b'base')), 'create f:n %s' % err(lambda: put(M + '/f:n', b'new')), 'read %s' % rd(M + '/f:n')]; end('negative, no file', l)
	fresh('64M'); g3(); put(M + '/x', b'base'); put(M + '/x:s', b'of x'); g3um(); mnt(); l = ['read f:s without f: %s' % rd(M + '/f:s'), 'mv x f %s' % err(lambda: os.rename(M + '/x', M + '/f')), 'read f:s %s' % rd(M + '/f:s')]; end('negative, a file with the stream gets the name', l)
	for what, f in (('unlink the file', lambda: os.unlink(M + '/a/f')), ('rename the file away', lambda: os.rename(M + '/a/f', M + '/a/g')), ('rename another file over it', lambda: (put(M + '/a/x', b'x'), os.rename(M + '/a/x', M + '/a/f'))[0]), ('move it to b', lambda: (os.unlink(M + '/b/f'), os.rename(M + '/a/f', M + '/b/f'))[0])):
		start(); l = ['read a/f:s %s' % rd(M + '/a/f:s'), '%s %s' % (what, err(f)), 'read a/f:s %s' % rd(M + '/a/f:s')]
		if 'over' not in what:
			l.append('create a new a/f %s' % err(lambda: put(M + '/a/f', b'new file')))
		l += ['read a/f:s %s' % rd(M + '/a/f:s'), 'write a/f:s %s' % err(lambda: put(M + '/a/f:s', b'of the new file')), 'read a/f:s %s' % rd(M + '/a/f:s'), 'b/f:s %s' % rd(M + '/b/f:s'), 'g:s %s' % rd(M + '/a/g:s')]; end(what, l)
	for what, f in (('rm f', None), ('stat f:s; rm f', lambda: os.stat(M + '/f:s')), ('stat f:s; drop dentries; rm f', lambda: (os.stat(M + '/f:s'), drop('2')))):
		fresh('64M'); g3(); put(M + '/f', b'base'); put(M + '/f:s', A[:1 << 20]); g3um(); mnt(); x = os.statvfs(M).f_bfree
		if f:
			f()
		os.unlink(M + '/f'); os.sync(); y = os.statvfs(M).f_bfree; drop(); os.sync(); z = os.statvfs(M).f_bfree; um()
		note('  %s: %d of 256 clusters free again, %d after drop_caches; %s' % (what, y - x, z - x, d.st())); dmesg(BADMSG, 6)
	fresh('64M'); mnt(); os.mkdir(M + '/a'); fd = None; put(M + '/a/f', b'base'); put(M + '/a/f:s', b'held'); fd = os.open(M + '/a/f:s', os.O_RDWR); os.unlink(M + '/a/f'); l = ['held open, rm f, read %s' % err(lambda: repr(os.pread(fd, 20, 0))), 'write %s' % err(lambda: pw(fd, b'x' * 5000, 0)), 'close %s' % err(lambda: os.close(fd))]; end('the file is deleted under an open stream', l)

def s_colon():
	"""A new name with a colon."""
	for opt in ('', 'nocase', 'ads=0'):
		for what, f in (('mv x nofile:s', lambda: os.rename(M + '/x', M + '/nofile:s')), ('ln x nofile:s', lambda: os.link(M + '/x', M + '/nofile:s')), ('mknod nofile:s', lambda: os.mknod(M + '/nofile:s', 0o100644)), ('mkfifo nofile:s', lambda: os.mkfifo(M + '/nofile:s')),
		                ('mv dir nofile:s', lambda: os.rename(M + '/dir', M + '/nofile:s')), ('mv x end:', lambda: os.rename(M + '/x', M + '/end:')), ('mv x y', lambda: os.rename(M + '/x', M + '/y')), ('mv x y:s with y there', lambda: (put(M + '/y', b'y'), os.rename(M + '/x', M + '/y:s'))[0])):
			fresh('64M'); mnt(opt); put(M + '/x', b'the x'); os.mkdir(M + '/dir'); r = err(f); l = sorted(q for q in os.listdir(M) if q[0] != '$'); os.sync(); um(); mnt(opt); l2 = sorted(q for q in os.listdir(M) if q[0] != '$'); um()
			note('  -o %s, %s: %s; names %s%s; %s; %s' % (opt or 'defaults', what, r, l, '' if l == l2 else ', after a new mount %s' % l2, rindex.dirs(IMG), d.st())); dmesg(BADMSG, 4)

def user(f, uid=1000):
	"""Run f as uid.  uid 1000 has no capabilities."""
	pid = os.fork()
	if not pid:
		if uid:
			os.setgroups([]); os.setgid(uid); os.setuid(uid)
		open('/dev/shm/r%d' % os.getpid(), 'w').write(str(err(f))); os._exit(0)
	os.waitpid(pid, 0); p = '/dev/shm/r%d' % pid; r = open(p).read(); os.unlink(p); return r

def opn(p, fl):
	return lambda: os.close(os.open(p, fl, 0o644))

def s_create():
	"""A new stream needs the same rights as a change of the file."""
	C, W_, X, R = os.O_CREAT, os.O_WRONLY, os.O_EXCL, os.O_RDONLY; wrong = 0
	os.umask(0)
	def row(what, r, want, f='d/f', s='new'):
		nonlocal wrong
		live = err(lambda: os.stat(M + '/' + f + ':' + s) and None); os.sync(); um(); there = cat(IMG, f, s) is not None; ok = there == want and (r == 'ok') == want; wrong += not ok
		note('  %s%s: %s, the stream is %s (before umount: %s); %s' % ('' if ok else 'BAD ', what, r, 'there' if there else 'not there', live, d.st())); dmesg(BADMSG, 3)
	def start(dm=0o777, fm=0o644, opt='', own=0):
		fresh('64M'); mnt(opt); os.mkdir(M + '/d'); put(M + '/d/f', b'base'); put(M + '/d/x', b'x'); os.chown(M + '/d/x', 1000, 1000); os.chown(M + '/d/f', own, own); os.chmod(M + '/d/f', fm); os.chmod(M + '/d', dm); os.sync(); um(); mnt(opt)
		return oct(os.stat(M + '/d').st_mode & 0o7777), oct(os.stat(M + '/d/f').st_mode & 0o7777)
	n = M + '/d/f:new'
	for dm, fm, own in ((0o777, 0o644, 0), (0o777, 0o444, 0), (0o777, 0o666, 0), (0o755, 0o644, 0), (0o755, 0o666, 0), (0o755, 0o644, 1000), (0o777, 0o444, 1000), (0o777, 0o644, 1000), (0o1777, 0o666, 0), (0o1777, 0o644, 1000)):
		for what, fl in (('O_CREAT|O_WRONLY', C | W_), ('O_CREAT|O_RDONLY', C | R), ('O_CREAT|O_EXCL|O_WRONLY', C | X | W_), ('O_WRONLY', W_)):
			m = start(dm, fm, own=own); want = bool(fl & C) and bool(dm & 2) and bool(fm & (0o200 if own else 0o002)); row('uid 1000, directory %s, file %s of uid %d, %s' % (m + (own, what)), user(opn(n, fl)), want)
	for what, f in (('mkdir', lambda: os.mkdir(n)), ('mkfifo', lambda: os.mkfifo(n)), ('symlink', lambda: os.symlink('x', n)), ('ln x', lambda: os.link(M + '/d/x', n)), ('mv x', lambda: os.rename(M + '/d/x', n)), ('stat', lambda: os.stat(n) and None)):
		start(); row('root, %s f:new' % what, user(f, 0), False)
	start(); row('root, mknod S_IFREG f:new', user(lambda: os.mknod(n, 0o100644), 0), True)
	start(); row('root, O_CREAT', user(opn(n, C | W_), 0), True)
	start(); put(n, b'a'); row('root, O_CREAT of an existing one', user(opn(n, C | W_), 0), True)
	start(); put(n, b'a'); r = user(opn(n, C | X | W_), 0); os.sync(); um(); note('  root, O_CREAT|O_EXCL of an existing one: %s' % r)
	for what, on, off in (('chattr +i', 'chattr +i %s/d/f', 'chattr -i %s/d/f'), ('chattr +a', 'chattr +a %s/d/f', 'chattr -a %s/d/f')):
		for fl, w in ((C | W_, 'O_WRONLY'), (C | W_ | os.O_APPEND, 'O_APPEND')):
			start(); sh(on % M); r = user(opn(n, fl), 0); sh(off % M); row('root, %s, O_CREAT|%s' % (what, w), r, False)
	start(); sh('mount -o remount,ro %s' % M); row('root, the volume is read-only', user(opn(n, C | W_), 0), False)
	start(); os.makedirs(W + '/b', exist_ok=True); sh('mount --bind %s %s/b && mount -o remount,bind,ro %s/b' % (M, W, W)); r = user(opn(W + '/b/d/f:new', C | W_), 0); sh('umount %s/b' % W); row('root, the mount is read-only', r, False)
	for own, want in ((0, True), (1000, False)):	# uid 0 of the volume is 1000 on the mount, uid 1000 of the volume has no name there
		start(0o777, 0o644, own=own); r = sh('mount --bind -o X-mount.idmap=b:0:1000:1 %s %s/b' % (M, W), True)
		if r.returncode:
			note('  no idmapped mount: %s' % r.stderr.strip()); um(); continue
		u = os.stat(W + '/b/d/f').st_uid; r = user(opn(W + '/b/d/f:new', C | W_)); sh('umount %s/b' % W); row('uid 1000, idmapped mount, file of uid %d shown as %d' % (own, u), r, want)
	fresh('64M'); mnt(); put(M + '/x', b'x'); os.mkdir(M + '/dir'); os.symlink('x', M + '/link'); l = ['%s %s' % (q, err(opn(M + '/' + q, C | W_))) for q in ('dir:new', 'link:new', 'nofile:new', 'x:new', 'x:NEW', '$Bitmap:new')]; os.sync(); um(); note('  root, O_CREAT: %s; %s' % ('; '.join(l), d.st())); dmesg(BADMSG, 4)
	note('  %d BAD rows' % wrong); os.umask(0o022)

def s_excl():
	"""O_CREAT of one new stream through two directories; the file goes away or gets another name meanwhile."""
	N = 400; sh('gcc -O2 -shared -fPIC -pthread -o %s/race.so %s/race.c' % (W, HERE)); C = os.O_CREAT
	for what, fl in (('O_CREAT', C), ('O_CREAT|O_EXCL', C | os.O_EXCL)):
		res = {}; miss = 0; opened = None
		for rnd in range(12):
			fresh('128M'); mnt(); os.mkdir(M + '/a'); os.mkdir(M + '/b')
			for i in range(N):
				put(M + '/a/%d' % i, b'base'); os.link(M + '/a/%d' % i, M + '/b/%d' % i)
			r = race([M + '/a/%d:n' % i for i in range(N)], [M + '/b/%d:n' % i for i in range(N)], os.O_RDWR | fl, (0, 0, 20, 60, 150, 400)[rnd % 6])
			for i, q in enumerate(r):
				k = ', '.join(sorted('ok' if z >= 0 else os.strerror(-z) for z in q)); res[k] = res.get(k, 0) + 1
				if min(q) >= 0 and two(q):
					miss += 1
			[os.close(z) for q in r for z in q if z >= 0]; os.sync(); um()
		note('  %s through two links, %d pairs: %s; two inodes: %d; %s' % (what, 12 * N, res, miss, d.st())); dmesg(BADMSG, 6)
	for what, g in (('unlink and create the file', lambda i: (os.unlink(M + '/a/f'), put(M + '/a/f', b'%d' % i))), ('rename the file to and fro', lambda i: (os.rename(M + '/a/f', M + '/a/g'), os.rename(M + '/a/g', M + '/a/f'))), ('rename another file over it', lambda i: (put(M + '/a/t', b'%d' % i), os.rename(M + '/a/t', M + '/a/f'))), ('unlink the stream through b', lambda i: err(lambda: os.unlink(M + '/b/f:n')))):
		fresh('128M'); mnt(); os.mkdir(M + '/a'); os.mkdir(M + '/b'); put(M + '/a/f', b'base'); os.link(M + '/a/f', M + '/b/f'); res = {}; stop = []
		def opener():
			while not stop:
				r = err(lambda: put(M + '/a/f:n', b'n' * 3000)); res[r] = res.get(r, 0) + 1
		th = [threading.Thread(target=opener) for _ in range(3)]; [t.start() for t in th]
		for i in range(3000):
			g(i)
		stop.append(1); [t.join() for t in th]; os.sync(); um(); note('  O_CREAT beside: %s: %s; %s; %s' % (what, res, rindex.dirs(IMG), d.st())); dmesg(BADMSG, 6)

def s_nfs():
	"""A new stream over an NFS export."""
	sh('ip link set lo up; mount -t tmpfs none /var/lib/nfs; mkdir -p /var/lib/nfs/v4recovery /var/lib/nfs/rpc_pipefs /var/lib/nfs/sm; touch /var/lib/nfs/etab /var/lib/nfs/rmtab /var/lib/nfs/state; mount -t nfsd none /proc/fs/nfsd', True); N_ = W + '/n'; os.makedirs(N_, exist_ok=True)
	fresh('64M'); mnt(); os.mkdir(M + '/d'); os.umask(0)
	for f, m in (('f', 0o644), ('g', 0o666)):
		put(M + '/d/' + f, b'the file ' + f.encode()); os.chmod(M + '/d/' + f, m)
	put(M + '/d/g:old', b'old stream'); os.chmod(M + '/d', 0o777); os.sync(); os.umask(0o022)
	for c in ('mkdir -p /run/rpcbind; rpcbind -w || rpcbind', 'exportfs -i -o rw,no_root_squash,insecure,fsid=0,no_subtree_check 127.0.0.1:' + M, 'rpc.mountd', 'rpc.nfsd -N 3 4', 'mount -t nfs4 -o vers=4.2,sec=sys 127.0.0.1:/ ' + N_):
		r = sh(c, True)
		if r.returncode:
			note('  %s: rc %d %s' % (c, r.returncode, r.stderr.strip()[:300]))
	if not os.path.ismount(N_):
		note('  no NFS mount'); dmesg('nfs|NFS|RPC', 10)
	else:
		rd = lambda p: err(lambda: repr(open(p, 'rb').read()))
		note('  read g:old over NFS: %s' % rd(N_ + '/d/g:old'))
		note('  uid 1000 O_CREAT f:new (file 0644 of root): %s' % user(opn(N_ + '/d/f:new', os.O_CREAT | os.O_WRONLY)))
		note('  uid 1000 O_CREAT g:new (file 0666 of root), write: %s' % user(lambda: put(N_ + '/d/g:new', b'NFS')))
		note('  root O_CREAT|O_EXCL f:x: %s' % user(opn(N_ + '/d/f:x', os.O_CREAT | os.O_EXCL | os.O_WRONLY), 0))
		os.sync(); sh('umount ' + N_)
	sh('rpc.nfsd 0; exportfs -ua; killall rpc.mountd rpcbind', True); time.sleep(1)
	note('  on the server: f %s, g %s' % (open(M + '/d/f', 'rb').read(), open(M + '/d/g', 'rb').read())); os.sync(); um()
	note('  on disk: %s; %s' % ('; '.join('%s:%s %s' % (f, s, desc(cat(IMG, 'd/' + f, s))) for f, s in (('f', 'new'), ('f', 'x'), ('g', 'new'), ('g', 'old'))), d.st())); dmesg(BADMSG, 8)

def s_metaw():
	"""Write to metadata files and to their streams."""
	for p in ('$Secure:$SDS', '$UpCase:$Info', '$BadClus:$Bad', '$Secure:new', '$Bitmap:new', '$UpCase', '$AttrDef', '$Boot', '$Bitmap', '$MFTMirr', '$LogFile', '$Secure', '$MFT'):
		for what, f in (('open', lambda: os.close(os.open(M + '/' + p, os.O_RDWR))), ('create', lambda: os.close(os.open(M + '/' + p, os.O_RDWR | os.O_CREAT))), ('truncate', lambda: os.close(os.open(M + '/' + p, os.O_WRONLY | os.O_TRUNC))), ('write', lambda: metaw(M + '/' + p))):
			if p == '$MFT' and what in ('truncate', 'write'):
				continue
			fresh('64M'); mnt('showmeta'); r = err(f); os.sync(); um(); s = d.st(); m = err(lambda: sh('mount -t ntfs3 -o loop %s %s' % (IMG, M), True).returncode); sh('umount %s' % M, True); same = desc(cat(IMG, p.split(':')[0], p.split(':')[1])) if ':' in p else ''
			note('  %s %s: %s; next mount rc %s; stream %s; %s' % (what, p, r, m, same, s)); dmesg('ntfs3|KASAN|BUG', 3)

	for opt, who, f in (('sys_immutable', '$Bitmap:new as root', '$Bitmap:new'), ('uid=0,umask=022', 'f:new as uid 1000', 'f:new'), ('uid=0,umask=022', 'f:s as uid 1000', 'f:s'), ('', 'chattr +i f; f:new as root', 'f:new')):
		fresh('64M'); g3(); put(M + '/f', b'base'); put(M + '/f:s', b'stream'); g3um(); mnt(opt)
		if 'chattr' in who:
			sh('chattr +i %s/f' % M)
		pid = os.fork()
		if not pid:
			if '1000' in who:
				os.setgroups([]); os.setgid(1000); os.setuid(1000)
			r = err(lambda: os.close(os.open(M + '/' + f, os.O_WRONLY | os.O_CREAT))); os.write(1, b''); open('/dev/shm/r', 'w').write(r); os._exit(0)
		os.waitpid(pid, 0); r = open('/dev/shm/r').read(); os.unlink('/dev/shm/r'); m = oct(os.stat(M + '/f').st_mode); os.sync(); sh('chattr -i %s/f' % M, True); um()
		note('  -o %s, open O_WRONLY|O_CREAT %s: %s; mode of f %s; the stream after it: %s' % (opt, who, r, m, desc(cat(IMG, f.split(':')[0], f.split(':')[1])))); dmesg(BADMSG, 3)

def metaw(p):
	fd = os.open(p, os.O_RDWR | os.O_CREAT)
	try:
		pw(fd, b'x' * 600, 0)
	finally:
		os.close(fd)

def s_iundo():
	"""The entry in the root goes, and the longer one that takes its place finds no room and no memory or cluster."""
	long_ = 'L' * 230; F = '/sys/kernel/debug/failslab/'; sh('mount -t debugfs none /sys/kernel/debug', True)
	for step in range(2, 12):	# a root entry with a short name and a long one next to it
		fresh('64M'); mnt(); os.mkdir(M + '/d'); names = ['k%05d%s' % (i, '' if i % step else long_) for i in range(400)]
		if step % 2:
			names = ['k%05d%s' % (i, long_ if i % step else '') for i in range(400)]
		[open(M + '/d/' + n, 'w').close() for n in names]; os.sync(); um(); v = Vol(IMG); r, b = v.find('d'); r = struct.unpack_from('<Q', b, 0x20)[0] & 0xffffffffffff or r; v.f.close(); root = rindex.root_names(IMG, r); srt = sorted(names)
		hit = [n for n in root if len(n) < 20 and srt.index(n) + 1 < len(srt) and len(srt[srt.index(n) + 1]) > 200]
		if hit:
			break
	else:
		note('  no such directory'); return
	f = hit[0]; keep(); note('  pattern %d: %d entries in the root %s; delete %s, the next name has %d characters; %s' % (step, len(root), [len(x) for x in root], f, len(srt[srt.index(f) + 1]), rindex.dirs(T)))
	def look(r):
		n = err(lambda: len(os.listdir(M + '/d'))); bad = [q for q in names if (q != f or r != 'ok') and isinstance(err(lambda: os.stat(M + '/d/' + q)), str)]; return '%s names listed, %d of the others not found' % (n, len(bad)), len(bad)
	again(); r = err(lambda: os.unlink(M + '/d/' + f)); a = look(r)[0]; os.sync(); um(); note('  no failure: %s, %s; %s; %s' % (r, a, rindex.dirs(IMG), d.st()))
	again(); fd = os.open(M + '/fill', os.O_WRONLY | os.O_CREAT); n = err(lambda: [os.write(fd, bytes(4096)) for _ in range(1 << 20)]); os.close(fd); os.sync(); free = os.statvfs(M).f_bfree
	r = err(lambda: os.unlink(M + '/d/' + f)); a = look(r)[0]; os.sync(); um(); note('  no free cluster (%d): %s, %s; %s; %s' % (free, r, a, rindex.dirs(IMG), d.st())); dmesg(BADMSG, 6)
	open(F + 'ignore-gfp-wait', 'w').write('N'); open(F + 'cache-filter', 'w').write('N'); open(F + 'verbose', 'w').write('2'); res = {}; p = (M + '/d/' + f).encode(); shown = 0
	for n in range(1, 200):
		again(); os.stat(M + '/d/' + f); fd = os.open('/proc/thread-self/fail-nth', os.O_RDWR); nb = str(n).encode(); os.write(fd, nb); r = d.libc.unlink(p); e = ctypes.get_errno() if r else 0
		left = os.pread(fd, 20, 0).split(b'\0')[0].strip(); os.pwrite(fd, b'0', 0); os.close(fd); who = ' < '.join(re.findall(r'\] +((?:indx|ntfs|attr|ni|mi|run)_\w+)\+', sh('dmesg', True).stdout)[:4]); sh('dmesg -C', True); r = os.strerror(e) if e else 'ok'; a, b = look(r); os.sync(); um(); q = rindex.dirs(IMG); good = not b and q.count(' 0 ') == 2
		res.setdefault((r, good), []).append('%d (%s)' % (n, who))
		if not good and shown < 4:
			shown += 1; note('  allocation %d fails: %s, %s; %s; after umount: %s' % (n, r, a, q, d.st())); dmesg(BADMSG, 4)
		if left != b'0':
			break
	for k, v in res.items():
		note('  %s, %s: %d times %s' % (k[0], 'consistent' if k[1] else 'NOT consistent', len(v), ', '.join(v)))

def nth(n, f, *a):
	"""Call libc function f with the n-th allocation of the kernel failing."""
	fd = os.open('/proc/thread-self/fail-nth', os.O_RDWR); g = getattr(d.libc, f); nb = str(n).encode(); os.write(fd, nb); r = g(*a); e = ctypes.get_errno() if r < 0 else 0
	left = os.pread(fd, 20, 0).split(b'\0')[0].strip(); os.pwrite(fd, b'0', 0); os.close(fd)
	return r, (os.strerror(e) if e else 'ok'), left == b'0'

def failinit():
	F = '/sys/kernel/debug/failslab/'; sh('mount -t debugfs none /sys/kernel/debug', True)
	open(F + 'ignore-gfp-wait', 'w').write('N'); open(F + 'cache-filter', 'w').write('N'); open(F + 'verbose', 'w').write('0')

def s_dirx():
	"""The name of a stream of a directory."""
	names = lambda: sorted(q for q in os.listdir(M) if q[0] != '$')
	for opt in ('', 'nocase'):
		for what, f in (('stat dir:x', lambda: 'the same inode' if os.stat(M + '/dir:x').st_ino == os.stat(M + '/dir').st_ino else 'another inode'), ('stat dir:x; stat dir; stat dir/in', lambda: (err(lambda: os.stat(M + '/dir:x') and None), err(lambda: os.stat(M + '/dir') and None), err(lambda: os.stat(M + '/dir/in') and None))),
		                ('mv dir:x empty', lambda: os.rename(M + '/dir:x', M + '/empty')), ('mv dir:x new', lambda: os.rename(M + '/dir:x', M + '/new')), ('mv empty dir:x', lambda: os.rename(M + '/empty', M + '/dir:x')), ('mv dir empty:x', lambda: os.rename(M + '/dir', M + '/empty:x')), ('rmdir empty:x', lambda: os.rmdir(M + '/empty:x')),
		                ('mkdir dir:x', lambda: os.mkdir(M + '/dir:x')), ('open dir:x O_CREAT', opn(M + '/dir:x', os.O_CREAT | os.O_WRONLY)), ('open dir:x', opn(M + '/dir:x', os.O_RDONLY)), ('touch dir:x/y', lambda: put(M + '/dir:x/y', b'')), ('mv f dir:x', lambda: os.rename(M + '/f', M + '/dir:x')), ('ln f dir:x', lambda: os.link(M + '/f', M + '/dir:x')), ('ls dir:', lambda: os.listdir(M + '/dir:'))):
			fresh('64M'); mnt(opt); os.mkdir(M + '/dir'); put(M + '/dir/in', b'in'); os.mkdir(M + '/empty'); put(M + '/f', b'f'); os.sync(); um(); mnt(opt); r = err(f); l = names(); w = sh('cd %s/dir && /bin/pwd' % M, True).returncode; os.sync(); um()
			lost = '' if 'dir' in l and 'f' in l and 'empty' in l else 'GONE %s; ' % sorted({'dir', 'empty', 'f'} - set(l)); note('  -o %s, %s: %s; %scd dir: rc %d; names %s; %s; %s' % (opt or 'defaults', what, r, lost, w, l, rindex.dirs(IMG), d.st())); dmesg(BADMSG, 4)

def s_lose():
	"""rename() over a file fails.  Is the file still there?"""
	failinit(); fresh('64M'); mnt(); os.mkdir(M + '/d'); put(M + '/d/x', b'the x'); put(M + '/d/y', b'the y'); os.sync(); um(); keep(); res = {}; x, y = (M + '/d/x').encode(), (M + '/d/y').encode()
	for n in range(1, 120):
		again(); os.stat(x); os.stat(y); r, e, more = nth(n, 'rename', x, y); a = tuple(err(lambda: open(q, 'rb').read().decode()) for q in (x, y)); os.sync(); um(); mnt(); b = tuple(err(lambda: open(q, 'rb').read().decode()) for q in (x, y)); um()
		k = '%s: x %s, y %s; after a new mount x %s, y %s%s' % (e, a[0], a[1], b[0], b[1], '' if e == 'ok' or b[1] == 'the y' else '  THE TARGET IS LOST'); res.setdefault(k, []).append(n); dmesg('KASAN|BUG', 3)
		if not more:
			break
	for k, v in res.items():
		note('  %s: allocations %s' % (k, v))

def s_lru():
	"""The clusters of a deleted file whose stream inode is cached without a dentry."""
	for what, f in (('rm f', lambda: None), ('mv f g; rm g', lambda: os.rename(M + '/f', M + '/g')), ('mv f d/g; rm d/g', lambda: os.rename(M + '/f', M + '/d/g')), ('ln f g; rm f; rm g', lambda: (os.link(M + '/f', M + '/g'), os.unlink(M + '/f'))), ('rm f by rename of x over it', None)):
		for many in (1, 40):
			fresh('64M'); g3(); os.mkdir(M + '/d'); put(M + '/x', b'x'); put(M + '/f', b'base'); [put(M + '/f:s%d' % i, A[:(1 << 20) // many]) for i in range(many)]; g3um(); mnt(); n = os.statvfs(M).f_bfree; [os.stat(M + '/f:s%d' % i) for i in range(many)]
			if f:
				f(); p = [q for q in ('g', 'd/g', 'f') if os.path.exists(M + '/' + q)][0]; os.unlink(M + '/' + p)
			else:
				os.rename(M + '/x', M + '/f')
			os.sync(); y = os.statvfs(M).f_bfree; drop(); os.sync(); z = os.statvfs(M).f_bfree; um()
			note('  %s, %d streams: %d clusters free again, %d after drop_caches; %s' % (what, many, y - n, z - n, d.st())); dmesg(BADMSG, 6)

def s_time():
	"""rm and mv in a directory with many cached names."""
	N, S = 20000, 1000; fresh('512M'); mnt(); os.mkdir(M + '/d')
	um(); g3()
	for q in 'ghi':
		put(M + '/d/' + q, b'base'); [put(M + '/d/%s:s%d' % (q, i), b's') for i in range(S)]
	g3um(); mnt()
	put(M + '/d/one', b'base'); put(M + '/d/one:s', b's'); put(M + '/d/none', b'base'); [open(M + '/d/%d' % i, 'w').close() for i in range(N)]; os.sync(); um(); keep()
	for rest in (0, N):
		again(); [os.stat(M + '/d/%s:s%d' % (q, i)) for q in 'gh' for i in range(S)]; os.stat(M + '/d/one:s'); [os.stat(M + '/d/%d' % i) for i in range(rest)]; l = []
		for what, f in (('rm none', lambda: os.unlink(M + '/d/none')), ('rm one', lambda: os.unlink(M + '/d/one')), ('mv g', lambda: os.rename(M + '/d/g', M + '/d/g2')), ('rm h', lambda: os.unlink(M + '/d/h')), ('rm i, its streams not looked up', lambda: os.unlink(M + '/d/i'))):
			t = time.time(); r = err(f); l.append('%s: %s %.1f ms' % (what, r, (time.time() - t) * 1e3))
		os.sync(); um(); note('  %d streams of g and h each, %d other names cached: %s; %s' % (S, rest, '; '.join(l), d.st())); dmesg(BADMSG, 6)

def s_craft():
	"""The entry that takes the place of a deleted one is shorter than an entry with a subnode can be."""
	long_ = 'L' * 230; fresh('64M'); mnt(); os.mkdir(M + '/d'); i = 0
	while True:	# until there are entries in the root
		for i in range(i, i + 100):
			open(M + '/d/k%05d%s' % (i, '' if i % 2 else long_), 'w').close()
		i += 1; os.sync(); um(); v = Vol(IMG); r, b = v.find('d'); r = struct.unpack_from('<Q', b, 0x20)[0] & 0xffffffffffff or r; root, bs, blk = rindex.blocks(v, r); o = 0x10 + struct.unpack_from('<I', root, 0x10)[0]
		if not root[o + 12] & 2:
			break
		v.f.close(); mnt()
	v.f.close(); keep(); v = Vol(T); sz = struct.unpack_from('<H', root, o + 8)[0]; f = root[o + 0x52:o + 0x52 + 2 * root[o + 0x50]].decode('utf-16-le')
	o += sz; vb = struct.unpack_from('<Q', root, o + struct.unpack_from('<H', root, o + 8)[0] - 8)[0]
	while True:
		x = rindex.fixup(v.read(blk[vb], bs)); e = 0x18 + struct.unpack_from('<I', x, 0x18)[0]
		if not x[0x18 + 12] & 1:
			break
		vb = struct.unpack_from('<Q', x, e + struct.unpack_from('<H', x, e + 8)[0] - 8)[0]
	v.f.close(); old = struct.unpack_from('<H', x, e + 8)[0]; note('  delete %s; the replacement is in block %d, %d bytes' % (f, vb, old))
	for what, size, key, fl, hf in (('as it is', 0, 0, 0, 0), ('16 bytes, subnode', 16, 0, 1, 0), ('16 bytes, subnode, header too', 16, 0, 1, 1), ('24 bytes, subnode', 24, 0, 1, 0), ('24 bytes, subnode, header too', 24, 0, 1, 1), ('16 bytes, no subnode', 16, 0, 0, 0), ('8 bytes', 8, 0, 0, 0), ('16 bytes, 8 of key', 16, 8, 0, 0)):
		sh('cp --sparse=always %s %s' % (T, IMG)); y = bytearray(x)
		if size:
			y[e + size:e + size + 16] = y[e:e + 16]; struct.pack_into('<H', y, e + size + 8, old - size); struct.pack_into('<HHH', y, e + 8, size, key, fl); y[0x18 + 12] |= hf
			v = Vol(IMG); v.f.seek(blk[vb]); v.f.write(rindex.unfix(y)); v.f.close()
		mnt(); q = err(lambda: os.unlink(M + '/d/' + f)); a = err(lambda: len(os.listdir(M + '/d'))); os.sync(); um(); note('  %s: unlink %s, then %s names listed' % (what, q, a)); dmesg(BADMSG, 8)

def s_small():
	"""Index blocks that are not larger than the MFT record, and failing allocations."""
	failinit(); open('/sys/kernel/debug/failslab/verbose', 'w').write('2')
	for mr, ir, fail, seeds in ((1024, 4096, False, 6), (4096, 4096, False, 12), (4096, 2048, False, 3), (1024, 4096, True, 30), (4096, 4096, True, 12)):
		tot, kinds, end = {}, {}, {}
		for seed in range(1, seeds + 1):
			rng = random.Random(seed); sh('rm -f %s; truncate -s 64M %s; MR=%d IR=%d mkntfs.sizes -F -Q -q -L T %s' % (IMG, IMG, mr, ir, IMG)); mnt(); os.mkdir(M + '/d'); have = set()
			for k in range(1500):
				nm = ('%04d' % rng.randrange(10000)) + 'n' * rng.choice((0, 5, 100, 190, 226, 240, 250)); p = (M + '/d/' + nm).encode(); n = rng.randrange(1, 60) if fail and k > 60 and rng.random() < .5 else 0; w = rng.random(); q = rng.choice(sorted(have)) if have else None
				if w < (.6 if k < 900 else .3) or not have:
					op, fn, a = 'create', 'creat', (p, 0o644)
				elif w < .8:
					op, fn, a = 'unlink', 'unlink', ((M + '/d/' + q).encode(),)
				else:
					op, fn, a = 'rename', 'rename', ((M + '/d/' + q).encode(), p)
				r, e, _ = nth(n, fn, *a)
				if op == 'create' and r >= 0:
					os.close(r)
				if e == 'ok' and op != 'create':
					have.discard(q)
				if e == 'ok' and op != 'unlink':
					have.add(nm)
				tot[op + ' ' + e] = tot.get(op + ' ' + e, 0) + 1
				if e != 'ok':
					o = sh('dmesg -c', True).stdout; who = ' < '.join(re.findall(r'\] +((?:indx|ntfs|attr|ni|mi|run|al)_\w+)\+', o)[:5]); l = err(lambda: set(os.listdir(M + '/d'))); x = []
					if isinstance(l, str):
						x = ['the directory cannot be read: ' + l]
					else:
						for z, y in ((q, 'the old name'), (nm, 'the new name')):
							if z and (z in have) != (z in l) and (op, y) not in (('create', 'the old name'), ('unlink', 'the new name')):
								x.append(y + (' is there' if z in l else ' is gone'))
						if len(have ^ l - {q, nm}) and (have ^ l) - {q, nm}:
							x.append('%d other names' % len((have ^ l) - {q, nm}))
						if [z for z in l if isinstance(err(lambda: os.stat(M + '/d/' + z)), str)]:
							x.append('a name is listed but not found')
						have = l
					if x:
						kk = '%s, %s: %s (%s)' % (op, e, ', '.join(x), who); kinds.setdefault(kk, []).append((seed, k)); 
						if 'cannot be read' in x[0]:
							break
			os.sync(); um(); q = rindex.dirs(IMG); q = re.sub(r'\[.*?\]', '', q) + '; ' + d.st(); end[q] = end.get(q, 0) + 1; o = sh("dmesg -c | grep -E 'KASAN|UBSAN|BUG|Oops' | head -3", True).stdout
			if o:
				note('  seed %d: %s' % (seed, o))
		note('## record %d, block %d, %s, %d seeds: %s' % (mr, ir, 'failing allocations' if fail else 'no failure', seeds, tot))
		for x in (kinds, end):
			for a, b in sorted(x.items(), key=lambda t: str(t[1])):
				note('  %s: %s' % (a, '%d times, seed and step %s' % (len(b), b[:3]) if isinstance(b, list) else '%d volumes' % b))

def s_dupname():
	"""Two streams with the same name on disk."""
	for shape in ('resident', 'one record', 'attribute list'):
		if shape == 'attribute list':
			fresh('64M'); mnt(); put(M + '/f', b'base'); os.sync(); um(); d.frag(M + '/f:s', M + '/f:t', 1500)
		else:
			n = 60 if shape == 'resident' else 1 << 20; fresh('64M'); g3(); put(M + '/f', b'base'); put(M + '/f:s', A[:n]); put(M + '/f:t', B[:n]); g3um()
		v = Vol(IMG); r, b = v.find('f'); r = struct.unpack_from('<Q', b, 0x20)[0] & 0xffffffffffff or r; c = 0
		def ren(x):
			o = 0
			while o + 26 <= len(x):
				t, sz, nl, no = struct.unpack_from('<IHBB', x, o)
				if not sz:
					break
				if t == 0x80 and nl == 1 and x[o + no:o + no + 2] == b't\0':
					x[o + no] = ord('s')
				o += sz
		for n in range(24, sum(x[2] for x in v.runs) * v.cs // v.rs):
			b = v.rec(n)
			if b[:4] != b'FILE' or not b[0x16] & 1 or n != r and struct.unpack_from('<Q', b, 0x20)[0] & 0xffffffffffff != r:
				continue
			for a in attrs(b):
				no = a['off'] + struct.unpack_from('<H', a['raw'], 10)[0]
				if a['type'] == 0x80 and a['raw'][9] == 1 and b[no:no + 2] == b't\0':
					b[no] = ord('s'); c += 1
				if a['type'] == 0x20 and a['nonres']:
					for vc, lc, l in ntfspoke.runs(a['raw']):
						x = bytearray(v.read(lc * v.cs, l * v.cs)); ren(x); v.f.seek(lc * v.cs); v.f.write(x)
				elif a['type'] == 0x20:
					o = a['off'] + a['doff']; x = bytearray(b[o:o + len(a['data'])]); ren(x); b[o:o + len(x)] = x
			v.put(n, b)
		v.f.close(); note('  %s, %d attributes got the name s: %s' % (shape, c, d.st())); keep()
		for what, l in (('rm f:s', ('f:s',)), ('rm f:s; rm f:s', ('f:s', 'f:s')), ('rm f', ('f',)), ('rm f:s; rm f', ('f:s', 'f'))):
			again(); q = [err(lambda: os.unlink(M + '/' + x)) for x in l]; z = os.path.exists(M + '/f:s'); os.sync(); um(); note('    %s: %s; f:s is there: %s; %s' % (what, q, z, d.st())); dmesg(BADMSG, 5)

if __name__ == '__main__':
	for k, v in list(vars(d).items()) + list(globals().items()):
		if k.startswith('s_'):
			setattr(ads, k, v)
	ads.main()
