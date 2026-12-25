#!/usr/bin/env python3
# Small index blocks, file handles of streams, many small streams, failed rename().
#   k4.py <out> <kernel name> <section>...
import ctypes, glob, os, random, re, struct, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ads, rework
from rework import *
d = rework.d; OUT = ads.out

def geo(img):
	b = open(img, 'rb').read(512); z = lambda x: 1 << -x if x < 0 else x * b[13] * bss
	bss = struct.unpack_from('<H', b, 11)[0]; x, y = struct.unpack_from('<b3xb', b, 0x40)
	return 'sector %d, cluster %d, MFT record %d, index block %d' % (bss, bss * b[13], z(x), z(y))

def ls(p):
	return err(lambda: set(os.listdir(p)))

def split():
	o = sh("dmesg | grep -o 'SPLIT .*' | sort | uniq -c; dmesg -c > /dev/null", True).stdout
	for l in o.splitlines():
		note('  ' + l.strip())

def fill7(what):
	"""Seven long names in a new directory."""
	os.mkdir(M + '/d'); x = '0' * 254; r = {}
	for c in 'abcdefg':
		e = err(lambda: os.close(os.open(M + '/d/' + c + x, os.O_CREAT | os.O_WRONLY, 0o644))); r.setdefault(e, []).append(c)
	a = ls(M + '/d'); os.sync(); um(); mnt('force'); b = ls(M + '/d')
	note('  %s: create %s; names in the directory %s, after a new mount %s' % (what, r, *(len(q) if isinstance(q, set) else q for q in (a, b))))

def s_seven():
	"""mkntfs -s 4096, seven long names."""
	sh('rm -f %s; truncate -s 256M %s; mkntfs -F -Q -q -s 4096 %s' % (IMG, IMG, IMG)); note('  ' + geo(IMG)); mnt(); fill7('mkntfs -s 4096'); um(); note('  ' + d.st()); split(); dmesg(BADMSG, 6)

def s_win():
	"""Volumes that Windows has formatted."""
	for f in sorted(glob.glob(OUT + '/win-*.raw')):
		n = os.path.basename(f)[4:-4]; sh('cp --sparse=always %s %s; truncate -s +4096 %s' % (f, IMG, IMG)); note('  %s: %s' % (n, geo(IMG))); mnt('force'); fill7(n)
		rng = random.Random(3); os.mkdir(M + '/e'); have = set(); bad = {}
		for k in range(3000):
			nm = '%04d' % rng.randrange(10000) + 'n' * rng.choice((0, 5, 100, 190, 226, 240, 250)); w = rng.random(); p = M + '/e/'
			if w < (.6 if k < 1800 else .3) or not have:
				e = err(lambda: os.close(os.open(p + nm, os.O_CREAT, 0o644))); have |= {nm} if e == 'ok' else set()
			elif w < .8:
				q = rng.choice(sorted(have)); e = err(lambda: os.unlink(p + q)); have -= {q} if e == 'ok' else set()
			else:
				q = rng.choice(sorted(have)); e = err(lambda: os.rename(p + q, p + nm)); have = have - {q} | {nm} if e == 'ok' else have
			if e != 'ok':
				bad[e] = bad.get(e, 0) + 1
		l = ls(M + '/e'); os.sync(); um(); mnt('force'); l2 = ls(M + '/e'); um()
		note('  %s, 3000 random operations: errors %s, names expected %d, found %s, after a new mount %s' % (n, bad, len(have), *(len(x) if isinstance(x, set) else x for x in (l, l2))))
		note('  ' + d.st()); split(); dmesg(BADMSG, 6); sh('cp --sparse=always %s %s/back-%s-%s.raw; truncate -s -4096 %s/back-%s-%s.raw' % (IMG, OUT, n, kname, OUT, n, kname))

def s_reparse():
	"""The index $R of $Extend/$Reparse: symlinks, on 4096/4096."""
	sh('rm -f %s; truncate -s 256M %s; mkntfs -F -Q -q -s 4096 %s' % (IMG, IMG, IMG)); mnt(); os.mkdir(M + '/d'); n = 0; bad = {}
	for i in range(1500):
		e = err(lambda: os.symlink('t%d' % i, M + '/d/%04d' % i)); bad[e] = bad.get(e, 0) + 1
	for i in range(0, 1500, 2):
		e = 'rm ' + str(err(lambda: os.unlink(M + '/d/%04d' % i))); bad[e] = bad.get(e, 0) + 1
	os.sync(); um(); mnt(); note('  %s; links after a new mount %d' % (bad, sum(err(lambda: os.readlink(M + '/d/%04d' % i)) == 't%d' % i for i in range(1500)))); um(); note('  ' + d.st()); split(); dmesg(BADMSG, 6)

libc = d.libc
def handle(p):
	b = ctypes.create_string_buffer(struct.pack('<Ii', 128, 0) + bytes(128)); m = ctypes.c_int()
	if libc.name_to_handle_at(-100, p.encode(), b, ctypes.byref(m), 0) < 0:
		return os.strerror(ctypes.get_errno())
	n, t = struct.unpack_from('<Ii', b.raw); return 'type %d %s' % (t, b.raw[8:8 + n].hex())

def s_fh():
	"""name_to_handle_at() and fanotify with FAN_REPORT_FID."""
	fresh('64M'); mnt(); put(M + '/f', b'base'); put(M + '/f:s', b'stream'); os.mkdir(M + '/d')
	note('  handles: f %s; f:s %s; d %s' % tuple(handle(M + q) for q in ('/f', '/f:s', '/d')))
	fd = libc.fanotify_init(0x200 | 2, os.O_RDONLY)		# FAN_REPORT_FID | FAN_NONBLOCK
	r = libc.fanotify_mark(fd, 1 | 0x100, ctypes.c_uint64(2), -100, M.encode()) if fd >= 0 else -1		# FAN_MARK_ADD | FAN_MARK_FILESYSTEM, FAN_MODIFY
	note('  fanotify_init %d, fanotify_mark %d %s' % (fd, r, os.strerror(ctypes.get_errno()) if r < 0 else ''))
	for q in ('f', 'f:s'):
		with open(M + '/' + q, 'ab') as x:
			x.write(b'+')
		b = err(lambda: os.read(fd, 4096)); note('  write to %s: event %s' % (q, b.hex() if isinstance(b, bytes) else b))
	os.close(fd); note('  f %s, f:s %s' % (open(M + '/f', 'rb').read(), open(M + '/f:s', 'rb').read())); os.sync(); um(); dmesg('fanotify|' + BADMSG, 6)

def s_nfsw():
	"""Read, overwrite and create streams over NFS."""
	n = rework.s_nfs(); return n

def s_many():
	"""Small streams until it fails, then a link and a rename."""
	for nl, sz in ((1, 0), (2, 8), (4, 0), (4, 8), (8, 0), (8, 40), (20, 8), (3, 100)):
		fresh('64M'); mnt(); p = M + '/f'; put(p, b'base'); w = {}; e = 'ok'
		for i in range(200):
			s = ('%0*d' % (nl, i)) if nl > 2 else ''.join(chr(97 + i // 26 ** k % 26) for k in range(nl)); s = s if nl > 2 else 'n' + s; b = A[i * 7:][:sz]
			e = err(lambda: put(p + ':' + s, b))
			if e != 'ok':
				break
			w[s] = b
		l = err(lambda: os.link(p, M + '/g')); r = err(lambda: os.rename(p, M + '/h')); q = M + '/h' if r == 'ok' else p; os.sync()
		x = err(lambda: os.unlink(M + '/g')) if l == 'ok' else '-'; os.sync(); um(); mnt()
		g = sum(err(lambda: open(q + ':' + s, 'rb').read()) == b for s, b in w.items()); base = err(lambda: open(q, 'rb').read()); um()
		c = sum(cat(IMG, os.path.basename(q), s) == b for s, b in w.items())
		note('  names of %d, %d bytes: %d streams, then %s; link %s, rename %s, unlink %s; after a new mount %d right (ntfs-3g: %d), base %s; %s' % (nl, sz, len(w), e, l, r, x, g, c, base, d.st())); dmesg(BADMSG, 4)
		if (nl, sz) in ((2, 8), (8, 40)):
			sh('cp --sparse=always %s %s/left-many%d-%s.raw' % (IMG, OUT, nl, kname))

def look(q):
	return err(lambda: open(q, 'rb').read().decode())

def s_target():
	"""rename() over a file fails without any failing allocation, and with."""
	fresh('64M'); g3(); put(M + '/x', b'the x'); put(M + '/aux', b'the aux'); put(M + '/a long name.text', b'long')
	os.makedirs(M + '/sub'); put(M + '/sub/a long name.text', b'long')
	sh("cd %s; setfattr -h -n system.ntfs_dos_name -v 'ALONG~1.TEX' 'a long name.text'" % M, True); g3um(); keep()
	again('windows_names'); r = err(lambda: os.rename(M + '/x', M + '/aux')); a = look(M + '/x'), look(M + '/aux'); os.sync(); um(); mnt()
	note('  windows_names, mv x aux: %s; x %s, aux %s; after a new mount x %s, aux %s' % (r, *a, look(M + '/x'), look(M + '/aux'))); um(); note('  ' + d.st())
	again(); put(M + '/y', b'the y'); n = 0
	for i in range(60):
		if err(lambda: put(M + '/x:s%d' % i, b'12345678')) != 'ok':
			break
		n += 1
	r = err(lambda: os.rename(M + '/x', M + '/y')); os.sync(); um(); mnt()
	note('  x with %d streams, mv x y: %s; x %s, y %s' % (n, r, look(M + '/x'), look(M + '/y'))); um(); note('  ' + d.st())
	dos = lambda: sh("getfattr -h --only-values -n system.ntfs_dos_name '%s/a long name.text'" % M, True).stdout
	failinit(); res = {}; sh('cp %s %s/t2.raw' % (T, W))
	for what, src, dst in (('a name with a DOS name', 'x', 'a long name.text'), ('across directories', 'x', 'sub/a long name.text'), ('an empty directory', 'da', 'db')):
		mnt_ = 0
		for n in range(1, 60):
			sh('cp --sparse=always %s %s' % (T, IMG)); mnt()
			if src == 'da':
				os.mkdir(M + '/da'); os.mkdir(M + '/db')
			S, D = M + '/' + src, M + '/' + dst; os.stat(S); i = os.stat(D).st_ino; r, e, more = nth(n, 'rename', S.encode(), D.encode()); k = err(lambda: str(os.stat(D).st_nlink)); os.sync(); um(); g3(); o = dos(); j = err(lambda: os.stat(D).st_ino); s = os.path.exists(S); g3um(); q = 'is itself' if j == i else 'is another' if isinstance(j, int) else j
			res.setdefault('%s, %s: source %s, target %s, links %s, DOS name %r; %s' % (what, e, 'there' if s else 'gone', q, k, o, d.st()), []).append(n)
			if e != 'ok' and what[0:6] == 'a name' and not mnt_:
				mnt_ = 1; sh('cp --sparse=always %s %s/left-target-%s.raw' % (IMG, OUT, kname))
			dmesg('KASAN|BUG|ntfs3.*bad', 3)
			if not more:
				break
	for k, v in res.items():
		note('  %s: allocations %s' % (k, v))

def rdwr(p, uid=1000):
	return 'read %s, write %s' % (user(opn(p, os.O_RDONLY), uid), user(opn(p, os.O_WRONLY), uid))

def pst(p):
	s = os.stat(p); return '%o %d:%d' % (s.st_mode & 0o7777, s.st_uid, s.st_gid)

def s_perm():
	"""Are the attributes of a file and of its streams the same?"""
	f, g = M + '/f', M + '/f:s'
	steps = (('chmod f 666', lambda: os.chmod(f, 0o666)), ('chmod f 600', lambda: os.chmod(f, 0o600)), ('chown f 1000', lambda: os.chown(f, 1000, 1000)), ('chown f 0', lambda: os.chown(f, 0, 0)),
		('acl on f', lambda: sh('setfacl -m u:1000:rw %s' % f) and None), ('acl off f', lambda: sh('setfacl -b %s' % f) and None), ('chmod f:s 644', lambda: os.chmod(g, 0o644)), ('chown f:s 1000', lambda: os.chown(g, 1000, 1000)),
		('chown f 0', lambda: os.chown(f, 0, 0)), ('chattr +i f', lambda: sh('chattr +i %s' % f) and None), ('chattr -i f', lambda: sh('chattr -i %s' % f) and None))
	fresh('64M'); mnt('acl'); os.umask(0o022); put(f, b'base'); put(g, b'stream'); os.chmod(M, 0o755); hold = open(g, 'rb')
	for n, a in steps:
		r = err(a); x, y = (rdwr(q) for q in (f, g)); z = pst(f), pst(g)
		note('  %s: %s; f %s, f:s %s; uid 1000 on f: %s; on f:s: %s%s' % (n, r, *z, x, y, '' if x == y and z[0] == z[1] else '  DIFFERENT'))
	put(g, b'more'); hold.close(); os.sync(); um(); mnt('acl'); note('  after a new mount: f %s, f:s %s' % (pst(f), pst(g))); os.sync(); um(); note('  ' + d.st())
	mnt('acl'); put(M + '/t', b'x'); [put(M + '/t:%d' % i, b'y') for i in range(8)]; stop = time.time() + 20; e = []
	def loop(fn):
		while time.time() < stop:
			try:
				fn()
			except OSError as x:
				e.append(x.strerror)
	fs = [lambda: os.chmod(M + '/t', random.choice((0o600, 0o644))), lambda: os.chmod(M + '/t:%d' % random.randrange(8), random.choice((0o640, 0o666))), lambda: os.stat(M + '/t:%d' % random.randrange(8)), lambda: (drop('2'), time.sleep(.01)), lambda: sh('setfacl -m u:1000:r %s/t; setfacl -b %s/t' % (M, M), True)]
	t = [threading.Thread(target=loop, args=(q,)) for q in fs]; [q.start() for q in t]; [q.join() for q in t]
	note('  five threads for 20 s: errors %s; the same: %s' % ({x: e.count(x) for x in set(e)}, len({pst(M + '/t')} | {pst(M + '/t:%d' % i) for i in range(8)}) == 1)); os.sync(); um(); dmesg(BADMSG, 8)

def s_acl():
	"""ACLs of plain files after a new mount."""
	fresh('64M'); mnt('acl'); f = M + '/f'; os.umask(0o022); put(f, b'x'); os.chmod(f, 0o600); sh('setfacl -m u:1000:rw ' + f); os.chmod(M, 0o755); ga = lambda: ' '.join(sh('getfacl -cn ' + f, True).stdout.split())
	note('  set: uid 1000 %s; getfacl %s' % (rdwr(f), ga())); os.sync(); um()
	mnt('acl'); note('  new mount, open first: uid 1000 %s; getfacl after it: %s; again uid 1000 %s' % (rdwr(f), ga(), rdwr(f))); um()
	mnt('acl'); note('  new mount, getfacl first: %s; uid 1000 %s' % (ga(), rdwr(f))); um(); dmesg(BADMSG, 8)

WHO = (('named', 1000, 1000), ('group', 1001, 50), ('other', 1002, 1002))

def who(p, x=False):
	"""What a named user, a member of the owning group (50) and another user may do."""
	r = []
	for n, u, g in WHO:
		pid = os.fork()
		if not pid:
			os.setgroups([]); os.setgid(g); os.setuid(u); m = ''
			for c, f in (('r', os.O_RDONLY), ('w', os.O_WRONLY)):
				e = err(lambda: os.close(os.open(p, (os.O_RDONLY if x else f) | os.O_NONBLOCK))) if not (x and c == 'w') else err(lambda: (os.close(os.open(p + '/.t', os.O_CREAT | os.O_WRONLY)), os.unlink(p + '/.t'))[0])
				m += c if e in ('ok', 'No such device or address') else '-' if e == 'Permission denied' else '(%s)' % e
			open('/dev/shm/w%d' % os.getpid(), 'w').write(m); os._exit(0)
		os.waitpid(pid, 0); f = '/dev/shm/w%d' % pid; r.append('%s %s' % (n, open(f).read())); os.unlink(f)
	return ', '.join(r)

def ga(p):
	return ' '.join(sh("getfacl -cnE '%s'" % p, True).stdout.split())

def s_acl2():
	"""ACLs after a new mount, without getfacl before it. BAD: not what it was before the umount."""
	F = {'u1000 rw': (0o600, 'u:1000:rw'), 'u1000 -, other r': (0o644, 'u:1000:-'), 'u1000 rw, group -': (0o600, 'u:1000:rw,g::-'), 'g1002 rw': (0o600, 'g:1002:rw'), 'none': (0o640, ''), 'fifo u1000 rw': (0o600, 'u:1000:rw')}
	D = {'u1000 rwx': (0o700, 'u:1000:rwx'), 'default u1000 rwx, other -': (0o755, 'd:u:1000:rwx,d:o::-')}
	def make():
		fresh('64M'); mnt(); os.umask(0o022); os.chmod(M, 0o755)
		for n, (m, a) in F.items():
			p = M + '/' + n; os.mkfifo(p) if n[:4] == 'fifo' else put(p, b'x'); os.chown(p, 0, 50); os.chmod(p, m); a and sh("setfacl -m %s '%s'" % (a, p))
		for n, (m, a) in D.items():
			p = M + '/' + n; os.mkdir(p); os.chown(p, 0, 50); os.chmod(p, m); sh("setfacl -m %s '%s'" % (a, p))
	see = lambda: {n: who(M + '/' + n, n in D) for n in list(F) + list(D)}
	make(); a = see(); os.sync(); um(); keep(); again(); b = see(); c = {n: ga(M + '/' + n) for n in a}; um()
	again(); [ga(M + '/' + n) for n in a]; g = see(); um(); again(); see(); drop('2'); e = see(); um(); again('acl=0'); z = see(); um()
	note('## the rights of three users')
	for n in a:
		note('  %s%s: before umount %s; new mount %s; getfacl after it %s; new mount with getfacl first %s; caches dropped %s; -o acl=0 %s' % ('' if a[n] == b[n] == g[n] == e[n] else 'BAD ', n, a[n], b[n], c[n], g[n], e[n], z[n]))
	note('## chmod after a new mount')
	for n, m in (('u1000 rw', 0o640), ('u1000 rw', 0o600), ('u1000 rw', 0o666), ('none', 0o600)):
		p = M + '/' + n; again(); r = err(lambda: os.chmod(p, m)); x = who(p); os.sync(); um(); mnt(); y = ga(p), who(p); um(); note('  %s, chmod %o: %s, %s; new mount %s, %s; %s' % (n, m, r, x, *y, d.st()))
	note('## new files under a default ACL, after a new mount')
	p = M + '/default u1000 rwx, other -/'
	for opt in ('', 'acl=0'):
		again(opt); os.umask(0o022); r = [err(f) for f in (lambda: put(p + 'f', b'x'), lambda: os.mkdir(p + 'sub'), lambda: os.mkfifo(p + 'pipe'), lambda: os.symlink('f', p + 'l'), lambda: put(p + 'sub/g', b'x'))]
		x = [(n, ga(p + n), who(p + n)) for n in ('f', 'sub', 'pipe', 'sub/g')]; os.sync(); um(); mnt(opt); y = [(n, ga(p + n), who(p + n)) for n in ('f', 'sub', 'pipe', 'sub/g')]; um()
		note('  -o %s: %s; %s' % (opt or 'defaults', r, d.st()))
		for i, j in zip(x, y):
			note('    %s%s: %s; %s%s' % ('' if i == j else 'BAD ', *i, '' if i == j else '; new mount %s; %s' % j[1:]))
	note('## the umask, and the read-only attribute')
	for u in (0o022, 0o077, 0o222):
		for opt in ('', 'acl=0'):
			again(opt); os.umask(u); put(M + '/new', b'x'); a_ = sh('getfattr -h -e hex --only-values -n system.dos_attrib %s/new | xxd -p' % M, True).stdout.strip(); x = pst(M + '/new'); os.sync(); um(); mnt(opt); note('  umask %03o -o %s: %s, dos_attrib %s; new mount %s' % (u, opt or 'defaults', x, a_, pst(M + '/new'))); um()
	os.umask(0o022)
	note('## remove ACLs after a new mount')
	for n, c_ in (('u1000 rw', 'setfacl -b'), ('default u1000 rwx, other -', 'setfacl -k'), ('none', 'setfacl -m u:1000:rw')):
		again(); p = M + '/' + n; r = sh("%s '%s'" % (c_, p), True).returncode; x = ga(p), who(p, n in D); os.sync(); um(); mnt(); y = ga(p), who(p, n in D); um(); note('  %s%s, %s: rc %d; %s, %s%s; %s' % ('' if x == y else 'BAD ', n, c_, r, *x, '' if x == y else '; new mount %s, %s' % y, d.st()))
	note('## streams of a file with an ACL')
	def streams(what, act):
		again(); p = M + '/u1000 rw, group -'; q = p + ':s'; put(q, b'stream'); os.utime(p); os.sync(); um(); mnt(); r = act(p, q); x = [who(p), who(q)]; g_ = ga(p); os.sync(); um(); mnt(); y = [who(p), who(q)]
		note('  %s: %s; file %s; stream %s%s; getfacl %s; new mount: file %s; stream %s%s; %s' % (what, r, *x, '' if x[0] == x[1] else '  DIFFERENT', g_, *y, '' if y[0] == y[1] else '  DIFFERENT', ga(p))); um(); note('    ' + d.st())
	streams('nothing', lambda p, q: '-'); streams('stat f:s, then setfacl -b f', lambda p, q: (who(q), sh("setfacl -b '%s'" % p, True).returncode)[1]); streams('stat f:s, then chmod 640 f', lambda p, q: (who(q), err(lambda: os.chmod(p, 0o640)))[1])
	streams('chmod 640 f:s', lambda p, q: err(lambda: os.chmod(q, 0o640))); streams('setfacl -m u:1002:rw f:s', lambda p, q: sh("setfacl -m u:1002:rw '%s'" % q, True).returncode)
	note('## large ACLs')
	for n in (400, 500, 520, 1000, 3000):
		fresh('64M'); mnt(); p = M + '/big'; put(p, b'x'); os.chmod(M, 0o755); os.chown(p, 0, 50); open(W + '/acl', 'w').write('user::rw-\ngroup::---\nmask::rw-\nother::r--\n' + ''.join('user:%d:rw-\n' % (1000 if i == 0 else 5000 + i) for i in range(n)))
		r = sh('setfacl -M %s/acl %s' % (W, p), True); x = who(p); os.sync(); um(); mnt(); y = who(p); l = len(ga(p).split()); z_ = err(lambda: open(p, 'rb').read()); um(); note('  %d users: setfacl rc %d %s; %s; new mount %s, getfacl %d entries, root reads %r; %s' % (n, r.returncode, r.stderr.strip()[-60:], x, y, l, z_, d.st())); dmesg(BADMSG, 4)
	note('## setfacl, open and drop_caches together, 20 s')
	fresh('64M'); mnt(); p = M + '/r'; put(p, b'x'); os.mkdir(M + '/dd'); os.chmod(M, 0o755); os.chmod(p, 0o600); stop = time.time() + 20; e = []; bad = [0, 0]
	def loop(fn):
		while time.time() < stop:
			try:
				fn()
			except OSError as x:
				e.append(x.strerror)
	def flip():
		sh('setfacl -m u:1000:rw,g::- ' + p); bad[0] += who(p) != 'named rw, group --, other --'; sh('setfacl -b ' + p); bad[0] += who(p)[:8] != 'named --'; bad[1] += 1
	i_ = iter(range(10 ** 9)); mk = lambda: (sh('setfacl -m d:u:1000:rw %s/dd' % M), put(M + '/dd/%d' % next(i_), b'x'), sh('setfacl -k %s/dd' % M))
	t = [threading.Thread(target=loop, args=(q,)) for q in (flip, lambda: (drop('2'), time.sleep(.005)), lambda: err(lambda: os.close(os.open(p, os.O_RDONLY))), lambda: user(opn(p, os.O_RDONLY)), mk, lambda: user(opn(M + '/dd/n%d' % random.randrange(9), os.O_RDONLY)))]
	[q.start() for q in t]; [q.join() for q in t]; os.sync(); um(); note('  %d rounds, wrong after setfacl %d; errors %s; %s' % (bad[1], bad[0], {x: e.count(x) for x in set(e)}, d.st())); dmesg(BADMSG, 8)
	note('## a failed allocation')
	failinit(); res = {}
	for what, f, a_ in (('open', 'open', lambda: ((M + '/u1000 rw').encode(), 0)), ('create under a default ACL', 'creat', lambda: ((M + '/default u1000 rwx, other -/f').encode(), 0o644)), ('mkdir under a default ACL', 'mkdir', lambda: ((M + '/default u1000 rwx, other -/m').encode(), 0o755)), ('chmod', 'chmod', lambda: ((M + '/u1000 rw').encode(), 0o640))):
		for n in range(1, 120):
			again(); os.umask(0o022); r, x, more = nth(n, f, *a_()); r >= 0 and f in ('open', 'creat') and os.close(r); os.sync(); um(); q = d.st(); mnt('force'); t_ = a_()[0].decode(); y = ga(t_); um()
			res.setdefault('%s, %s: %s; %s' % (what, x, y or 'absent', q), []).append(n)
			if not more:
				break
	for k, v in res.items():
		note('  %s: %d times, allocations %d to %d' % (k, len(v), v[0], v[-1]))
	dmesg(BADMSG, 8); again(); see(); p = M + '/default u1000 rwx, other -/'; [put(p + 'n%d' % i, b'x') for i in range(300)]; [os.unlink(p + 'n%d' % i) for i in range(0, 300, 3)]; os.sync(); um(); note('  ' + d.st());

def ino(p):
	s = os.stat(p); return '%x:%x/%d' % (os.major(s.st_dev), os.minor(s.st_dev), s.st_ino)

def s_ovl():
	"""File handles of streams: name_to_handle_at() that retries, open_by_handle_at(), and overlayfs with ntfs3 as the lower layer."""
	class S(ctypes.Structure):
		_fields_ = [('n', ctypes.c_uint), ('t', ctypes.c_int), ('b', ctypes.c_ubyte * 128)]
	def grow(p):
		"""The loop of a program that asks for the size first."""
		n = 0; r = []
		for i in range(6):
			h = S(n, 0); m = ctypes.c_int()
			if libc.name_to_handle_at(-100, p.encode(), ctypes.byref(h), ctypes.byref(m), 0) == 0:
				return h, r + ['ok type %d, %d bytes' % (h.t, h.n)]
			r.append('%s (%d)' % (os.strerror(ctypes.get_errno()), h.n)); n = max(h.n, n)
			if ctypes.get_errno() != 75:		# EOVERFLOW
				return None, r
		return None, r + ['no end']
	fresh('64M'); mnt(); os.chmod(M, 0o755); put(M + '/f', b'base'); put(M + '/f:s', b'stream'); put(M + '/f:t', b'second'); os.mkdir(M + '/d'); put(M + '/d/g', b'g'); put(M + '/d/g:s', b'gs'); os.sync(); um(); mnt()
	md = os.open(M, os.O_RDONLY)
	for q in ('/f', '/f:s', '/f:t', '/d'):
		h, r = grow(M + q)
		def dec():
			fd = libc.open_by_handle_at(md, ctypes.byref(h), 0)
			if fd < 0:
				return os.strerror(ctypes.get_errno())
			x = os.readlink('/proc/self/fd/%d' % fd), None if q == '/d' else os.read(fd, 99); os.close(fd); return x
		note('  %s: %s; open_by_handle_at %s' % (q, r, dec() if h else '-'))
	os.close(md); dmesg('unexpected fh|fanotify|' + BADMSG, 6); um()
	U = '/dev/shm/ovl'; O = '/dev/shm/ovl/m'
	for opt in ('', ',xino=on', ',xino=auto,index=on,nfs_export=on'):
		mnt('ro'); sh('rm -rf %s; mkdir -p %s/u %s/w %s' % (U, U, U, O)); r = sh('mount -t overlay -o lowerdir=%s,upperdir=%s/u,workdir=%s/w%s ovl %s' % (M, U, U, opt, O), True)
		note('  overlay%s: mount rc %d %s' % (opt, r.returncode, r.stderr.strip()[-90:]))
		if r.returncode:
			um(); continue
		note('    options %s' % sh("grep ' %s ' /proc/mounts" % O, True).stdout.split()[3])
		for q in ('/f', '/f:s', '/d/g', '/d/g:s', '/f:t'):
			a = err(lambda: ino(O + q)); b = err(lambda: open(O + q, 'rb').read())
			def app():
				with open(O + q, 'ab') as x:
					x.write(b'+')
			c = (lambda: err(lambda: os.chmod(O + q, 0o600)))() if q == '/f:t' else err(app)
			note('    %s: %s, read %r; %s: %s; now %r, inode %s, in the lower %r' % (q, 'inode ' + str(a), b, 'chmod' if q == '/f:t' else 'append', c, err(lambda: open(O + q, 'rb').read()), 'the same' if err(lambda: ino(O + q)) == a else 'another one', open(M + q, 'rb').read()))
		sh('umount %s; rm -rf %s' % (O, U)); um(); dmesg('overlayfs|unexpected fh|' + BADMSG, 8)
	note('  ' + d.st())

def s_perm2():
	"""The base has the permissions, its streams follow."""
	f, g = M + '/f', M + '/f:s'
	def setup(mode=0o660, acl='', opt='', own=(0, 50)):
		fresh('64M'); mnt(opt); os.umask(0o022); os.chmod(M, 0o755); put(f, b'base'); put(g, b'stream'); os.chown(f, *own); os.chmod(f, mode); acl and sh("setfacl -m %s %s" % (acl, f)); os.sync(); um(); mnt(opt)
	two = lambda: 'file %s; stream %s' % (who(f), who(g))
	note('## a stream is opened first by a user, then changed')
	setup(0o660, 'u:1000:rw,g::-'); a = user(opn(g, os.O_RDONLY)); b = ga(f); c = err(lambda: os.chmod(g, 0o670)); note('  uid 1000 opens f:s: %s; getfacl f: %s; chmod 670 f:s: %s; getfacl f: %s; %s' % (a, b, c, ga(f), two()))
	os.sync(); um(); mnt(); note('    new mount: %s; %s; %s' % (ga(f), two(), pst(f))); os.sync(); um(); note('    ' + d.st())
	setup(0o660, 'u:1000:rw,g::-'); hold = open(g, 'rb'); note('  root holds f:s, getfacl f: %s; %s' % (ga(f), two())); hold.close(); um()
	setup(0o600); hold = open(g, 'rb'); who(g); sh('setfacl -m u:1000:rw ' + f); x = two(); sh('setfacl -m u:1000:- ' + f); y = two(); sh('setfacl -b ' + f); note('  setfacl on f with f:s in use: +rw %s; -: %s; removed: %s' % (x, y, two())); hold.close(); os.sync(); um()
	note('## setuid and setgid')
	def wr(p):
		with open(p, 'ab') as x:
			x.write(b'+')
	def shell(p):
		fd = os.open(p, os.O_WRONLY); os.ftruncate(fd, 1); os.close(fd)
	for opt in ('', 'acl=0'):
		for ea in (0, 1):
			for what, act in (('write', wr), ('ftruncate', shell), ('truncate', lambda p: os.truncate(p, 2)), ('O_TRUNC', lambda p: os.close(os.open(p, os.O_WRONLY | os.O_TRUNC)))):
				for first in (0, 1):
					fresh('64M'); os.umask(0); g3(); put(f, b'base'); put(g, b'stream'); g3um(); mnt(opt); os.chmod(M, 0o777)		# ntfs-3g adds no EA
					ea and sh('setfattr -n user.a -v 1 ' + f); os.sync(); um(); mnt(opt); hold = open(g, 'rb') if first else None; os.chmod(f, 0o6777); r = user(lambda: act(g)); x = pst(f), pst(g); hold and hold.close(); os.sync(); um(); mnt(opt); y = pst(f); um()
					note('  %s-o %s, %s, f:s %s, %s: %s; f %s, f:s %s; new mount f %s; %s' % ('' if x[0] == x[1] == y and '6777' not in x[0] else 'BAD ', opt or 'defaults', 'with an EA' if ea else 'no EA', 'in use' if first else 'not in use', what, r, *x, y, d.st()))
	note('## changes through the stream')
	for what, act in (('chmod 640', lambda: os.chmod(g, 0o640)), ('chmod 600', lambda: os.chmod(g, 0o600)), ('chown 1000', lambda: os.chown(g, 1000, 1000)), ('chgrp 60', lambda: os.chown(g, -1, 60)), ('chown -1 -1', lambda: os.chown(g, -1, -1)), ('setfacl', lambda: 'rc %d' % sh('setfacl -m u:1002:rw ' + g, True).returncode), ('setfacl -b', lambda: 'rc %d' % sh('setfacl -b ' + g, True).returncode),
		('chattr +i', lambda: 'rc %d' % sh('chattr +i ' + g, True).returncode), ('chattr +d', lambda: 'rc %d' % sh('chattr +d ' + g, True).returncode), ('dos_attrib 1', lambda: os.setxattr(g, 'system.dos_attrib', b'\1')), ('ntfs_attrib 1', lambda: os.setxattr(g, 'system.ntfs_attrib', b'\1\0\0\0')), ('ntfs_attrib 0x20', lambda: os.setxattr(g, 'system.ntfs_attrib', b'\x20\0\0\0')),
		('utime', lambda: os.utime(g, (5, 5))), ('truncate', lambda: os.truncate(g, 3)), ('user xattr', lambda: os.setxattr(g, 'user.x', b'1')), ('cp -p', lambda: 'rc %d %s' % (lambda r: (r.returncode, r.stderr.strip()))(sh('cp -p /etc/hostname ' + g, True)))):
		setup(0o660, 'u:1000:rw,g::-'); r = err(act); x = pst(f), pst(g), ga(f), two(); os.sync(); um(); mnt(); y = pst(f), pst(g), ga(f), two(); um(); note('  %s%s: %s; f %s, f:s %s, %s; %s%s; %s' % ('' if x == y and x[0] == x[1] else 'BAD ', what, r, *x, '' if x == y else '; new mount %s, %s, %s; %s' % y, d.st()))
	note('## changes of the file reach its streams')
	N = 200 if kname[:3] in ('all', 'stm', 'kst', 'old') else 9; setup(0o644); [put(M + '/f:%d' % i, b'x') for i in range(N)]; hold = [open(M + '/f:%d' % i, 'rb') for i in range(N)]; al = lambda: {pst(M + '/f:%d' % i) for i in range(N)} == {pst(f)}
	for what, act in (('chmod', lambda: os.chmod(f, 0o600)), ('chown', lambda: os.chown(f, 1000, 1000)), ('dos_attrib 1', lambda: os.setxattr(f, 'system.dos_attrib', b'\1')), ('dos_attrib 0', lambda: os.setxattr(f, 'system.dos_attrib', b'\0')), ('setfacl', lambda: sh('setfacl -m u:1000:rwx,m::rwx ' + f) and None), ('chattr +a', lambda: sh('chattr +a ' + f) and None)):
		r = err(act); note('  %s: %s; %s; %d open streams the same: %s; open f:0 for writing %s' % (what, r, pst(f), N, al(), err(opn(M + '/f:0', os.O_WRONLY))))
	sh('chattr -a ' + f); [h.close() for h in hold]; drop('2'); os.chmod(f, 0o640); note('  inodes dropped, chmod: the same: %s' % al()); os.sync(); um(); note('  ' + d.st()); dmesg(BADMSG, 8)
	note('## chown of the file and chmod of the stream by the old owner, 20 s')
	setup(0o755); bad = n = 0; stop = time.time() + 20; pid = os.fork()
	if not pid:
		os.setgroups([]); os.setgid(1000); os.setuid(1000)
		while time.time() < stop + 1:
			err(lambda: os.chmod(g, 0o4755))
		os._exit(0)
	hold = open(g, 'rb')
	while time.time() < stop:
		os.chmod(f, 0o755); os.chown(f, 1000, 1000); time.sleep(random.random() * .002); os.chown(f, 0, 0); s = os.stat(f); n += 1; bad += s.st_uid == 0 and bool(s.st_mode & 0o4000)
	os.waitpid(pid, 0); hold.close(); note('  %d rounds, setuid root %d times' % (n, bad)); os.sync(); um(); note('  ' + d.st()); dmesg(BADMSG, 8)
	together()
def together(secs=40):
	note('## everything together, %d s' % secs)
	fresh('64M'); mnt(); os.umask(0); os.chmod(M, 0o777); names = [M + '/%s' % c for c in 'abcd']; [(put(p, b'x'), [put(p + ':%d' % i, b'y') for i in range(4)]) for p in names]; stop = time.time() + secs; e = {}
	def loop(k, fn):
		while time.time() < stop:
			try:
				fn()
			except OSError as x:
				e[k, x.strerror] = e.get((k, x.strerror), 0) + 1
	R = random.choice; st = lambda: R(names) + ':%d' % random.randrange(4)
	fs = {'chmod f': lambda: os.chmod(R(names), R((0o6777, 0o644))), 'chown f': lambda: os.chown(R(names), R((0, 1000)), 0), 'chmod f:s': lambda: os.chmod(st(), 0o600), 'write f:s': lambda: user(lambda: wr(st())), 'truncate f:s': lambda: user(lambda: os.truncate(st(), random.randrange(9000))), 'setfacl f': lambda: sh('setfacl -m u:1000:rw %s; setfacl -b %s' % ((R(names),) * 2), True) and None,
		'rename f, f:s': lambda: os.rename(*R(((lambda p: (p, p + ':0'))(R(names)), (lambda p: (p + ':0', p))(R(names)), (R(names), R(names))))), 'create f:s': lambda: put(st(), b'z'), 'create f': lambda: put(R(names), b'w'), 'unlink': lambda: os.unlink(R((R(names), st()))), 'drop': lambda: (drop('2'), time.sleep(.01)), 'getfacl f:s': lambda: sh("getfacl '%s'" % st(), True) and None}
	t = [threading.Thread(target=loop, args=(k, q)) for k, q in fs.items()]; [q.start() for q in t]; [q.join() for q in t]
	note('  errors %s' % sorted(e.items())); names = [p for p in names if os.path.exists(p)]
	def cmp():
		return ['%s %s ino %d; %s %s ino %d' % (p, pst(p), os.stat(p).st_ino & 0xffffffff, q, pst(q), os.stat(q).st_ino & 0xffffffff) for p in names for q in (p + ':%d' % i for i in range(4)) if os.path.exists(q) and (pst(p) != pst(q) or (os.stat(p).st_ino ^ os.stat(q).st_ino) & 0xffffffff)]
	n = sum(os.path.exists(p + ':%d' % i) for p in names for i in range(4)); x = cmp(); drop('2'); y = cmp()
	note('  %d files, %d streams after it; different: %d; inodes dropped: %d' % (len(names), n, len(x), len(y))); [note('    ' + q) for q in x[:8]]; [note('    then ' + q) for q in y[:8]]
	os.sync(); um(); note('  ' + d.st()); dmesg('locking|deadlock|' + BADMSG, 20)

def s_perm3():
	"""Does a name of a stream lead to the stream of another file?"""
	for i in range(8):
		random.seed(i); together(10)
	note('## step by step')
	a, b = M + '/a', M + '/b'
	for what, act in (('rename a b', lambda: os.rename(a, b)), ('unlink b, create b', lambda: (os.unlink(b), put(b, b'new'))), ('unlink b, link a b', lambda: (os.unlink(b), os.link(a, b)))):
		for hold in (0, 1):
			fresh('64M'); mnt(); [(put(p, b'x'), put(p + ':0', c)) for p, c in ((a, b'of a'), (b, b'of b'))]; os.chmod(a, 0o600); os.chmod(b, 0o644); os.sync(); os.stat(b + ':0'); h = open(b + ':0', 'rb') if hold else None
			act(); x = err(lambda: open(b + ':0', 'rb').read()); y = pst(b), err(lambda: pst(b + ':0')); h and h.close(); drop('2'); z = err(lambda: open(b + ':0', 'rb').read())
			note('  %s%s: b:0 %r, b %s, b:0 %s; inodes dropped: %r' % (what, ', b:0 held' if hold else '', x, *y, z)); os.sync(); um()

def nfs_up():
	for c in ('ip link set lo up; mount -t tmpfs none /var/lib/nfs; mkdir -p /var/lib/nfs/v4recovery /var/lib/nfs/rpc_pipefs /var/lib/nfs/sm; touch /var/lib/nfs/etab /var/lib/nfs/rmtab /var/lib/nfs/state; mount -t nfsd none /proc/fs/nfsd', 'mkdir -p /run/rpcbind; rpcbind -w || rpcbind',
		'exportfs -i -o rw,no_root_squash,insecure,fsid=0,no_subtree_check 127.0.0.1:' + M, 'rpc.mountd', 'rpc.nfsd -N 3 4'):
		sh(c, True)

def rd(p):
	return err(lambda: open(p, 'rb').read().decode())

def s_names():
	"""After a change of a name, do the names of the streams lead to the right file?"""
	a, b, c, z = (M + '/' + q for q in 'abcz'); bad = 0
	def look(ps):
		r = {}
		for p in ps:
			x = rd(p) if not os.path.exists(p) or os.path.isfile(p) else 'not a file'
			r[p[len(M) + 1:]] = x if x == 'No such file or directory' else '%s %s' % (x, err(lambda: pst(p)))
		return r
	def ex(f):
		so = ctypes.CDLL(None, use_errno=True)
		if so.renameat2(-100, a.encode(), -100, b.encode(), f):
			raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
	acts = (
		('rename a b', lambda: os.rename(a, b)),
		('rename a c', lambda: os.rename(a, c)),
		('rename b c, a b', lambda: (os.rename(b, c), os.rename(a, b))),
		('unlink b', lambda: os.unlink(b)),
		('unlink b, create b', lambda: (os.unlink(b), put(b, b'new'))),
		('unlink b, link a b', lambda: (os.unlink(b), os.link(a, b))),
		('unlink b, mkdir b', lambda: (os.unlink(b), os.mkdir(b))),
		('unlink b, mkfifo b', lambda: (os.unlink(b), os.mkfifo(b))),
		('rename a d/b', lambda: os.rename(a, M + '/d/b')),
		('rename d/b b', lambda: os.rename(M + '/d/b', b)),
		('rename d e', lambda: os.rename(M + '/d', M + '/e')),
		('RENAME_NOREPLACE a b', lambda: ex(1)),
		('RENAME_EXCHANGE a b', lambda: ex(2)),
		('unlink z:0, z a link of b', lambda: os.unlink(z + ':0')),
		('create z:9, z a link of b', lambda: put(z + ':9', b'nine')),
		('unlink z, z a link of b', lambda: os.unlink(z)),
		('unlink b:0', lambda: os.unlink(b + ':0')),
		('create b:9', lambda: put(b + ':9', b'nine')),
		('unlink b:0, create b:0', lambda: (os.unlink(b + ':0'), put(b + ':0', b'again'))),
		('rename b B', lambda: os.rename(b, M + '/B')))
	for opt in ('', 'nocase'):
		for what, act in acts:
			for hold in (0, 1):
				fresh('64M'); mnt(opt); os.umask(0o022); os.mkdir(M + '/d')
				for p, m, n in ((a, 0o600, '01'), (b, 0o644, '02'), (M + '/d/b', 0o666, '03')):
					q = p[len(M) + 1:]; put(p, b'file ' + q.encode())
					for i in n:
						put(p + ':' + i, ('%s of %s' % (i, q)).encode())
					os.chmod(p, m)
				os.link(b, z); os.sync(); um(); mnt(opt)
				ps = [M + '/' + q + s for q in ('a', 'b', 'c', 'd/b', 'e/b', 'z') + (('B',) if opt else ()) for s in ('', ':0', ':1', ':2', ':3', ':9')]
				look(ps); h = [(p, open(p, 'rb')) for p in ps if hold and os.path.isfile(p)]
				r = err(act); r = r if isinstance(r, str) else 'ok'; x = look(ps); y = [err(lambda: os.pread(q.fileno(), 99, 0).decode()) for p, q in h]
				for p, q in h:
					q.close()
				drop('2'); v = look(ps); os.sync(); um(); mnt(opt); w = look(ps); um()
				l = [k for k in w if not x[k] == v[k] == w[k]]; bad += bool(l)
				note('  %s%s, %s%s: %s%s; %s' % ('BAD ' if l else '', opt or 'case', what, ', all of them open' if hold else '', r, ''.join('; %s: %s, inodes dropped: %s, new mount: %s' % (k, x[k], v[k], w[k]) for k in l), d.st()))
				if hold:
					note('    the open ones read %s' % sorted(set(y)))
	note('  BAD: %d' % bad); dmesg(BADMSG, 8)

def ab(more=b''):
	a, b = M + '/a', M + '/b'; fresh('64M'); mnt(); os.umask(0o022)
	for p in (a, b):
		put(p, b'file ' + p[-1:].encode()); put(p + ':0', b'0 of ' + p[-1:].encode())
	put(a + ':1', b'1 of a'); os.sync(); return a, b

def s_names2():
	"""Open streams, a mount on a stream, space, NFS, many at a time."""
	note('## a stream that is open'); a, b = ab(); h = open(b + ':0', 'r+b', 0); os.rename(a, b)
	note('  after rename a b: write to the old b:0 %s; its name %s; b:0 %s' % (err(lambda: h.write(b'OLD')), os.readlink('/proc/self/fd/%d' % h.fileno())[len(M):], rd(b + ':0')))
	h.close(); os.sync(); um(); note('  on disk: b:0 %r; %s' % (cat(IMG, 'b', '0'), d.st()))
	note('## a mount on a stream'); a, b = ab(); open('/run/w/over', 'w').write('over'); on = lambda: sh('grep -c " %s:0 " /proc/mounts' % b, True).stdout.strip()
	note('  mount --bind over b:0: %s' % sh('mount --bind /run/w/over %s:0' % b, True).returncode); r = err(lambda: os.rename(a, M + '/c')); note('  rename a c: %s; b:0 %s, mounts %s' % (r, rd(b + ':0'), on()))
	r = err(lambda: os.rename(M + '/c', b)); note('  rename c b: %s; b:0 %s, mounts %s' % (r, rd(b + ':0'), on())); sh('umount %s:0' % b, True); os.sync(); um(); note('  ' + d.st()); dmesg(BADMSG, 8)
	note('## space'); free = lambda: os.statvfs(M).f_bfree // 256
	for hold in (0, 1):
		a, b = ab(); put(a + ':big', A * 8); os.sync(); drop('2'); f0 = free(); os.stat(a + ':big'); q = open(a + ':big', 'rb') if hold else None; os.unlink(a); os.sync(); f1 = free(); q and q.close(); f2 = free(); drop('2'); os.sync(); f3 = free()
		note('  f:s of 16 MB%s: MB free before %d, after unlink f %d, closed %d, inodes dropped %d' % (', open' if hold else '', f0, f1, f2, f3)); um(); note('  ' + d.st())
	note('## NFS'); N_ = W + '/n'; os.makedirs(N_, exist_ok=True); a, b = ab(); nfs_up(); q = sh('mount -t nfs4 -o vers=4.2,sec=sys 127.0.0.1:/ ' + N_, True)
	if not os.path.ismount(N_):
		note('  no NFS mount: ' + q.stderr.strip()[-200:])
	else:
		names = [p + s for p in 'ab' for s in ('', ':0', ':1')]
		def both(what):
			note('  %s\n    client %s\n    server %s' % (what, ', '.join('%s %s' % (n, err(lambda: 'there' if os.stat(N_ + '/' + n) else '')) for n in names), ', '.join('%s %s' % (n, rd(M + '/' + n)) for n in names)))
		both('before'); r = err(lambda: os.rename(N_ + '/a', N_ + '/b')); both('client renames a b: %s' % r)
		r = err(lambda: (os.unlink(N_ + '/b'), put(N_ + '/b', b'new'))); both('client unlinks b, creates b: %s' % (r if isinstance(r, str) else 'ok'))
		put(M + '/a', b'file A'); put(M + '/a:0', b'0 of A'); time.sleep(4); both('server creates a, a:0'); os.rename(M + '/a', M + '/b'); time.sleep(4); both('server renames a b')
		sh('umount ' + N_, True)
	sh('rpc.nfsd 0; exportfs -ua; killall rpc.mountd rpcbind', True); time.sleep(1); os.sync(); um(); note('  ' + d.st()); dmesg(BADMSG, 8)
	note('## names change while others look, 40 s'); fresh('64M'); mnt(); os.mkdir(M + '/x'); f, t = M + '/x/f', M + '/x/t'; put(f, b'0'); stop = time.time() + 40; n = [0, 0, 0]; e = {}
	def turn():		# a file and its streams carry the same number; only this thread changes names
		n[0] += 1; v = b'%d' % n[0]; put(t, v); put(t + ':0', v); put(t + ':1', v)
		if n[0] % 3 == 0:
			os.unlink(f)
		os.rename(t, f)
		for i in range(2):
			n[1] += 1; n[2] += rd(f + ':%d' % i) != v.decode()
	def loop(k, fn):
		while time.time() < stop:
			try:
				fn()
			except OSError as x:
				e[k, x.strerror] = e.get((k, x.strerror), 0) + 1
	any_ = lambda: random.choice((f, t)) + ':%d' % random.randrange(3)
	def held():
		q = os.open(any_(), os.O_RDONLY); time.sleep(.001); os.close(q)
	T_ = [threading.Thread(target=loop, args=q) for q in (('turn', turn), ('stat', lambda: os.stat(any_())), ('stat', lambda: os.stat(any_())), ('open', held), ('open', held), ('drop', lambda: (drop('2'), time.sleep(.05))))]
	for q in T_:
		q.start()
	for q in T_:
		q.join()
	note('  %d files, %d looks, %d at the wrong stream; errors %s' % (*n, sorted(e.items()))); os.sync(); um(); note('  ' + d.st()); dmesg('locking|deadlock|' + BADMSG, 20)

def jhash(k, iv):
	"""include/linux/jhash.h, for up to 12 bytes."""
	U = 0xffffffff; rol = lambda x, n: (x << n | x >> 32 - n) & U; x = struct.unpack('<3I', k.ljust(12, b'\0')); a, b, c = ((0xdeadbeef + len(k) + iv + q) & U for q in x)
	c = ((c ^ b) - rol(b, 14)) & U; a = ((a ^ c) - rol(c, 11)) & U; b = ((b ^ a) - rol(a, 25)) & U; c = ((c ^ b) - rol(b, 16)) & U
	a = ((a ^ c) - rol(c, 4)) & U; b = ((b ^ a) - rol(a, 14)) & U; return ((c ^ b) - rol(b, 24)) & U

def s_fhhash():
	"""Two names of streams with the same 31 bit hash: what do their file handles do?"""
	fresh('64M'); mnt(); f = M + '/f'; put(f, b'base'); put(f + ':s', b's'); h = handle(f); g = handle(f + ':s'); note('  handles: f %s; f:s %s' % (h, g))
	gen = struct.unpack('<I', bytes.fromhex(h.split()[-1])[4:8])[0]; ok = struct.unpack('<I', bytes.fromhex(g.split()[-1])[4:8])[0]; my = jhash('s'.encode('utf-16le'), gen) | 1 << 31
	note('  generation of f %d, of f:s %08x, calculated %08x' % (gen, ok, my)); seen = {}; pairs = []
	for i in range(400000):
		n = '%06x' % i; x = jhash(n.encode('utf-16le'), gen) | 1 << 31
		if x in seen:
			pairs.append((seen[x], n))
		seen[x] = n
	note('  %d pairs in 400000 names of 6 characters: %s' % (len(pairs), pairs[:3])); a, b = (f + ':' + q for q in pairs[0]); put(a, b'first'); put(b, b'second'); note('  %s: %s, %s: %s' % (a, handle(a), b, handle(b)))
	x = ctypes.create_string_buffer(struct.pack('<Ii', 8, 1) + bytes.fromhex(handle(a).split()[-1])); md = os.open(M, os.O_RDONLY); r = libc.open_by_handle_at(md, x, os.O_RDONLY); note('  open_by_handle_at: %s' % (os.strerror(ctypes.get_errno()) if r < 0 else 'fd: ' + repr(os.read(r, 99)))); r >= 0 and os.close(r); os.close(md)
	N_ = W + '/n'; os.makedirs(N_, exist_ok=True); nfs_up(); q = sh('mount -t nfs4 -o vers=4.2,sec=sys 127.0.0.1:/ ' + N_, True)
	if os.path.ismount(N_):
		for p in (a, b, f + ':s', a):
			c = N_ + p[len(M):]; note('  NFS client %s: stat %s; read %s' % (c[len(N_):], err(lambda: 'size %d' % os.stat(c).st_size), rd(c)))
		x = [handle(N_ + p[len(M):]) for p in (a, b, f + ':s')]; note('  handles on the client: the two %s, f:s %s' % ('the same' if x[0] == x[1] else 'differ', 'the same' if x[0] == x[2] else 'another')); sh('umount ' + N_, True)
	else:
		note('  no NFS mount: ' + q.stderr.strip()[-200:])
	sh('rpc.nfsd 0; exportfs -ua; killall rpc.mountd rpcbind', True); time.sleep(1); os.sync(); um(); note('  ' + d.st()); dmesg(BADMSG, 8)

def s_alnames():
	"""How many empty streams, and streams of 1 and 8 bytes, does a file take before the first failure, for each length of the name?"""
	for sz in (0, 1, 8):
		r = []
		for nl in (1, 2, 3, 4, 5, 6, 8, 10, 12, 16, 20, 32, 64, 128, 255):
			fresh('32M'); mnt(); p = M + '/f'; put(p, b''); n = 0; e = 'ok'
			for i in range(60):
				s = chr(0x41 + i + (i > 25) * 6) if nl == 1 else ('%0*d' % (nl, i) if nl > 1 else ''); e = err(lambda: put(p + ':' + s, b'x' * sz))
				if e != 'ok':
					break
				n += 1
			os.sync(); um(); mnt(); g = sum(1 for q in err(lambda: open(p + ':query_streams').read()).split('\n') if q) if n else 0; um(); r.append('%d: %d%s' % (nl, n, '' if e == 'ok' else ' then ' + e)); x = d.st()
			if 'free 0' not in x:
				r.append(x)
		note('  %d bytes; length of the name: streams: %s' % (sz, '; '.join(r)))
	dmesg(BADMSG, 8)

def s_perm4():
	"""setuid goes with a write to a stream. Does a change of other bits of the mode at that time bring it back?"""
	acl = lambda *e: struct.pack('<I', 2) + b''.join(struct.pack('<HHI', *q) for q in e); U = 0xffffffff
	A1 = acl((1, 7, U), (2, 7, 1000), (4, 7, U), (16, 7, U), (32, 7, U)); A2 = acl((1, 7, U), (2, 6, 1000), (4, 5, U), (16, 7, U), (32, 7, U)); f, g = M + '/f', M + '/f:s'; X = 'system.posix_acl_access'
	for what, one, two, uid in (('setfacl', lambda: os.setxattr(f, X, A1), lambda: os.setxattr(f, X, A2), 1000), ('dos_attrib', lambda: os.setxattr(f, 'system.dos_attrib', b'\1'), lambda: os.setxattr(f, 'system.dos_attrib', b'\0'), 0)):
		fresh('64M'); mnt(); os.umask(0); os.chmod(M, 0o777); put(f, b'base'); put(g, b's'); os.chown(f, 1000, 1000); hold = os.open(g, os.O_WRONLY); n = bad = 0; stop = time.time() + 40; ex = {}
		import mmap; m = mmap.mmap(-1, 4096); pids = []
		for who_ in ('mode', 'write'):
			pid = os.fork()
			if not pid:
				try:
					os.setgroups([]); u = uid if who_ == 'mode' else 1001; u and (os.setgid(u), os.setuid(u)); last = 0; k = 0
					while m[0] != 255:
						if m[1] == last:
							continue
						last = m[1]
						if who_ == 'write':
							for _ in range(random.randrange(4000)):
								pass
							try:
								os.pwrite(hold, b'x', 0)
							except OSError as q:
								m[9] = q.errno
							m[3] = 1
						else:
							while not m[3]:
								k += 1; r = err(one if k % 2 else two)
								if r != 'ok' and r is not None:
									m[8] = 1
							m[2] = 1
				finally:
					os._exit(0)
			pids.append(pid)
		while time.time() < stop:
			os.chmod(f, 0o6777); m[2] = m[3] = 0; m[1] = (m[1] + 1) % 250; t0 = time.time()
			while not (m[2] and m[3]) and time.time() - t0 < 20:
				pass
			s = os.stat(f).st_mode & 0o7777; n += 1; k = bool(s & 0o6000); bad += k
			if k:
				ex['%o' % s] = ex.get('%o' % s, 0) + 1
		m[0] = 255; [os.waitpid(p, 0) for p in pids]; note('  %s: %d rounds, setuid or setgid is there after the write in %d %s; errors: mode %d, write %d' % (what, n, bad, ex or '', m[8], m[9])); os.close(hold); os.chmod(f, 0o644); os.sync(); um(); note('  ' + d.st()); dmesg('locking|deadlock|' + BADMSG, 8)

def s_alt():
	"""Two streams, or two files, grow in turn by a cluster. Every write that returned ok must be there."""
	def one(what, p, q, sync, n=1500, opt=''):
		fresh('64M'); mnt(opt); put(M + '/f', b'base'); fd = [os.open(M + '/' + x, os.O_RDWR | os.O_CREAT, 0o644) for x in (p, q)]; pat = lambda j, i: (b'%d:%06d|' % (j, i) * 456)[:4096]
		got = [[], []]; e = {}; first = None; nf = 0
		for i in range(n):
			for j in (0, 1):
				r = err(lambda: os.pwrite(fd[j], pat(j, i), i * 4096)); s = err(lambda: os.fsync(fd[j])) if sync else 'ok'
				if r == 4096:
					got[j].append(i)
				if r != 4096 or s not in ('ok', None):
					k = 'stream %d: write %s, fsync %s' % (j, r if r != 4096 else 'ok', s if s is not None else 'ok'); e[k] = e.get(k, 0) + 1; nf += 1; first = first or (i, k)
			if nf > 20:
				break
		def chk(rdr):
			o = []
			for j, x in enumerate((p, q)):
				b = rdr(x)
				if not isinstance(b, bytes):
					o.append('%s: %s' % (x, b)); continue
				w = [i for i in got[j] if b[i * 4096:(i + 1) * 4096] != pat(j, i)]; o.append('%s: %d written, %d wrong%s, size %d' % (x, len(got[j]), len(w), ' from cluster %d' % w[0] if w else '', len(b)))
			return '; '.join(o)
		rdr = lambda x: err(lambda: open(M + '/' + x, 'rb').read()); note('  %s%s: first failure %s; all %s' % (what, ', fsync after each write' if sync else '', first, e)); note('    now: ' + chk(rdr))
		a = [err(lambda: os.fsync(h)) for h in fd]; b = [err(lambda: os.close(h)) for h in fd]; note('    fsync %s, close %s' % (a, b)); os.sync(); note('    umount: rc %d' % sh('umount ' + M, True).returncode); dmesg('ntfs3|' + BADMSG, 6); note('    ' + err(lambda: d.st()))
		r = sh('mount -t ntfs3 -o loop %s %s' % (IMG, M), True).stderr.strip()[-150:]
		if os.path.ismount(M):
			note('    new mount: ' + chk(rdr)); um()
		else:
			note('    new mount: %s' % r)
		note('    ntfs-3g: ' + chk(lambda x: cat(IMG, 'f' if ':' in x else x, x.split(':')[1] if ':' in x else ''))); dmesg('ntfs3|' + BADMSG, 6)
	for sync in (True, False):
		one('f:s and f:t', 'f:s', 'f:t', sync); one('f and f:t', 'f', 'f:t', sync); one('two files g and h', 'g', 'h', sync)

def base_of(v, name):
	"""The number of the base record of a file: ntfs-3g may move the name into another record."""
	n, b = v.find(name); q = struct.unpack_from('<Q', b, 0x20)[0] & 0xffffffffffff
	return (q, v.rec(q)) if q else (n, b)

def segs(name):
	"""(svcn, evcn, record) of the segments of $DATA, read without the kernel."""
	v = Vol(IMG); n, _ = base_of(v, name); out = []
	for r in range(24, 4000):
		try:
			q = v.rec(r)
		except SystemExit:
			break
		if q[:4] == b'FILE' and q[0x16] & 1 and (r == n or struct.unpack_from('<Q', q, 0x20)[0] & 0xffffffffffff == n):
			out += [struct.unpack_from('<QQ', t['raw'], 0x10) + (r,) for t in attrs(q) if t['type'] == 0x80 and t['nonres']]
	return sorted(out)

def sparse_stream():
	"""Make f and an empty f:s, and set the sparse flag of f:s, as Windows does."""
	mnt('ads'); open(M + '/f', 'x').close(); open(M + '/f:s', 'wb').close(); os.sync(); um()
	v = Vol(IMG); n, b = v.find('f'); a = [t for t in attrs(b) if t['type'] == 0x80 and t['raw'][9]]; b = bytearray(b)
	struct.pack_into('<H', b, a[0]['off'] + 0x0c, 0x8000); v.put(n, b); v.f.flush(); os.fsync(v.f.fileno()); v.f.close()

def s_collapse():
	"""Collapse and insert ranges at the borders of the segments of a file, then grow and shrink it."""
	c = 4096; F = {'normal': ('', 'f'), 'sparse': ('sparse', 'f'), 'stream': ('ads', 'f:s'), 'sparse stream': ('ads,sparse', 'f:s')}; save = ('all of the first', 'the first two and 10 more', 'all but 5 of the first and the second')
	for kind, (opt, nm) in F.items():
		if 'stream' in kind and kname not in ('slm', 'a4m', 'a6m', 'b6m', 's6m', 'z7m', 'z9m', 'z10m'):		# needs the stream patches
			continue
		for what in ('all of the first', 'the first and 10 more', 'all but one of the first', '10 around the border', 'the first two', 'the first two and 10 more', 'all but 5 of the first and the second', 'all but 5 of the first, the second and 5', 'the second', 'all but the last cluster', 'insert at 0', 'insert at the border'):
			fresh('128M'); want = b''; kind == 'sparse stream' and sparse_stream(); mnt(opt); p = M + '/' + nm; err(lambda: open(M + '/f', 'x').close())
			with open(p, 'wb', 0) as f, open(M + '/g', 'wb', 0) as g:
				for i in range(900):
					b = A[(i * c + 7) % (1 << 19):][:c]
					for h in (f, g):
						h.write(b); os.fsync(h.fileno())
					want += b
			os.sync(); um(); s0 = segs('f')
			if len(s0) < 3:
				note('  %s: only %s' % (kind, s0)); break
			n = s0[0][1] + 1; n2 = s0[1][1] + 1
			o, l = {'all of the first': (0, n), 'the first and 10 more': (0, n + 10), 'all but one of the first': (0, n - 1), '10 around the border': (n - 5, 10), 'the first two': (0, n2), 'the first two and 10 more': (0, n2 + 10),
				'all but 5 of the first and the second': (5, n2 - 5), 'all but 5 of the first, the second and 5': (5, n2), 'the second': (n, n2 - n), 'all but the last cluster': (0, 899), 'insert at 0': (0, 3), 'insert at the border': (n, 3)}[what]
			ins = 'insert' in what; mnt(opt); fd = os.open(p, os.O_RDWR); r = err(lambda: d.falloc(fd, 0x20 if ins else d.COLLAPSE, o * c, l * c)); os.close(fd)
			if r in ('ok', None, 0):
				want = want[:o * c] + bytes(l * c) + want[o * c:] if ins else want[:o * c] + want[(o + l) * c:]
			rd = lambda: err(lambda: 'right' if open(p, 'rb').read() == want else 'WRONG, %d bytes for %d' % (os.stat(p).st_size, len(want)))
			a = rd(); os.sync(); um(); s1 = segs('f'); opt2 = opt + ',force' if opt else 'force'; mnt(opt2); b = rd(); z = os.stat(p) if b == 'right' else None
			def more():
				with open(p, 'ab', 0) as f:
					for i in range(40):
						f.write(B[i * c:][:c]); os.fsync(f.fileno())
			e = err(more); want += B[:40 * c]; g1 = rd(); cut = len(want) // 2 + 100; e2 = err(lambda: os.truncate(p, cut)); want = want[:cut]; g2 = rd(); um(); mnt(opt2); g4 = rd(); um()
			note('  %s, %s (%d clusters at %d): %s; read %s, after a new mount %s, %s blocks; segments %s -> %s; append %s %s, cut %s %s, after a new mount %s; %s' % (kind, what, l, o, r, a, b, z and z.st_blocks, [q[:2] for q in s0], [q[:2] for q in s1], e, g1, e2, g2, g4, d.st())); dmesg(BADMSG, 6)
			if what in save:
				sh('cp --sparse=always %s %s/img-coll%s%d-%s.raw' % (IMG, OUT, kind.replace(' ', ''), save.index(what), kname))

def s_shole():
	"""Punch holes into a stream or file with many segments and write into them, each time followed by a new mount."""
	c = 4096
	for kind, nm in (('file', 'f'), ('stream', 'f:s')):
		for off, l in ((-40, 20), (-20, 40), (20, 20), (-3, 1), (0, 1), (100, 10)):
			fresh('128M'); kind == 'stream' and sparse_stream(); mnt('ads,sparse'); p = M + '/' + nm; want = bytearray(); err(lambda: open(M + '/f', 'x').close())
			with open(p, 'r+b' if kind == 'stream' else 'wb', 0) as f, open(M + '/g', 'wb', 0) as g:
				for i in range(900):
					b = A[(i * c + 7) % (1 << 19):][:c]
					for h in (f, g):
						h.write(b); os.fsync(h.fileno())
					want += b
			os.sync(); um(); s0 = segs('f'); res = []
			def chk():
				a = err(lambda: open(p, 'rb').read() == bytes(want)); os.sync(); um(); mnt('ads,sparse,force'); return '%s, after a new mount %s' % (a, err(lambda: open(p, 'rb').read() == bytes(want)))
			mnt('ads,sparse')
			for q in s0[1:]:
				o = q[0] + off; fd = os.open(p, os.O_RDWR); r = err(lambda: d.falloc(fd, d.KEEP | d.PUNCH, o * c, l * c)); os.close(fd)
				if r in ('ok', None, 0):
					want[o * c:(o + l) * c] = bytes(l * c)
				res.append('punch %s %s' % (r, chk()))
				for j in range(o, o + l, 2):
					fd = os.open(p, os.O_RDWR); b = B[j * c % (1 << 18):][:c]; r = err(lambda: os.pwrite(fd, b, j * c)); os.close(fd)
					if r == c:
						want[j * c:(j + 1) * c] = b
				res.append('writes %s %s' % (r, chk()))
			um(); note('  %s, %d clusters at %d from the start of each later segment: %s -> %s; %s; %s' % (kind, l, off, [q[:2] for q in s0], [q[:2] for q in segs('f')], '; '.join(res), d.st())); dmesg(BADMSG, 6)

def s_colstale():
	"""Collapse the second segment, let another file fill the volume, write to the first file."""
	c = 4096; fresh('128M'); mnt(); p = M + '/f'; want = b''
	with open(p, 'wb', 0) as f, open(M + '/g', 'wb', 0) as g:
		for i in range(900):
			b = A[(i * c + 7) % (1 << 19):][:c]
			for h in (f, g):
				h.write(b); os.fsync(h.fileno())
			want += b
	put(M + '/h', bytes(4 << 20))
	os.sync(); um(); s0 = segs('f'); n, n2 = s0[0][1] + 1, s0[1][1] + 1; mnt(); fd = os.open(p, os.O_RDWR); r = err(lambda: d.falloc(fd, d.COLLAPSE, n * c, (n2 - n) * c)); os.close(fd)
	want = want[:n * c] + want[n2 * c:]; k = 0
	with open(M + '/n', 'wb', 0) as f:
		while err(lambda: f.write(struct.pack('<Q', k) * 512)) == c:
			k += 1
	os.unlink(M + '/h'); os.sync()
	os.sync(); q = open(p, 'rb').read(); a = [i for i in range(len(want) // c) if q[i * c:][:c] != want[i * c:][:c]]; z = sum(q[i * c:][:c] == q[i * c:][:8] * 512 for i in a)
	fd = os.open(p, os.O_RDWR); w = b'W' * c * (n2 - n); os.pwrite(fd, w, n * c); os.fsync(fd); os.close(fd); want = want[:n * c] + w + want[n2 * c:]; os.sync(); um(); mnt('force')
	q = err(lambda: open(M + '/n', 'rb').read()); bad = [i for i in range(k) if q[i * c:][:c] != struct.pack('<Q', i) * 512]; f = err(lambda: open(p, 'rb').read() == want); um()
	note('  collapse %d..%d: %s; the other file has %d clusters; read: %d clusters wrong, %d of them from the other file; after a write to the first file and a new mount: %d clusters of the other file have changed, the first file is as written: %s; %s' % (n, n2 - 1, r, k, len(a), z, len(bad), f, d.st())); dmesg(BADMSG, 8)

def s_unlist():
	"""Files with some names and streams, whose first $DATA segment gets small while a later one stays."""
	rng = random.Random(7); c = 4096; res = {}; shown = 0
	for i in range(60):
		fresh('64M'); mnt('sparse'); p = M + '/f'; want = b''; N = rng.choice((330, 420, 520, 700)); open(p, 'x').close(); nl = rng.randrange(4)
		for k in range(nl):
			os.link(p, M + '/' + 'l%d' % k + 'x' * rng.choice((1, 60, 150)))
		early = rng.random() < .5; xs = rng.choice((0, 200, 500))
		if xs and early:
			os.setxattr(p, 'user.x', A[:xs])
		with open(p, 'wb', 0) as f, open(M + '/g', 'wb', 0) as g:
			for j in range(N):
				b = A[(j * c + 7) % (1 << 19):][:c]
				for h in (f, g):
					h.write(b); os.fsync(h.fileno())
				want += b
		if xs and not early:
			err(lambda: os.setxattr(p, 'user.x', A[:xs]))
		os.sync(); um(); s0 = segs('f'); base = Vol(IMG).find('f')[0]
		if len(s0) < 2:
			res['one segment'] = res.get('one segment', 0) + 1; continue
		n = s0[0][1] + 1; lay = 'first %s, later %s' % ('in the base record' if s0[0][2] == base else 'outside', 'in the base record' if any(q[2] == base for q in s0[1:]) else 'outside')
		mnt('sparse'); fd = os.open(p, os.O_RDWR); r = err(lambda: d.falloc(fd, 3, c, (n - 2) * c)); os.fsync(fd); os.close(fd); want = want[:c] + bytes((n - 2) * c) + want[(n - 1) * c:]
		os.link(p, M + '/another name'); err(lambda: os.setxattr(p, 'user.y', b'y' * 20)); os.sync(); um(); s1 = segs('f'); mnt('sparse,force'); q = err(lambda: 'right' if open(p, 'rb').read() == want else 'WRONG'); um(); st = d.st(); ok = q == 'right' and st.startswith('in use but free 0, marked but unused 0, owned twice 0')
		x = '%s, punch %s: %s' % (lay, r, 'right' if ok else 'BAD'); res[x] = res.get(x, 0) + 1
		if not ok and shown < 6:
			shown += 1; note('  %d links, xattr %d %s, %d clusters: read %s; base record %d, segments %s -> %s; %s' % (nl, xs, 'first' if early else 'last', N, q, base, s0, s1, st)); dmesg(BADMSG, 4)
	for k in sorted(res):
		note('  %3d %s' % (res[k], k))

def s_empty():
	"""Files lose all or a part of their clusters.  The image goes to chkdsk."""
	fresh('256M'); g3(); want = {}; S = (0, 1, 4096, 40960, 50000)
	for n in S:		# in two files that grow in turn, so that both have many runs
		for k in 'ab':
			want['%s%d' % (k, n)] = b''
	fd = {k: open(M + '/' + k, 'wb', 0) for k in want}
	for i in range(1500):
		for k, h in fd.items():
			c = A[(i * 4096 + 7) % (1 << 19):][:4096]; h.write(c); want[k] += c
	[h.close() for h in fd.values()]; g3um(); mnt(); note('  runs of the files: %s' % {k: len(frags(k)) for k in ('a0', 'b50000')})
	for k in want:
		n = int(k[1:]); os.truncate(M + '/' + k, n); want[k] = want[k][:n]
	for i in range(16):
		k = 'c%d' % i; put(M + '/' + k, A[:4096 * (i + 1)]); os.sync(); os.truncate(M + '/' + k, 0); want[k] = b''
	for i, k in enumerate(('d0', 'd1')):
		put(M + '/' + k, A[:1 << 20]); os.sync(); os.truncate(M + '/' + k, 0); os.sync(); put(M + '/' + k, B[:70000 * i]); want[k] = B[:70000 * i]
	os.sync(); a = [k for k in want if open(M + '/' + k, 'rb').read() != want[k]]; um(); mnt(); b = [k for k in want if open(M + '/' + k, 'rb').read() != want[k]]; um()
	note('  %d files, wrong %s, after a new mount %s; %s' % (len(want), a, b, d.st())); v = Vol(IMG); left = 0; z = 0
	for r in range(24, 4000):
		try:
			q = v.rec(r)
		except SystemExit:
			break
		if q[:4] != b'FILE' or not q[0x16] & 1:
			continue
		for t in attrs(q):
			if t['type'] == 0x80 and t['nonres'] and struct.unpack_from('<Q', t['raw'], 0x18)[0] == 2 ** 64 - 1:
				z += 1; left += t['raw'][struct.unpack_from('<H', t['raw'], 0x20)[0]] != 0
	note('  %d empty non-resident $DATA, %d of them still have mapping pairs' % (z, left)); sh('cp --sparse=always %s %s/img-empty-%s.raw' % (IMG, OUT, kname)); dmesg(BADMSG, 8)

def frags(k):
	r = sh('ntfsinfo -f -F %s -v %s | grep -cE "VCN *LCN|^\\s+0x[0-9a-f]+\\s+0x"' % (k, IMG), True).stdout; return range(int(r or 0))

def leak_ops(seed, kind, count, sync):
	"""A list of operations on some streams or files. Sizes are set as in s_stress()."""
	r = random.Random(seed); st = {}; out = []; no = 0
	for i in range(count):
		c = r.randrange(9)
		if len(st) < 6 or c == 8 and len(st) < 12:
			n = 'f%d%sp%ds%d' % (r.randrange(8), ':' if kind == 'streams' else '_', seed, no); no += 1; st[n] = 0
		else:
			n = r.choice(sorted(st))
		if c == 0:
			out.append(('unlink', n)); del st[n]
		elif c < 5:
			o, l = r.randrange(st[n] + 1), r.choice((10, 300, 5000, 60000)); out.append(('write', n, o, l)); st[n] = max(st[n], o + l)
		elif c < 7:
			l = r.choice((0, 100, 3000, 90000)); out.append(('trunc', n, l)); st[n] = l
		elif c == 7:
			out.append(('fsync', n))
		else:
			out.append(('open', n))
		if sync and r.randrange(12) == 0:
			out.append(('sync',))
		if sync and r.randrange(12) == 0:
			out.append(('drop',))
	return out

def leak_run(ops):
	bad = {}
	for q in ops:
		try:
			if q[0] == 'sync':
				os.sync()
			elif q[0] == 'drop':
				os.sync(); open('/proc/sys/vm/drop_caches', 'w').write('3')
			elif q[0] == 'unlink':
				os.unlink(M + '/' + q[1])
			else:
				fd = os.open(M + '/' + q[1], os.O_RDWR | os.O_CREAT)
				try:
					if q[0] == 'write':
						os.pwrite(fd, B[q[2]:q[2] + q[3]], q[2])
					elif q[0] == 'trunc':
						os.ftruncate(fd, q[2])
					elif q[0] == 'fsync':
						os.fsync(fd)
					os.pread(fd, 200000, 0)
				finally:
					os.close(fd)
		except OSError as e:
			bad[(q[0], e.strerror)] = bad.get((q[0], e.strerror), 0) + 1
	return bad

def leak_vol(size='256M'):
	fresh(size); mnt()
	for i in range(8):
		put('%s/f%d' % (M, i), b'%d' % i)
	os.sync()

def leak_count(ops):
	leak_vol(); bad = leak_run(ops); um(); (f, l, t), m = d.state(IMG); return l, f, t, bad

def ddmin(ops, test):
	n = 2; runs = 0
	while len(ops) > 1 and runs < 900:
		k = max(1, len(ops) // n); hit = False
		for i in range(0, len(ops), k):
			c = ops[:i] + ops[i + k:]; runs += 1
			if c and test(c):
				ops = c; n = max(n - 1, 2); hit = True; break
		if not hit:
			if k == 1:
				break
			n = min(n * 2, len(ops))
	return ops, runs

def s_leak():
	"""Clusters that stay in use without an owner: which operations of one process leave them, and the smallest list of them."""
	for kind in ('streams', 'files'):
		for sync in (False, True):
			first = None; got = []
			for seed in range(6):
				ops = leak_ops(seed, kind, 600, sync); l, f, t, bad = leak_count(ops); got.append(l)
				if l and first is None:
					first = ops
				if f or t or bad:
					note('  %s, seed %d: in use but free %d, owned twice %d, errors %s' % (kind, seed, f, t, bad))
			note('  one process, %s, %s: marked but unused %s' % (kind, 'sync and drop_caches between' if sync else 'no sync', got))
			if first:
				q, n = ddmin(first, lambda c: leak_count(c)[0] > 0); note('    smallest of %d (%d runs): %s -> %s' % (len(first), n, q, leak_count(q)))
			dmesg('KASAN|BUG|WARNING|possible', 4)

def s_leakmt():
	"""The same with six processes at a time."""
	for kind in ('streams', 'files'):
		for flush in (False, True):
			got = []; errs = []
			for rnd in range(3):
				leak_vol('2G'); kids = []; stop = []
				for k in range(6):
					pid = os.fork()
					if not pid:
						b = leak_run(leak_ops(k + 10 * rnd, kind, 1500, False)); print(k, b, flush=True); os._exit(1 if b else 0)
					kids.append(pid)
				def fl():
					while not stop:
						os.sync(); open('/proc/sys/vm/drop_caches', 'w').write('3'); time.sleep(.2)
				if flush:
					t = threading.Thread(target=fl); t.start()
				errs.append([os.waitstatus_to_exitcode(os.waitpid(x, 0)[1]) for x in kids])
				if flush:
					stop.append(1); t.join()
				um(); (f, l, tw), m = d.state(IMG); got.append((l, f, tw))
			note('  six processes, %s, %s: (marked but unused, in use but free, owned twice) %s; exit %s' % (kind, 'sync and drop_caches beside' if flush else 'no sync', got, errs)); dmesg('KASAN|BUG|WARNING|possible', 4)

def f_attr(name):
	v = Vol(IMG); n, b = base_of(v, name); out = []
	for r in range(24, 4000):
		try:
			q = v.rec(r)
		except (SystemExit, Exception):
			continue
		if q[:4] == b'FILE' and q[0x16] & 1 and (r == n or struct.unpack_from('<Q', q, 0x20)[0] & 0xffffffffffff == n):
			out += [(struct.unpack_from('<QQ', t['raw'], 0x10) + (r, t['raw'][0x22], struct.unpack_from('<H', t['raw'], 0x0c)[0])) for t in attrs(q) if t['type'] == 0x80 and t['nonres']]
	if not out:
		note('  no segments: record %d, $MFT %s, its attributes %s, records with a base %s' % (n, v.runs, [(hex(t['type']), t['nonres'], t['size']) for t in attrs(b)], [(r, hex(struct.unpack_from('<Q', q, 0x20)[0]), q[0x16], [hex(t['type']) for t in attrs(q)]) for r in range(16, 4000) for q in [err(lambda: v.rec(r)) if r * v.rs < sum(l for _, _, l in v.runs) * v.cs else b''] if not isinstance(q, str) and q[:4] == b'FILE' and any(q[0x20:0x28])][:12]))
	return sorted(out)

def f_borders(what, p, want):
	"""Write one cluster into holes of frames (16 clusters) that two segments share, and of frames inside a segment."""
	c = 4096; s0 = f_attr(os.path.basename(p)); un = [q[0] for q in s0[1:] if q[0] % 16]; want = bytes(want); hole = lambda v: not any(want[v * c:v * c + c])
	note('  %s: %d segments, %d of them start inside a frame; compression unit %s, flags %s' % (what, len(s0), len(un), sorted({q[3] for q in s0}), sorted({hex(q[4]) for q in s0})))
	def rd(w):
		try:
			q = open(p, 'rb').read()
		except OSError as e:
			return str(e.strerror)
		n = sum(q[i * c:][:c] != w[i * c:][:c] for i in range(len(w) // c)); return '%d clusters wrong' % n if n else 'right'
	sh('cp --sparse=always %s %s.0' % (IMG, IMG)); mnt('force'); a = rd(want)
	if a != 'right':
		note('    ntfs3 reads it: %s' % a); um(); dmesg(BADMSG, 6); return
	um(); T = []
	for b in un[:12]:
		f = b - b % 16
		T += [('before the border', v) for v in [v for v in range(f, b) if hole(v)][-1:]] + [('after the border', v) for v in [v for v in range(b, f + 16) if hole(v)][:1]]
	mid = [f for f in range(0, len(want) // c, 16) if any(hole(v) for v in range(f, f + 16)) and not all(hole(v) for v in range(f, f + 16)) and not any(f < b < f + 16 for b in un)]
	T += [('in a frame of one segment', next(v for v in range(f, f + 16) if hole(v))) for f in mid[:: max(1, len(mid) // 6)][:6]]
	for lab in ('before the border', 'after the border', 'in a frame of one segment'):
		for pre in (True, False):
			res = {}
			for v in [q[1] for q in T if q[0] == lab]:
				sh('cp --sparse=always %s.0 %s' % (IMG, IMG)); mnt('force'); pre and rd(want); fd = os.open(p, os.O_RDWR); w = B[v * c % (1 << 18):][:c]; e = err(lambda: os.pwrite(fd, w, v * c)); os.close(fd); os.sync()
				n = want[:v * c] + w + want[v * c + c:] if e == c else want; x = rd(n); um(); mnt('force'); y = rd(n); um(); q = d.st().split(',')
				k = 'write %s, read %s, after a new mount %s;%s' % ('ok' if e == c else e, x, y, ','.join(q[:3])); res[k] = res.get(k, 0) + 1
			note('    %s, %s: %s' % (lab, 'whole file read before' if pre else 'nothing read before', '; '.join('%dx (%s)' % (res[k], k) for k in sorted(res)) or 'no such hole')); dmesg(BADMSG, 3); dmesg('MARK', 40)
	sh('cp --sparse=always %s %s/img-frame%d-%s.raw; rm -f %s.0' % (IMG, OUT, f_borders.n, kname, IMG)); f_borders.n += 1
f_borders.n = 0

def f_split_free():
	"""Leave only single free clusters."""
	with open(M + '/keep', 'wb', 0) as f, open(M + '/gone', 'wb', 0) as g:
		try:
			while True:
				for h in (f, g):
					h.write(A[:4096]); os.fsync(h.fileno())
		except OSError:
			pass
	os.unlink(M + '/gone'); os.sync()

def f_ntfs3_writes(p, size):
	c = 4096; want = bytearray(size); fd = os.open(p, os.O_RDWR); os.ftruncate(fd, size)
	for i in range(size // c // 32):
		v = i * 32 + 5; b = A[v * c % (1 << 20):][:c]; os.pwrite(fd, b, v * c); os.fsync(fd); want[v * c:v * c + c] = b
	os.close(fd); os.sync(); return want

def f_punch(p, want):
	"""Punch out the frames in which a segment begins."""
	c = 4096; s0 = f_attr('f'); fr = [q[0] // 16 for q in s0[1:]]; note('  %d segments that begin at %s' % (len(s0), [q[0] for q in s0])); mnt('force'); fd = os.open(p, os.O_RDWR); res = {}
	for f in fr:
		e = err(lambda: d.falloc(fd, d.KEEP | d.PUNCH, f * 16 * c, 16 * c)); res[str(e)] = res.get(str(e), 0) + 1; want[f * 16 * c:(f + 1) * 16 * c] = bytes(16 * c)
	os.close(fd); os.sync(); um(); note('  the frames at the borders are punched out: %s' % res)

def s_frame3g():
	"""The same for files that only ntfs-3g has written."""
	c = 4096; size = 16 << 20
	for step, punch in ((3, False), (5, False), (7, False), (3, True)):
		fresh('64M'); g3(); want = bytearray(size)
		with open(M + '/f', 'wb', 0) as f, open(M + '/g', 'wb', 0) as g:
			f.truncate(size)
			for v in range(1, size // c, step):
				b = A[v * c % (1 << 20):][:c]; f.seek(v * c); f.write(b); g.write(b); want[v * c:v * c + c] = b
		g3um(); punch and f_punch(M + '/f', want); f_borders('ntfs-3g made it, a cluster in every %d%s' % (step, ', the frames at the borders punched out' if punch else ''), M + '/f', want)

def s_frame():
	"""Do segments that end inside a frame come up in normal use, and what does a write into a hole at the border do?"""
	c = 4096; size = 16 << 20
	fresh('64M'); g3()
	with open(M + '/f', 'wb', 0) as f:
		f.truncate(2 * size)
	g3um(); mnt(); f_split_free(); want = f_ntfs3_writes(M + '/f', 2 * size); um(); f_punch(M + '/f', want); f_borders('ntfs-3g made it empty, ntfs3 wrote it', M + '/f', want)
	for n in sorted(glob.glob(OUT + '/win-files.raw')):
		sh('cp --sparse=always %s %s; truncate -s +4096 %s' % (n, IMG, IMG)); mnt('force'); f_split_free(); want = f_ntfs3_writes(M + '/f', 2 * size); um(); f_punch(M + '/f', want); f_borders('Windows made it empty, ntfs3 wrote it', M + '/f', want)

def s_leak1():
	"""One stream or file is written and removed. The kernel with marks shows what is allocated and freed."""
	for n in ('f6:s', 'g6'):
		for wait in (False, True):
			leak_vol(); sh('dmesg -C'); os.pwrite(fd := os.open(M + '/' + n, os.O_RDWR | os.O_CREAT), B[:110060], 0); os.close(fd); wait and os.sync(); os.unlink(M + '/' + n); um(); note('  %s%s: %s' % (n, ', sync before the unlink' if wait else '', d.st())); dmesg('MARK', 20)

def s_ctl():
	"""Controls for chkdsk: nothing written, written by ntfs-3g only, by ntfs3 only."""
	for n in range(4):
		fresh('128M')
		if n == 1:
			g3(); put(M + '/f', A[:100000]); g3um()
		if n > 1:
			mnt(); put(M + '/f', A[:100000]); os.sync()
			if n == 3:
				os.truncate(M + '/f', 0)
			um()
		sh('cp --sparse=always %s %s/img-ctl%d-%s.raw' % (IMG, OUT, n, kname))

def v_segs(v, name, stream=''):
	"""The base record of a file, and (svcn, evcn, record, bytes for the mapping pairs, runs, raw) of the segments of its data."""
	n, b = base_of(v, name); out = []; w = stream.encode('utf-16le')
	for r in range(24, sum(l for _, _, l in v.runs) * v.cs // v.rs):
		q = v.rec(r)
		if q[:4] == b'FILE' and q[0x16] & 1 and (r == n or struct.unpack_from('<Q', q, 0x20)[0] & 0xffffffffffff == n):
			for t in attrs(q):
				x = t['raw']; o = struct.unpack_from('<H', x, 10)[0]
				if t['type'] == 0x80 and t['nonres'] and x[o:o + 2 * x[9]] == w:
					out.append(struct.unpack_from('<QQ', x, 0x10) + (r, len(x) - struct.unpack_from('<H', x, 0x20)[0], list(d.runs(x)), x))
	return n, sorted(out, key=lambda t: t[:2])

def v_check(v):
	"""Clusters that are listed twice, that are listed but free in $Bitmap, that are marked but not listed."""
	own = []; bm = b''
	for r in range(sum(l for _, _, l in v.runs) * v.cs // v.rs):
		q = v.rec(r)
		if q[:4] == b'FILE' and q[0x16] & 1:
			for t in attrs(q):
				for _, lcn, ln in (d.runs(t['raw']) if t['nonres'] else ()):
					if lcn is not None:
						own.append((lcn, lcn + ln))
						if r == 6 and t['type'] == 0x80 and not t['raw'][9]:
							bm += v.read(lcn * v.cs, ln * v.cs)
	total = struct.unpack_from('<Q', v.read(0, 512), 0x28)[0] // (v.cs // v.bps); own.sort(); bits = int.from_bytes(bm, 'little') & (1 << total) - 1; twice = free = n = end = 0
	for a, b in own:
		b = min(b, total); twice += max(0, min(end, b) - a); a = max(a, end)
		if b > a:
			m = (bits >> a) & ((1 << b - a) - 1); free += b - a - m.bit_count(); n += m.bit_count(); end = b
	return 'listed twice %d, listed but free %d, marked but unused %d' % (twice, free, bits.bit_count() - n)

def g_opt(what):
	sh('ntfs-3g -o streams_interface=windows,%s %s %s' % (what, IMG, M))

def f_fill(name):
	"""Let a small stream or an extended attribute fill the record of the first segment of the file. What did it, or None."""
	sh('cp --sparse=always %s %s.t' % (IMG, IMG)); v = Vol(IMG); room = lambda r: v.rs - struct.unpack_from('<I', v.rec(r), 0x18)[0]; n = v_segs(v, name)[1][0][2]; free = room(n); v.f.close(); seen = {}; p = M + '/' + name
	v = Vol(IMG); one = len(v_segs(v, name)[1]) == 1; v.f.close()
	for how in ('a stream, by ntfs-3g', 'a stream, by ntfs3', 'an extended attribute, by ntfs3') if one else ():
		for size in range(free, 0, -4 if 'ext' in how else -8):
			if '3g' in how:
				g3(); r = err(lambda: put(p + ':z', A[:size])); g3um()
			else:
				mnt('ads'); r = err(lambda: put(p + ':z', A[:size]) if 'stream' in how else os.setxattr(p, 'user.z', A[:size])); os.sync(); um()
			v = Vol(IMG); b, s = v_segs(v, name); f = room(s[0][2]); v.f.close(); k = (how, r); seen[k] = min(seen.get(k, 9999), f)
			if r == 'ok' and f == 0:
				return '%s of %d bytes; base record %d; free %d, room for mapping pairs %d, segments %s' % (how, size, b, f, s[0][3], [t[:3] for t in s])
			sh('cp --sparse=always %s.t %s' % (IMG, IMG))
	# the first segment is not in the base record: several streams, until its record is full
	did = []
	def rooms():
		v = Vol(IMG); b, s = v_segs(v, name); r = [v.rs - struct.unpack_from('<I', v.rec(x), 0x18)[0] for x in (s[0][2], b)]; v.f.close(); return r, s
	for step in range(30):
		(f, g), s = rooms()
		if f == 0:
			return 'streams %s; free %d, room for mapping pairs %d, segments %s' % (did, f, s[0][3], [t[:3] for t in s])
		sh('cp --sparse=always %s %s.t' % (IMG, IMG))
		for how, size in [(h, z) for z in (f - 32, g - 64, g - 32, f // 2 // 8 * 8, 304, 104, 48, 8) if 0 < z < 800 for h in ('ntfs3', 'ntfs-3g')]:
			if how == 'ntfs3':
				mnt('ads'); r = err(lambda: put(p + ':z%d' % step, A[:size])); os.sync(); um()
			else:
				g3(); r = err(lambda: put(p + ':z%d' % step, A[:size])); g3um()
			(f2, g2), _ = rooms()
			if r == 'ok' and (f2 < f and (f2 == 0 or f2 >= 40) or f2 == f and g2 < g):
				did.append((how, size, f2, g2)); break
			sh('cp --sparse=always %s.t %s' % (IMG, IMG))
		else:
			break
	return 'no, least free bytes: %s, then %s' % (seen, did)

def f_only_free(want):
	"""Files of 16384 clusters take the whole volume, then those from <want> on, 7 of them, are removed. Returns where the free part begins."""
	k = 0; os.path.isdir(M + '/x') or os.mkdir(M + '/x')
	for size in (16384, 1024, 8):
		while True:
			fd = os.open(M + '/x/%d' % k, os.O_RDWR | os.O_CREAT); e = err(lambda: d.falloc(fd, 0, 0, size * 512)); os.close(fd); k += 1
			if e != 'ok':
				os.unlink(M + '/x/%d' % (k - 1)); break
	os.sync(); um(); v = Vol(IMG); at = {}
	for r in range(24, sum(l for _, _, l in v.runs) * v.cs // v.rs):
		q = v.rec(r)
		if q[:4] == b'FILE' and q[0x16] & 1:
			nm = [ntfspoke.fname(t)[0] for t in attrs(q) if t['type'] == 0x30]; x = [list(d.runs(t['raw'])) for t in attrs(q) if t['type'] == 0x80 and t['nonres']]
			if nm and nm[0].isdigit() and len(x) == 1 and len(x[0]) == 1 and x[0][0][2] == 16384:
				at[x[0][0][1]] = nm[0]
	v.f.close(); b = [a for a in sorted(at) if a >= want and all(a + i * 16384 in at for i in range(7))]
	if not b:
		raise SystemExit('no place at %d in %s' % (want, sorted(at)[-12:]))
	mnt(); [os.unlink(M + '/x/' + at[b[0] + i * 16384]) for i in range(7)]; os.sync(); return b[0]

def s_full():
	"""Collapse when the base record is full, and the first run that is left needs more room than there is. Clusters of 512 bytes, 6 GiB."""
	c = 512; u = 4096; G4 = 1 << 23
	for what in ('the LCN of the run that is left has a byte more', 'the whole first segment'):
		sh('rm -f %s; truncate -s 6G %s; mkntfs -F -Q -q -c 512 -L T %s' % (IMG, IMG, IMG)); mnt(); p = M + '/f'; want = bytearray(); whole = 'whole' in what
		with open(p, 'wb', 0) as f, open(M + '/g', 'wb', 0) as g:
			for i in range(400 if whole else 0):
				b = A[(i * u + 7) % (1 << 19):][:u]
				for h in (f, g):
					h.write(b); os.fsync(h.fileno())
				want += b
		at = f_only_free(G4 if whole else G4 - 32768); big = (A * 21)[:80000 * c]
		with open(p, 'ab', 0) as f:
			f.write(big); os.fsync(f.fileno())
		want += big; os.sync(); um(); v = Vol(IMG); s = v_segs(v, 'f')[1]; v.f.close(); r = [x for t in s for x in t[4]]; note('  %s: segments %s, last runs %s' % (what, [t[:4] for t in s], r[-2:]))
		def coll(a, n):
			fd = os.open(p, os.O_RDWR); e = err(lambda: d.falloc(fd, d.COLLAPSE, a * c, n * c)); os.close(fd); return e
		if whole:
			n = s[0][1] + 1; mnt(); note('    all but 8 clusters of the first segment: %s' % coll(0, n - 8)); del want[:(n - 8) * c]; os.sync(); um(); o = 400 * 8 - (n - 8)
		else:
			o = (G4 - at) // 8 * 8 + 16
		note('    base record filled up: %s' % f_fill('f')); v = Vol(IMG); note('    before: ' + v_check(v)); v.f.close()
		mnt(); e = coll(0, o)
		if e == 'ok':
			del want[:o * c]
		rd = lambda: err(lambda: 'right' if open(p, 'rb').read() == want else 'WRONG, %d bytes for %d' % (os.stat(p).st_size, len(want)))
		if e != 'ok':		# do the clusters that are free now go to another file?
			q = os.open(M + '/n', os.O_RDWR | os.O_CREAT); err(lambda: d.falloc(q, 0, 0, 20000 * c)); os.close(q)
		x = rd(); err(os.sync); um(); v = Vol(IMG); s = v_segs(v, 'f')[1]; k = v_check(v); v.f.close(); mnt('force'); y = rd(); um()
		note('    collapse of %d clusters: %s; read %s, after a new mount %s; segments %s, first runs %s; %s' % (o, e, x, y, [t[:4] for t in s], [q for t in s for q in t[4]][:3], k + ('' if e == 'ok' else ' (after fallocate() of 20000 clusters for another file)'))); dmesg(BADMSG, 6)
	sh('rm -f %s.t' % IMG)

def v_scan(what):
	"""Do the segments of all files follow each other, as attr_check_segments() wants it?"""
	v = Vol(IMG); base = {}; num = more = 0; bad = []
	for r in range(sum(l for _, _, l in v.runs) * v.cs // v.rs):
		q = v.rec(r)
		if q[:4] != b'FILE' or not q[0x16] & 1:
			continue
		b = struct.unpack_from('<Q', q, 0x20)[0] & 0xffffffffffff or r
		for t in attrs(q):
			if t['nonres'] and t['type'] == 0x80:
				x = t['raw']; o = struct.unpack_from('<H', x, 10)[0]; base.setdefault((b, bytes(x[o:o + 2 * x[9]])), []).append(x)
	most = 0; fl = {}
	for k, l in base.items():
		l.sort(key=lambda x: struct.unpack_from('<Q', x, 0x10)[0]); num += 1; more += len(l) > 1; most = max(most, len(l)); at = 0; z = struct.unpack_from('<Q', l[0], 0x28)[0] // v.cs
		if len(l) > 1:
			f = struct.unpack_from('<H', l[0], 12)[0]; fl[hex(f)] = fl.get(hex(f), 0) + 1
		for x in l:
			a, e, ro = struct.unpack_from('<QQH', x, 0x10); e = (e + 1) & (1 << 64) - 1
			if a != at or (z and (e == a or len(x) - ro < 8)) or ro & 7:
				bad.append((k, a, e, ro, len(x)))
			at = e
		if at != z:
			bad.append((k, 'ends at %d, allocated %d' % (at, z)))
	v.f.close(); note('  %s: %d non-resident $DATA, %d with several segments (flags %s, at most %d segments), not as expected: %s' % (what, num, more, fl, most, bad[:5]))

def f_ranges(what, name, unit):
	"""Collapse ranges in and around each segment, each time in a new copy of the volume."""
	sh('cp --sparse=always %s %s' % (IMG, T)); get = lambda: sh('cp --sparse=always %s %s' % (T, IMG)); v = Vol(IMG); s = v_segs(v, os.path.basename(name))[1]; v.f.close(); c = 4096; mnt('force'); all = err(lambda: open(M + '/' + name, 'rb').read()); um(); res = {}
	if not isinstance(all, bytes) or len(s) < 2:
		note('  %s: read %s, segments %s' % (what, all if isinstance(all, str) else 'ok', [t[:3] for t in s])); return
	for q in s[:-1]:
		for a, n in ((q[0], q[1] + 1 - q[0]), (q[1] + 1 - unit, 2 * unit), (q[0] + unit, unit)):
			a = a // unit * unit; n = max(unit, n // unit * unit)
			if (a + n) * c >= len(all):
				continue
			get(); mnt('force'); p = M + '/' + name; fd = os.open(p, os.O_RDWR); e = err(lambda: d.falloc(fd, d.COLLAPSE, a * c, n * c)); os.close(fd); w = all[:a * c] + all[(a + n) * c:] if e == 'ok' else all
			x = err(lambda: open(p, 'rb').read() == w); os.sync(); um(); mnt('force'); y = err(lambda: open(p, 'rb').read() == w); um(); v = Vol(IMG); k = v_check(v); v.f.close(); z = sh("dmesg | grep -oE 'ntfs3.*(attr|inode).*' | sort | uniq -c; dmesg -C", True).stdout; z and note('    collapse %d clusters at %d of %d: %s' % (n, a, q[0], z.strip())); t = (e, x, y, k); res[t] = res.get(t, 0) + 1
	note('  %s: %d segments; collapse, read, read after a new mount, clusters:' % (what, len(s)))
	for t, n in res.items():
		note('    %d times %s' % (n, t))
	dmesg(BADMSG, 6)

def s_layout():
	"""Files with several segments that ntfs-3g and Windows have written: does the check accept them?"""
	c = 4096
	for kind in ('fragmented', 'sparse', 'compressed'):
		fresh('64M' if kind == 'fragmented' else '128M'); g_opt('compression'); q = M + '/d'; os.mkdir(q)
		[open(q + '/' + x, 'wb').close() for x in 'fg']
		if kind == 'fragmented':		# leave only pieces of two clusters
			i = 0
			while err(lambda: put(q + '/k%d' % i, A[:2 * c])) == 'ok':
				i += 1
			[os.unlink(q + '/k%d' % j) for j in range(0, i, 2)]
		if kind == 'compressed':
			sh('setfattr -h -v 0x00080000 -n system.ntfs_attrib %s' % q)
		with open(q + '/f', 'wb', 0) as f, open(q + '/g', 'wb', 0) as g:
			for i in range(900):
				b = A[(i * c + 7) % (1 << 19):][:c]
				if kind == 'compressed':
					b = b''.join(b'%06d text %d ' % (i, k // 40) for k in range(6000))[:16 * c - 5000] + A[i * 5000 % (1 << 20):][:5000]
				for h in (f, g):
					kind == 'sparse' and h.seek(i * 3 * c); h.write(b)
				if kind == 'compressed' and i == 500:
					break
		g3um(); v_scan('ntfs-3g, ' + kind); f_ranges('ntfs-3g, ' + kind, 'd/f', 16 if kind != 'fragmented' else 1)
	for f in sorted(glob.glob(OUT + '/win-*.raw')):
		n = os.path.basename(f)[4:-4]; sh('cp --sparse=always %s %s; truncate -s +4096 %s' % (f, IMG, IMG)); v_scan('Windows, ' + n)
		if n == 'segments':
			for k, u in (('pieces', 1), ('holes', 16), ('comp', 16)):
				sh('cp --sparse=always %s %s; truncate -s +4096 %s' % (f, IMG, IMG)); f_ranges('Windows, ' + k, k, u)

if __name__ == '__main__':
	for k, v in list(vars(d).items()) + list(vars(rework).items()) + list(globals().items()):
		if k.startswith('s_'):
			setattr(ads, k, v)
	ads.main()
