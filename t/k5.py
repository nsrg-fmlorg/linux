#!/usr/bin/env python3
# Names, permissions and handles of streams, second part.
#   k5.py <out> <kernel name> <section>...
import ctypes, fcntl, os, random, struct, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ads, rework, k4
from rework import *
from k4 import handle, ino, jhash, pst, rd
d = rework.d
U32 = 0xffffffff; IMM, APP, NOD = 0x10, 0x20, 0x40; CAP = struct.pack('<5I', 0x02000001, 1 << 13, 0, 0, 0)
acl = lambda *e: struct.pack('<I', 2) + b''.join(struct.pack('<HHI', *q) for q in e)

def flags(p, v=None):
	fd = os.open(p, os.O_RDONLY | os.O_NONBLOCK)
	try:
		if v is None:
			return struct.unpack('<l', fcntl.ioctl(fd, 0x80086601, bytes(8))[:4])[0] & 0xffffffff
		fcntl.ioctl(fd, 0x40086602, struct.pack('<Q', v))
	finally:
		os.close(fd)

def ms(f):
	t = time.time(); r = err(f); return '%s %.1f ms' % (r, (time.time() - t) * 1e3)

def s_bind():
	"""Something is mounted on f:s.  What takes it off?"""
	f, g, h = (M + '/' + q for q in 'fgh'); fs, gs = f + ':s', g + ':s'
	acts = (('ln f g, rm g', lambda: (os.link(f, g), rd(gs), os.unlink(g)), 1), ('ln f g, mv g h', lambda: (os.link(f, g), rd(gs), os.rename(g, h)), 1), ('ln f g, mv x g', lambda: (os.link(f, g), rd(gs), os.rename(M + '/x', g)), 1),
	        ('rm f', lambda: os.unlink(f), 0), ('mv f h', lambda: os.rename(f, h), 0), ('mv x f', lambda: os.rename(M + '/x', f), 0), ('ln f g, rm f', lambda: (os.link(f, g), os.unlink(f)), 0), ('ln f g, rm g:s', lambda: (os.link(f, g), os.unlink(gs)), 0),
	        ('touch y, rm y', lambda: (put(M + '/y', b''), os.unlink(M + '/y')), 1), ('ln f fs, rm fs', lambda: (os.link(f, M + '/fs'), rd(M + '/fs:s'), os.unlink(M + '/fs')), 1), ('ln f F, rm F', lambda: (os.link(f, M + '/F'), os.unlink(M + '/F')), 1))
	open(W + '/over', 'w').write('over')
	for opt in ('', 'nocase'):
		for what, act, keep_ in acts:
			fresh('64M'); mnt(opt); put(f, b'base'); put(fs, b'stream'); put(M + '/x', b'x'); put(M + '/x:s', b's of x'); sh('mount --bind %s/over %s' % (W, fs)); r = err(act); r = r if isinstance(r, str) else 'ok'
			n = open('/proc/self/mountinfo').read().count('/f:s'); ok = bool(n) == bool(keep_) or r != 'ok'
			note('  %s%s, %s: %s; the mount is %s; f:s reads %s, g:s %s' % ('' if ok else 'BAD ', opt or 'case', what, r, 'there' if n else 'gone', rd(fs), rd(gs))); sh('umount ' + fs, True); sh('umount -R ' + M, True); note('    ' + d.st())
	dmesg(BADMSG, 6)

def s_gone():
	"""A stream that is open is removed and created again, and removed by its other names."""
	f, g, h = M + '/f', M + '/g', M + '/d/h'
	for size in (5, 100000):
		for ln in (0, 1):
			fresh('64M'); mnt(); os.mkdir(M + '/d'); put(f, b'base'); put(f + ':s', A[:size]); os.link(f, g); os.link(f, h); fd = os.open(f + ':s', os.O_RDWR); hs = os.open(h + ':s', os.O_PATH); rd2 = lambda p: err(lambda: 'new' if open(p, 'rb').read() == b'new' else 'old' if open(p, 'rb').read() == A[:size] else 'other')
			gs = os.open(g + ':s', os.O_PATH) if ln else -1; l = ['rm f:s %s' % err(lambda: os.unlink(f + ':s')), 'links %d' % os.fstat(fd).st_nlink, 'then f:s %s, g:s %s, d/h:s %s' % tuple(rd2(p + ':s') for p in (f, g, h)), 'rm g:s %s, rm d/h:s %s' % tuple(err(lambda: os.unlink(p + ':s')) for p in (g, h)), 'links %d' % os.fstat(fd).st_nlink]
			l.append('create g:s %s' % err(lambda: put(g + ':s', b'new'))); l.append('write to the old one %s' % err(lambda: os.pwrite(fd, B[:size], 0) and None)); l.append('truncate %s' % err(lambda: os.ftruncate(fd, 200000))); l.append('fsync %s' % err(lambda: os.fsync(fd)))
			x = tuple(rd2(p + ':s') for p in (f, g, h)); l.append('now f:s %s, g:s %s, d/h:s %s' % x); os.close(fd); os.close(hs); ln and os.close(gs); os.sync(); y = tuple(rd2(p + ':s') for p in (f, g, h)); um(); mnt(); z = tuple(rd2(p + ':s') for p in (f, g, h)); um()
			note('  %s%d bytes%s: %s; after close %s; after a new mount %s; %s' % ('' if x == y == z == ('new',) * 3 else 'BAD ', size, ', g:s open too' if ln else '', '; '.join(l), y, z, d.st())); dmesg(BADMSG, 6)

def s_live():
	"""One removes and creates f:s all the time, the others look at it in another directory and remove it there."""
	fresh('64M'); mnt(); os.mkdir(M + '/d'); f, h = M + '/f', M + '/d/h'; put(f, b'base'); os.link(f, h); put(f + ':s', b'0'); stop = time.time() + 40; pids = []
	for k in range(3):
		pid = os.fork()
		if not pid:
			while time.time() < stop:
				err(lambda: open(h + ':s').read() and None) if k else err(lambda: os.unlink(h + ':s'))
				if not k:
					time.sleep(.002)
			os._exit(0)
		pids.append(pid)
	n = bad = 0; worst = 0; hold = []; neg = 0
	while time.time() < stop:
		n += 1; w = b'%d' % n
		try:
			fd = os.open(f + ':s', os.O_RDWR | os.O_CREAT, 0o666); hold.append(fd); os.ftruncate(fd, 0); os.pwrite(fd, w, 0); neg += os.fstat(fd).st_nlink > 1
		except OSError:
			pass
		while len(hold) > 8:
			os.close(hold.pop(0))
		t = time.time(); err(lambda: os.unlink(f + ':s')); worst = max(worst, time.time() - t); s = rd(f + ':s'); s = s if s == 'No such file or directory' else 'there'; bad += s == 'there'
	[os.waitpid(p, 0) for p in pids]; [os.close(q) for q in hold]
	note('  %s%d rounds, f:s is still there after it was removed in %d, link count above 1 in %d; the longest rm %.1f ms' % ('BAD ' if bad or neg else '', n, bad, neg, worst * 1e3)); os.sync(); um(); note('  ' + d.st()); dmesg(BADMSG, 8)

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
		um(); note('  %s: %s; %s; %s' % (how, r, rindex.check(IMG), d.st())); dmesg(BADMSG, 6)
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
	note('  rounds that end with a wrong $R: %d of 40; %s; %s' % (bad, x, d.st())); dmesg(BADMSG, 10)

def s_twin():
	"""Two processes open the same stream by two names at the same moment."""
	import mmap
	fresh('128M'); mnt(); os.mkdir(M + '/d'); N = 2000; m = mmap.mmap(-1, 4096); name = lambda i: '/%d:s%d' % (i % 200, i // 200)
	for i in range(200):
		put(M + '/%d' % i, b'base'); os.link(M + '/%d' % i, M + '/d/%d' % i)
	def meet(i, k):
		m[k] = i & 255
		while (m[1 - k] - i) & 255 > 1:
			pass
	def side(i, p, k, w):
		meet(3 * i + 1, k); fd = err(lambda: os.open(p, os.O_RDWR | os.O_CREAT, 0o666)); meet(3 * i + 2, k); ok = isinstance(fd, int)
		if ok and not k:
			err(lambda: os.pwrite(fd, w, 0))
		meet(3 * i + 3, k); v = os.pread(fd, 9, 0) if ok else fd
		if ok:
			os.close(fd)
		return v
	for what in ('new streams', 'streams that are there'):
		m[0] = m[1] = 0; pid = os.fork()
		if not pid:
			for i in range(N):
				side(i, M + '/d' + name(i), 1, b'')
			os._exit(0)
		res = {}
		for i in range(N):
			w = b'%s%06d' % (what[:1].encode(), i); v = side(i, M + name(i), 0, w); x = rd(M + '/d' + name(i)); k = 'the write is seen by the other name' if v == w and x == w.decode() else 'BAD, the write is seen by its own name %s, by the other %s' % (v == w, x == w.decode()); res[k] = res.get(k, 0) + 1
		os.waitpid(pid, 0); os.sync(); um(); mnt(); lost = sum(rd(M + name(i)) != '%s%06d' % (what[:1], i) for i in range(N)); um(); note('  %s: %s; after a new mount %d of %d without the write; %s' % (what, res, lost, N, d.st())); dmesg(BADMSG, 6); mnt()
	um()

def rights():
	"""A program that prints the ids and the capabilities it has got."""
	open(W + '/w.c', 'w').write('#include <stdio.h>\n#include <string.h>\n#include <unistd.h>\nint main(void)\n{\n\tchar b[200]; FILE *f = fopen("/proc/self/status", "r");\n\tprintf("euid %d egid %d", (int)geteuid(), (int)getegid());\n'
		'\twhile (fgets(b, 200, f)) if (!strncmp(b, "CapEff", 6)) printf(" %.24s", b);\n\treturn 0;\n}\n')
	sh('gcc -static -O2 -o %s/w %s/w.c || tcc -o %s/w %s/w.c' % ((W,) * 4)); return open(W + '/w', 'rb').read()

def run(p):
	"""What a program gets when uid 1001 executes it."""
	try:
		r = subprocess.run([p], user=1001, group=1001, extra_groups=[], capture_output=True, text=True, stdin=subprocess.DEVNULL, cwd='/')
	except OSError as e:
		return 'exec: ' + e.strerror
	return ' '.join(r.stdout.split()) if not r.returncode else 'exit %d %s' % (r.returncode, r.stderr[-80:])

def s_suid():
	"""setuid, setgid and the capabilities of a file, and its streams."""
	prog = rights(); f, g = M + '/f', M + '/f:s'; caps = lambda p: err(lambda: os.getxattr(p, 'security.capability').hex()); lst = lambda p: err(lambda: os.listxattr(p))
	kinds = (('nothing', 0o777, 0), ('setuid root', 0o4777, 0), ('setgid root', 0o2777, 0), ('cap_net_raw', 0o777, 1)); os.umask(0); os.chmod(W, 0o755); t = W + '/plain'
	for what, mode, cap in kinds:	# is the test itself right?  No ntfs3 here.
		put(t, prog); os.chown(t, 0, 0); os.chmod(t, mode); cap and os.setxattr(t, 'security.capability', CAP); r = run(t); os.unlink(t)
		want = 'euid %d egid %d CapEff: %016x' % (0 if mode & 0o4000 else 1001, 0 if mode & 0o2000 else 1001, (1 << 41) - 1 if mode & 0o4000 else 1 << 13 if cap else 0); note('  control on tmpfs, %s: %s%s' % (what, r, '' if r == want else ' BAD, want ' + want))
	def new(mode=0o4777, cap=False):	# the stream comes from ntfs-3g: master loses new ones
		fresh('64M'); g3(); put(f, prog); put(g, prog); g3um(); mnt(); os.umask(0); os.chmod(M, 0o777); os.chown(f, 0, 0); os.chmod(f, mode); cap and os.setxattr(f, 'security.capability', CAP)
	for what, mode, cap in kinds:
		for again_ in (0, 1):
			new(mode, cap)
			if again_:
				os.sync(); um(); mnt()
			x, y = run(f), run(g); n = 'euid 1001 egid 1001 CapEff: %016x' % 0
			note('  %s%s: f %s, f:s %s; list of f:s %s; capability of f %s, of f:s %s' % (what, ', new mount' if again_ else '', pst(f), pst(g), lst(g), caps(f), caps(g)))
			note('    run by uid 1001: f %s; f:s %s%s' % (x, y, '' if y == n else ' BAD, the stream gets the rights of the file'))
			for w, op in (('write to f:s', lambda: os.close(os.open(g, os.O_WRONLY)) or os.pwrite(os.open(g, os.O_WRONLY), b'x', 0) and None), ('truncate f:s', lambda: os.truncate(g, 5)), ('open f:s O_TRUNC', opn(g, os.O_WRONLY | os.O_TRUNC))):
				r = user(op, 1001); note('    %s by uid 1001: %s; f %s, f:s %s; capability of f %s' % (w, r, pst(f), pst(g), caps(f)))
			for w, op in (('chown f:s', lambda: os.chown(g, 5, 5)), ('chmod f:s', lambda: os.chmod(g, 0o600)), ('remove the capability of f:s', lambda: os.removexattr(g, 'security.capability')), ('set the capability of f:s', lambda: os.setxattr(g, 'security.capability', CAP))):
				r = err(op); note('    %s: %s; f %s, f:s %s; capability of f %s' % (w, r, pst(f), pst(g), caps(f)))
			r = user(lambda: os.pwrite(os.open(f, os.O_WRONLY), b'x', 0) and None, 1001); note('    write to f by uid 1001: %s; f %s, f:s %s; capability of f %s' % (r, pst(f), pst(g), caps(f))); os.sync(); a = pst(f), caps(f); um(); mnt(); note('    after a new mount f %s, capability %s%s' % (pst(f), caps(f), '' if a == (pst(f), caps(f)) else ' BAD, was %s' % (a,))); um(); note('    ' + d.st()); dmesg(BADMSG, 6)

def s_immu():
	"""chattr +i and -i of the file, while the VFS changes the flags of the inode of the stream."""
	for what, op in (('chmod', lambda g, i: os.chmod(g, 0o6777)), ('setxattr security.x', lambda g, i: os.setxattr(g, 'security.x', b'%d' % i))):
		for bit, name in ((IMM, '+i'), (APP, '+a')):
			fresh('64M'); mnt(); f, g = M + '/f', M + '/f:s'; put(f, b'base'); put(g, b's'); hold = os.open(g, os.O_RDWR); stop = time.time() + 15; pids = []
			for _ in range(2):
				pid = os.fork()
				if not pid:
					i = 0
					while time.time() < stop:
						i += 1; err(lambda: op(g, i))
					os._exit(0)
				pids.append(pid)
			n = lost = left = 0
			while time.time() < stop:
				n += 1; flags(f, bit); time.sleep(.0002); lost += not flags(g) & bit; flags(f, 0); time.sleep(.0002); left += bool(flags(g) & bit)
			[os.waitpid(p, 0) for p in pids]; note('  %s%s of f, %s of f:s: %d rounds, f:s without the flag %d, still with it %d' % ('BAD ' if lost or left else '', name, what, n, lost, left)); os.close(hold); os.sync(); um(); dmesg(BADMSG, 6)

def s_rfail():
	"""A rename that fails: the times and links of the target, and writes to it meanwhile."""
	fresh('64M'); g3(); put(M + '/x', b'the x'); put(M + '/aux', b'the aux'); g3um(); mnt('windows_names'); x, a = M + '/x', M + '/aux'
	os.link(a, M + '/more'); [os.utime(p, (1e9, 1e9)) for p in (x, a, M)]; time.sleep(.1); q = lambda p: (os.stat(p).st_mtime_ns, os.stat(p).st_ctime_ns, os.stat(p).st_nlink); s = {p: q(p) for p in (x, a, M)}
	r = err(lambda: os.rename(x, a)); note('  mv x aux: %s; changed: %s' % (r, {p[len(M):] or '/': [n for n, i, j in zip(('mtime', 'ctime', 'links'), s[p], q(p)) if i != j] for p in s}))
	fd = os.open(a, os.O_RDWR); stop = time.time() + 20; res = {'n': 0, 'nl': 0}; os.unlink(M + '/more')
	def look():
		while time.time() < stop:
			res['nl'] += os.fstat(fd).st_nlink != 1
	th = threading.Thread(target=look); th.start(); w = 0; pid = os.fork()
	if not pid:
		while time.time() < stop:
			err(lambda: os.rename(x, a))
		os._exit(0)
	while time.time() < stop:
		w += 1; os.pwrite(fd, b'%-4000d' % w, 0); os.fsync(fd)
	th.join(); os.waitpid(pid, 0); os.close(fd); os.sync(); um(); mnt(); v = rd(a); note('  %swhile it fails all the time: %d writes to aux with fsync; link count not 1 seen %d times; after a new mount aux has the last write: %s' % ('BAD ' if res['nl'] or v.strip() != str(w) else '', w, res['nl'], v.strip() == str(w))); um(); note('  ' + d.st()); dmesg(BADMSG, 6)

def s_rfail2():
	"""Every allocation of a rename over an open file with streams fails in turn."""
	fresh('64M'); mnt(); os.mkdir(M + '/s'); put(M + '/x', b'x'); put(M + '/x:s', b's of x'); put(M + '/s/y', A[:50000]); put(M + '/s/y:s', b's of y'); os.sync(); um(); keep(); failinit(); res = {}
	for n in range(1, 80):
		again(); x, y = M + '/x', M + '/s/y'; rd(x + ':s'); rd(y + ':s'); fd = os.open(y, os.O_RDWR); st = os.fstat(fd); r, e, more = nth(n, 'rename', x.encode(), y.encode()); z = os.fstat(fd); ch = [k for k, i, j in (('links', st.st_nlink, z.st_nlink), ('ctime', st.st_ctime_ns, z.st_ctime_ns)) if i != j]
		s1 = rd(y + ':s'), rd(x + ':s'); os.close(fd); os.sync(); um(); mnt(); c = 'old' if err(lambda: open(y, 'rb').read()) == A[:50000] else 'x' if err(lambda: open(y, 'rb').read()) == b'x' else 'other'; s2 = rd(y + ':s'), rd(x + ':s'); um(); good = (c == 'old' if e != 'ok' else c == 'x') and s1 == s2
		res.setdefault('%s%s: changed %s; y has the %s data; y:s and x:s %s, after a new mount %s; %s' % ('' if good else 'BAD ', e, ch, c, s1, s2, d.st()), []).append(n); dmesg('KASAN|BUG|WARNING|ntfs3.*bad', 4)
		if not more:
			break
	for k, v in res.items():
		note('  %s: allocations %s' % (k, v))

def s_attr():
	"""The flags and the system attributes of a file, through its stream."""
	fresh('64M'); mnt(); f, g = M + '/f', M + '/f:s'; put(f, A[:100000]); put(g, B[:100000]); at = lambda p: err(lambda: '%#x' % struct.unpack('<I', os.getxattr(p, 'system.ntfs_attrib'))[0])
	for q, v in (('+d', NOD), ('+i', IMM), ('+a', APP), ('none', 0)):
		r = err(lambda: flags(f, v)); note('  chattr %s f: %s; f %#x, f:s %#x' % (q, r, flags(f), flags(g)))
	note('  chattr +d f:s: %s; f %#x, f:s %#x' % (err(lambda: flags(g, NOD)), flags(f), flags(g))); note('  attributes of f %s, of f:s %s' % (at(f), at(g)))
	for x in (0x820, 0x220, 0x21, 0x20):
		r = err(lambda: os.setxattr(g, 'system.ntfs_attrib', struct.pack('<I', x))); note('  ntfs_attrib of f:s to %#x: %s; f %s, f:s %s; f is %s, f:s is %s' % (x, r, at(f), at(g), 'right' if open(f, 'rb').read() == A[:100000] else 'WRONG', 'right' if open(g, 'rb').read() == B[:100000] else 'WRONG'))
	note('  dos_attrib of f:s to 1: %s; f %s %s, f:s %s' % (err(lambda: os.setxattr(g, 'system.dos_attrib', b'\1')), at(f), pst(f), pst(g))); note('  dos_attrib of f to 1: %s; f %s, f:s %s' % (err(lambda: os.setxattr(f, 'system.dos_attrib', b'\1')), pst(f), pst(g)))
	os.sync(); um(); mnt(); note('  after a new mount f %s, f:s %s; f is %s, f:s is %s' % (at(f), at(g), 'right' if open(f, 'rb').read() == A[:100000] else 'WRONG', 'right' if open(g, 'rb').read() == B[:100000] else 'WRONG')); um(); note('  ' + d.st()); dmesg(BADMSG, 6)

def s_sd():
	"""The security descriptor of a file, through its stream."""
	fresh('64M'); mnt(); f, g = M + '/f', M + '/f:s'; put(f, b'f'); put(g, b's'); os.sync(); s = err(lambda: os.getxattr(f, 'system.ntfs_security')); note('  of f: %s' % (len(s) if isinstance(s, bytes) else s))
	pid = os.fork()
	if not pid:
		note('  set for f:s: %s' % err(lambda: os.setxattr(g, 'system.ntfs_security', s))); os._exit(0)
	note('  the process ended with %d' % os.waitpid(pid, 0)[1]); dmesg(BADMSG, 8)

def s_ovlh():
	"""overlayfs with index and nfs_export over two streams whose names have the same 31 bit hash."""
	fresh('64M'); mnt(); os.chmod(M, 0o755); f = M + '/f'; put(f, b'base'); h = handle(f); gen = struct.unpack('<I', bytes.fromhex(h.split()[-1])[4:8])[0]; seen = {}; pairs = []
	for i in range(400000):
		n = '%06x' % i; x = jhash(n.encode('utf-16le'), gen) | 1 << 31
		if x in seen:
			pairs.append((seen[x], n))
		seen[x] = n
	pairs = pairs[:5]
	for a, b in pairs:
		put(f + ':' + a, b'first'); put(f + ':' + b, b'second')
	note('  %s; %s' % (handle(f + ':' + pairs[0][0]), handle(f + ':' + pairs[0][1]))); os.sync(); um(); mnt('ro'); X = '/dev/shm/ovl'; O = X + '/m'; bad = 0
	sh('rm -rf %s; mkdir -p %s/u %s/w %s' % (X, X, X, O)); r = sh('mount -t overlay -o lowerdir=%s,upperdir=%s/u,workdir=%s/w,index=on,nfs_export=on ovl %s' % (M, X, X, O), True); note('  overlay: rc %d %s; %s' % (r.returncode, r.stderr.strip()[-90:], sh("grep ' %s ' /proc/mounts" % O, True).stdout.split()[3:4]))
	for a, b in pairs:
		p, q = O + '/f:' + a, O + '/f:' + b; i = err(lambda: ino(p)), err(lambda: ino(q)); x = rd(p), rd(q); r = err(lambda: open(p, 'ab').write(b'+') and None); fd = os.open(p, os.O_RDONLY); y = rd(p), rd(q); r2 = err(lambda: open(q, 'ab').write(b'-') and None); z = rd(p), rd(q); os.close(fd); k = x == ('first', 'second') and y == ('first+', 'second') and z == ('first+', 'second-'); bad += not k
		note('  %s%s, %s: inodes %s; read %s; append + to the first %s: %s; append - to the second %s: %s' % ('' if k else 'BAD ', a, b, i, x, r, y, r2, z))
	sh('echo 2 > /proc/sys/vm/drop_caches; umount %s' % O); sh('mount -t overlay -o lowerdir=%s,upperdir=%s/u,workdir=%s/w,index=on,nfs_export=on ovl %s' % (M, X, X, O), True); note('  mounted again: %s' % [(rd(O + '/f:' + a), rd(O + '/f:' + b)) for a, b in pairs]); sh('umount %s; rm -rf %s' % (O, X), True); um(); note('  ' + d.st()); dmesg('overlayfs|' + BADMSG, 8)

def s_probe():
	"""The time of a stat of a name that is not there."""
	fresh('64M'); mnt(); os.mkdir(M + '/d'); [put(M + '/d/%d' % i, b'') for i in range(3000)]; f = M + '/d/f'; put(f, b'base'); g = M + '/d/g'; put(g, b'base'); [put(g + ':%d' % i, b's') for i in range(6)]; os.sync(); N = 5000
	for what, p in (('f:none', f + ':none'), ('g:none, g has 6 streams', g + ':none'), ('none', M + '/d/none'), ('none:none', M + '/d/none:none'), ('f', f)):
		def go():
			t = time.time()
			for _ in range(N):
				try:
					os.stat(p)
				except OSError:
					pass
			return (time.time() - t) / N * 1e6
		note('  stat %s: %.1f us, %.1f us' % (what, go(), go()))
	um(); dmesg(BADMSG, 4)

def s_open():
	"""The time of an open and of a permission check of a stream and of a small write."""
	fresh('64M'); mnt(); f, g = M + '/f', M + '/f:s'; put(f, b'base'); put(g, b's'); os.chmod(f, 0o666); os.setxattr(f, 'system.posix_acl_access', acl((1, 6, U32), (2, 6, 1000), (4, 6, U32), (16, 6, U32), (32, 6, U32))); N = 20000
	def t(op):
		s = time.time(); [op() for _ in range(N)]; return (time.time() - s) / N * 1e6
	def all_():
		o = []
		for p in (f, g):
			fd = os.open(p, os.O_RDWR); o.append('%s: open %.1f, access %.1f, write %.1f us' % (p[len(M):], t(lambda: os.close(os.open(p, os.O_RDONLY))), t(lambda: os.access(p, os.R_OK)), t(lambda: os.pwrite(fd, b'x', 0)))); os.close(fd)
		return '; '.join(o)
	for _ in range(2):
		note('  uid 1001: ' + user(all_, 1001)); note('  uid 0: ' + all_())
	um(); dmesg(BADMSG, 4)

def s_alias():
	"""rm and mv of a file with many open names of its streams."""
	import resource; resource.setrlimit(resource.RLIMIT_NOFILE, (200000, 200000)); open('/proc/sys/fs/nr_open', 'r')
	for opt, L, S, V in (('', 1000, 1, 1), ('', 300, 6, 1), ('nocase', 1, 1, 60000)):
		for hold in (0, 1):
			fresh('256M'); mnt(opt); f = M + '/l0'; put(f, b'base'); [put(f + ':%s%d' % ('abcdefghijklmnop' if V > 1 else 's', i), b's') for i in range(S)]; r = [err(lambda: os.link(f, M + '/l%d' % i)) for i in range(1, L)]; h = []; e = 0
			case = lambda k: ''.join(c.upper() if k >> i & 1 else c for i, c in enumerate('abcdefghijklmnop'))
			for i in range(L):
				for s in range(S):
					for v in range(V):
						try:
							fd = os.open(M + '/l%d:%s%d' % (i, case(v) if V > 1 else 's', s), os.O_PATH); h.append(fd) if hold else os.close(fd)
						except OSError:
							e += 1
			note('  %s, %d links with %d streams, %d spellings%s (%d errors, links %s): mv l0 z: %s; rm z: %s%s' % (opt or 'case', L, S, V, ', all open' if hold else '', e, sorted(set(r)), ms(lambda: os.rename(f, M + '/z')), ms(lambda: os.unlink(M + '/z')), '; rm l1:s0: %s' % ms(lambda: os.unlink(M + '/l1:s0')) if L > 1 else '')); [os.close(q) for q in h]; os.sync(); um(); note('    ' + d.st()); dmesg('soft|stall|' + BADMSG, 6)

def s_aclsh():
	"""The ACL after a shutdown of the volume, and large ACLs."""
	X = 'system.posix_acl_access'; f, g = M + '/f', M + '/f:s'; fresh('64M'); mnt(); os.chmod(M, 0o755)
	for n in (3, 505, 515, 1000, 8000, 8180):
		put(f, b'base'); put(g, b's'); r = err(lambda: os.setxattr(f, X, acl((1, 6, U32), *((2, 4, 1000 + i) for i in range(n)), (4, 0, U32), (16, 4, U32), (32, 0, U32)))); os.sync(); um(); mnt(); acc = lambda p: user(lambda: open(p).read(), 1000 + n - 1)
		note('  %d users: set %s; the last one reads f %s, f:s %s; uid 900 %s' % (n, r, acc(f), acc(g), user(lambda: open(f).read(), 900))); err(lambda: os.unlink(f))
	put(f, b'base'); os.setxattr(f, X, acl((1, 6, U32), (2, 4, 1000), (4, 0, U32), (16, 4, U32), (32, 0, U32))); os.sync(); um(); mnt(); os.stat(f); fd = os.open(M, os.O_RDONLY); r = err(lambda: fcntl.ioctl(fd, 0x8004587d, struct.pack('<I', 2)) and None); os.close(fd)
	note('  shutdown: %s; then access of uid 1000: %s; get the ACL: %s' % (r, user(lambda: open(f).read(), 1000), err(lambda: len(os.getxattr(f, X))))); sh('umount ' + M, True); dmesg(BADMSG, 6)

def s_biga():
	"""An ACL of more than PATH_MAX bytes after a new mount."""
	p = M + '/big'
	for n in (400, 520, 3000):
		fresh('64M'); mnt(); os.chmod(M, 0o755); put(p, b'x'); open(W + '/acl', 'w').write('user::rw-\ngroup::---\nmask::rw-\nother::r--\n' + ''.join('user:%d:rw-\n' % (1000 if not i else 5000 + i) for i in range(n)))
		r = sh('setfacl -M %s/acl %s' % (W, p), True); os.sync(); um(); mnt(); o = [user(opn(p, os.O_RDONLY), u) for u in (1000, 7000)]; root = rd(p); um(); mnt(); a = sh('getfacl -cpn ' + p, True); um()
		note('  %d users: setfacl rc %d; new mount: open by a user with an entry %s, by another %s, root reads %s; getfacl rc %d, %d entries %s; %s' % (n, r.returncode, *o, root, a.returncode, len(a.stdout.split()), a.stderr.strip()[-60:], d.st())); dmesg(BADMSG, 4)

if __name__ == '__main__':
	for k, v in list(vars(d).items()) + list(vars(rework).items()) + list(vars(k4).items()) + list(globals().items()):
		if k.startswith('s_'):
			setattr(ads, k, v)
	ads.main()
