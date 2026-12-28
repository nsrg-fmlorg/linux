#!/usr/bin/env python3
# Each patch of the series on its own, and random operations on files with
# hard links and streams against a model.
#   k6.py <out> <kernel name> <section>...
# p1 to p13: what patch N is for.  It has to fail on a kernel without the patch.
import copy, ctypes, os, random, struct, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ads, k5
from k5 import *
from k4 import who

NONE = 'No such file or directory'
libc = d.libc; ACL = 'system.posix_acl_access'

def chk(name, ok, detail=''):
	note('  %s %s: %s' % ('PASS' if ok else 'FAIL', name, detail))

def names_in(p=''):
	return sorted(q for q in os.listdir(M + '/' + p) if q[0] != '$')

def remount(opt=''):
	os.sync(); um(); mnt(opt)

def wrap(name, fn):
	"""An older section: no line with BAD and no crash."""
	f = '%s/%s-%s.txt' % (ads.out, cur, kname); a = os.path.getsize(f); fn(); t = open(f).read()[a:]; b = [l for l in t.splitlines() if 'BAD' in l or 'KASAN' in l or 'BUG:' in l]
	chk(name, not b, b[0].strip()[:200] if b else 'nothing BAD')

def dec(h):
	"""open_by_handle_at() of what handle() has printed."""
	t, x = h.split()[1:]; b = bytes.fromhex(x); q = ctypes.create_string_buffer(struct.pack('<Ii', len(b), int(t)) + b); md = os.open(M, os.O_RDONLY); r = libc.open_by_handle_at(md, q, os.O_RDONLY); e = os.strerror(ctypes.get_errno()); os.close(md)
	if r < 0:
		return e
	v = os.read(r, 99).decode(); os.close(r); return v

def s_p1():
	x, f = M + '/x', M + '/f'
	for what, act in (('mv x f:s', os.rename), ('ln x f:s', os.link)):
		fresh('64M'); mnt(); put(x, b'the x'); r = err(lambda: act(x, f + ':s')); n = names_in(); remount(); chk(what + ' without f', r == 'Invalid argument' and n == names_in() == ['x'], '%s, names %s' % (r, n)); um()
		fresh('64M'); g3(); put(x, b'the x'); put(f, b'the f'); put(f + ':t', b't of f'); g3um(); mnt(); r = err(lambda: act(x, f + ':s')); v = rd(f), rd(f + ':t'), rd(x); remount(); w = rd(f), rd(f + ':t'), rd(x); um(); chk(what + ' with f', r != 'ok' and v == w == ('the f', 't of f', 'the x'), '%s; %s; new mount %s' % (r, v, w))
	dmesg(BADMSG, 4)

def s_p2():
	"""No free cluster when a longer entry has to take the place of one in the root."""
	long_ = 'L' * 230; fresh('64M'); mnt(); os.mkdir(M + '/d'); names = ['k%05d%s' % (i, '' if i % 2 else long_) for i in range(400)]; [open(M + '/d/' + n, 'w').close() for n in names]; os.sync(); um()
	v = Vol(IMG); r, b = v.find('d'); r = struct.unpack_from('<Q', b, 0x20)[0] & 0xffffffffffff or r; v.f.close(); root = [n for n in rindex.root_names(IMG, r) if len(n) < 20]; f = root[0]; keep()
	for full in (0, 1):
		again()
		if full:
			fd = os.open(M + '/fill', os.O_WRONLY | os.O_CREAT); err(lambda: [os.write(fd, bytes(4096)) for _ in range(1 << 20)]); os.close(fd); os.sync()
		r = err(lambda: os.unlink(M + '/d/' + f)); look_ = lambda: sum(isinstance(err(lambda: os.stat(M + '/d/' + q)), str) for q in names if q != f); a = look_(), os.path.exists(M + '/d/' + f); remount(); b = look_(), os.path.exists(M + '/d/' + f); um()
		chk('no free cluster' if full else 'control: with free clusters', a == b == (0, r != 'ok') and (r == 'ok') == (not full), 'rm %s: %s; other names not found %d, new mount %d; %s' % (f, r, a[0], b[0], d.st()))
	dmesg(BADMSG, 4)

def s_p3():
	fresh('64M'); mnt(); os.mkdir(M + '/dir'); put(M + '/dir/in', b'in'); r = err(lambda: os.stat(M + '/dir:x') and None), err(opn(M + '/dir:x', os.O_RDONLY)); a = err(lambda: os.stat(M + '/dir') and None), rd(M + '/dir/in'), sh('cd %s/dir && /bin/pwd' % M, True).stdout.strip()[-4:]; remount(); b = names_in(), rd(M + '/dir/in'); um()
	chk('stat and open of dir:x', 'ok' not in r and a == ('ok', 'in', '/dir') and b == (['dir'], 'in'), '%s; dir after it %s; new mount %s' % (r, a, b)); dmesg(BADMSG, 4)

def s_p4():
	"""rename() fails after the target has gone: a name that windows_names refuses."""
	x, a, m = M + '/x', M + '/aux', M + '/d/more'
	for alias in (0, 1):
		for hold in (0, 1):
			fresh('64M'); g3(); os.mkdir(M + '/d'); put(x, b'the x'); put(a, b'the aux'); put(a + ':s', b's of aux'); g3um(); mnt('windows_names'); alias and os.link(a, m); q = lambda p: (os.stat(p).st_mtime_ns, os.stat(p).st_ctime_ns, os.stat(p).st_nlink)
			fd = os.open(a, os.O_RDWR) if hold else -1; rd(a + ':s'); s = q(x), q(a), q(M); r = err(lambda: os.rename(x, a)); t = err(lambda: (q(x), q(a), q(M)) == s); v = rd(x), rd(a), rd(a + ':s'), rd(m) if alias else ''; hold and os.close(fd); remount(); w = rd(x), rd(a), rd(a + ':s'), rd(m) if alias else ''; um()
			chk('mv x aux%s%s' % (', aux has another link' if alias else '', ', open' if hold else ''), r == 'Invalid argument' and t is True and v == w == ('the x', 'the aux', 's of aux', 'the aux' if alias else ''), '%s; times and links unchanged %s; %s; new mount %s; %s' % (r, t, v, w, d.st()))
	dmesg(BADMSG, 4)

def s_p5():
	fresh('64M'); g3(); put(M + '/f', b'base'); put(M + '/f:s', b's'); g3um(); mnt(); r = err(lambda: os.link(M + '/f:s', M + '/g')); n = names_in(); l = os.stat(M + '/f').st_nlink; remount(); w = names_in(), os.stat(M + '/f').st_nlink; g = err(lambda: os.unlink(M + '/g')); um()
	chk('ln f:s g', r == 'Operation not supported' and n == ['f'] and w == (['f'], 1) and g == NONE, '%s; names %s; new mount %s; rm g %s; %s' % (r, n, w, g, d.st())); dmesg(BADMSG, 4)

def s_p6():
	a, b, c = (M + '/' + q for q in ('a', 'b', 'd/c'))
	def start():
		fresh('64M'); g3(); os.mkdir(M + '/d'); [(put(p, b'file ' + p[-1:].encode()), put(p + ':s', b's of ' + p[-1:].encode())) for p in (a, b)]; g3um(); mnt(); os.link(b, c); [rd(p + ':s') for p in (a, b, c)]
	for what, act, want in (('mv a b', lambda: os.rename(a, b), (NONE, 's of a', 's of b')), ('rm b, create b', lambda: (os.unlink(b), put(b, b'new'))[0], ('s of a', NONE, 's of b')), ('mv b d/x', lambda: os.rename(b, M + '/d/x'), ('s of a', NONE, 's of b')), ('rm b:s', lambda: os.unlink(b + ':s'), ('s of a', NONE, NONE)), ('rm b, ln a b', lambda: (os.unlink(b), os.link(a, b))[0], ('s of a', 's of a', 's of b')),
	                        ('mv d e', lambda: os.rename(M + '/d', M + '/e'), ('s of a', 's of b', NONE)), ('mv a d/n, d/n:s was looked up', lambda: (rd(M + '/d/n:s'), os.rename(a, M + '/d/n'), rd(M + '/d/n:s') == 's of a' or 1 / 0)[1], (NONE, 's of b', 's of b')), ('d/c:t is made as b:t, d/c:t was looked up', lambda: (rd(c + ':t'), put(b + ':t', b't'), rd(c + ':t') == 't' or 1 / 0)[1], ('s of a', 's of b', 's of b'))):
		for hold in (0, 1):
			start(); h = [os.open(p + ':s', os.O_RDONLY) for p in (a, b, c)] if hold else []
			try:
				r = err(act)
			except ZeroDivisionError:
				r = 'the old answer is still there'
			v = tuple(rd(p + ':s') for p in (a, b, c)); [os.close(q) for q in h]; remount(); w = tuple(rd(p + ':s') for p in (a, b, c)); um(); chk('%s%s' % (what, ', all open' if hold else ''), r == 'ok' and v == w == want, '%s; a:s, b:s, d/c:s %s; new mount %s; %s' % (r, v, w, d.st()))
	dmesg(BADMSG, 4)

def s_p6b():
	"""A mount on f:s goes with f and with nothing else.  The first version took it away with a link of f."""
	wrap('mounts on f:s', k5.s_bind)

def s_p7():
	wrap('two processes open a stream by two names', k5.s_twin)

def s_p8():
	wrap('a removed stream that is open', k5.s_gone)

def s_p8b():
	wrap('a removed stream, with others that look', k5.s_live)

def s_p9():
	fresh('64M'); mnt(); f = M + '/f'; put(f, b'base'); put(f + ':s', b's'); put(f + ':t', b't'); os.link(f, M + '/g'); h = [handle(f + q) for q in ('', ':s', ':t')]; g = handle(M + '/g:s'); r = [dec(q) for q in h]; um()
	chk('handles', len(set(h)) == 3 and g == h[1] and r == ['base', 'Stale file handle', 'Stale file handle'], '%s, g:s the same as f:s %s; decoded: %s' % ([len(q) for q in h], g == h[1], r)); dmesg(BADMSG, 4)

def s_p10():
	fresh('64M'); mnt(); p = M + '/big'; put(p, b'x'); os.chmod(M, 0o755); ok = []
	for n in (3, 600):
		os.setxattr(p, ACL, acl((1, 6, U32), *((2, 6, 1000 + i) for i in range(n)), (4, 0, U32), (16, 6, U32), (32, 4, U32))); remount(); ok.append((n, err(lambda: (len(os.getxattr(p, ACL)) - 4) // 8 - 4), user(opn(p, os.O_RDONLY), 7000)))
	um(); chk('an ACL of 600 users after a new mount', ok == [(3, 3, 'ok'), (600, 600, 'ok')], 'users, users read, open by another user: %s' % ok); dmesg(BADMSG, 4)

def s_p11():
	fresh('64M'); mnt(); os.umask(0o022); os.chmod(M, 0o755); f, D = M + '/f', M + '/dd'; put(f, b'x'); os.chown(f, 0, 50); os.setxattr(f, ACL, acl((1, 6, U32), (2, 6, 1000), (4, 0, U32), (16, 6, U32), (32, 0, U32))); os.mkdir(D); os.setxattr(D, 'system.posix_acl_default', acl((1, 7, U32), (2, 6, 1000), (4, 5, U32), (16, 7, U32), (32, 0, U32))); a = who(f); remount(); b = who(f); put(D + '/n', b'n'); c = pst(D + '/n'), err(lambda: len(os.getxattr(D + '/n', ACL))); os.chmod(f, 0o600); remount(); e = who(f), err(lambda: struct.unpack_from('<HHI', os.getxattr(f, ACL), 28)[:2]); um()
	chk('rights after a new mount', a == b == 'named rw, group --, other --', '%s; new mount %s' % (a, b)); chk('the default ACL of a directory after a new mount', c[1] == 44, 'new file %s, ACL of %s bytes' % c); chk('chmod 600 changes the mask on the disk', e == ('named --, group --, other --', (16, 0)), '%s, mask %s' % e); dmesg(BADMSG, 4)

def s_p12():
	fresh('64M'); mnt(); os.chmod(M, 0o755); f, g = M + '/f', M + '/g'; A_ = lambda p: acl((1, 6, U32), (2, p, 1000), (4, 6, U32), (16, 6, U32), (32, 6, U32)); put(f, b'x'); put(f + ':s', b's'); os.link(f, g); os.setxattr(f, ACL, A_(0)); remount(); t = lambda: [user(opn(p + ':s', os.O_RDONLY)) for p in (f, g)]; a = t(); os.setxattr(g, ACL, A_(4)); b = t(); os.setxattr(f, ACL, A_(0)); c = t(); r = err(lambda: os.setxattr(f + ':s', ACL, A_(6))); e = user(opn(f, os.O_RDONLY)); um()
	N = 'Permission denied'; chk('uid 1000 opens f:s and g:s while the ACL changes', (a, b, c) == ([N] * 2, ['ok'] * 2, [N] * 2), 'denied %s; allowed %s; denied %s' % (a, b, c)); chk('set the ACL of f:s', r == 'Operation not supported' and e == N, '%s; then f %s' % (r, e)); dmesg(BADMSG, 4)

def s_p13():
	fresh('64M'); mnt(); os.umask(0); f, g, s = M + '/f', M + '/g', (M + '/f:s', M + '/g:s'); put(f, b'x'); put(s[0], b's'); os.link(f, g); [os.stat(p) for p in s]; h = os.open(s[1], os.O_RDONLY); same = lambda: [pst(p) for p in s] == [pst(f)] * 2
	for what, act in (('chmod f', lambda: os.chmod(f, 0o600)), ('chown g', lambda: os.chown(g, 1000, 50)), ('dos_attrib of f', lambda: os.setxattr(f, 'system.dos_attrib', b'\1')), ('the ACL of g', lambda: os.setxattr(g, ACL, acl((1, 7, U32), (2, 6, 1000), (4, 0, U32), (16, 6, U32), (32, 0, U32))))):
		r = err(act); chk(what, r == 'ok' and same(), '%s; f %s, f:s %s, g:s %s' % (r, pst(f), *map(pst, s)))
	for bit, n in ((IMM, '+i'), (APP, '+a'), (NOD, '+d')):
		flags(f, bit); x = [flags(p) & bit for p in s]; flags(f, 0); y = [flags(p) & bit for p in s]; chk('chattr %s f and back' % n, x == [bit] * 2 and y == [0] * 2, '%s, %s' % (x, y))
	os.setxattr(f, 'system.dos_attrib', b'\x20'); was = pst(f), flags(f); r = [err(q) for q in (lambda: os.chmod(s[0], 0o666), lambda: os.chown(s[1], 5, 5), lambda: flags(s[0], NOD), lambda: os.setxattr(s[1], 'system.dos_attrib', b'\0'), lambda: os.setxattr(s[0], 'security.capability', CAP))]; os.close(h); remount(); chk('changes through a stream', r == ['Operation not supported'] * 5 and (pst(f), flags(f)) == was, '%s; f %s, new mount %s' % (r, was, (pst(f), flags(f)))); um()
	prog = rights(); os.chmod(W, 0o755)
	for what, mode, cap in (('nothing', 0o777, 0), ('setuid root', 0o4777, 0), ('setgid root', 0o2777, 0), ('cap_net_raw', 0o777, 1)):
		fresh('64M'); g3(); put(f, prog); put(s[0], prog); g3um(); mnt(); os.chmod(M, 0o777); os.chown(f, 0, 0); os.chmod(f, mode); cap and os.setxattr(f, 'security.capability', CAP); x, y = run(f), run(s[0]); c = err(lambda: len(os.getxattr(s[0], 'security.capability'))); wr = user(lambda: os.pwrite(os.open(s[0], os.O_WRONLY), b'x', 0) and None, 1001); z = pst(f)[:4].split()[0], err(lambda: len(os.getxattr(f, 'security.capability'))); um()
		want = 'euid %d egid %d CapEff: %016x' % (0 if mode & 0o4000 else 1001, 0 if mode & 0o2000 else 1001, (1 << 41) - 1 if mode & 0o4000 else 1 << 13 if cap else 0); no = 'euid 1001 egid 1001 CapEff: %016x' % 0
		chk('run f and f:s, %s' % what, x == want and y == no and not isinstance(c, int) and wr == 'ok' and z == ('%o' % mode, 20 if cap else 'No data available'), 'f %s; f:s %s; its capability %s; write to f:s %s; then f %s' % (x, y, c, wr, z))
	dmesg(BADMSG, 6)

# --- a model of files, links and streams
class Obj:
	def __init__(self, v):
		self.v, self.s, self.o, self.g, self.r, self.a, self.suid, self.uid = v, {}, 6, 4, 4, None, 0, 0
	def mode(self):
		return self.suid << 11 | self.o << 6 | (self.a[1] if self.a else self.g) << 3 | self.r
	def allow(self):		# what uid 1000 with gid 1000 may do
		return self.o if self.uid == 1000 else self.a[0] & self.a[1] if self.a else self.r

NAMES = ('a', 'b', 'd/a', 'd/c'); ST = ('s', 't')
def view_model(m):
	r = {}
	for n in NAMES:
		if n in m:
			o = m[n]; w = o.allow(); r[n] = o.v, '%o' % o.mode(), o.uid, w & 6, sum(q is o for q in m.values())
			for s in ST:
				r[n + ':' + s] = (o.s[s], '%o' % (o.mode() & 0o777), o.uid, w & 6) if s in o.s else None
		else:
			r[n] = r[n + ':s'] = r[n + ':t'] = None
	return r

def view_disk():
	r = {}; ps = [n + s for n in NAMES for s in ('', ':s', ':t')]
	def acc():
		return ' '.join(str(sum(b for b, f in ((4, os.O_RDONLY), (2, os.O_WRONLY)) if err(opn(M + '/' + p, f)) == 'ok')) for p in ps)
	a = dict(zip(ps, user(acc).split()))
	for p in ps:
		try:
			q = os.stat(M + '/' + p); v = open(M + '/' + p, 'rb').read(); r[p] = (v, '%o' % (q.st_mode & 0o7777), q.st_uid, int(a[p])) + ((q.st_nlink,) if ':' not in p else ())
		except FileNotFoundError:
			r[p] = None
		except OSError as e:
			r[p] = e.strerror
	return r

def differ(x, y):
	return '; '.join('%s is %s, not %s' % (k, y[k], x[k]) for k in x if x[k] != y[k])[:400]

def pick(R, m, serial):
	"""One operation: its text, what it does, the model after it, and whether it has to succeed."""
	m = copy.copy(m); ids = {}; m = {k: ids.setdefault(id(v), copy.deepcopy(v)) for k, v in m.items()}; n, k, s, w = R.choice(NAMES), R.choice(NAMES), R.choice(ST), b'%d' % serial; p, q = M + '/' + n, M + '/' + k; o = m.get(n)
	op = R.choice(('write', 'write', 'link', 'link', 'rename', 'rename', 'unlink', 'stream', 'stream', 'stream', 'rmstream', 'chmod', 'chown', 'acl', 'noacl', 'wrong'))
	if op == 'write':
		if o:
			o.v = w
		else:
			m[n] = Obj(w)
		return 'write ' + n, lambda: put(p, w), m, True
	if not o:
		return 'stat %s' % n, lambda: os.stat(p + R.choice(('', ':s'))) and None, m, False
	if op == 'link':
		if k in m:
			return 'ln %s %s' % (n, k), lambda: os.link(p, q), m, False
		m[k] = o; return 'ln %s %s' % (n, k), lambda: os.link(p, q), m, True
	if op == 'rename':
		if m.get(k) is not o:
			m[k] = o; del m[n]
		return 'mv %s %s' % (n, k), lambda: os.rename(p, q), m, True
	if op == 'unlink':
		del m[n]; return 'rm ' + n, lambda: os.unlink(p), m, True
	if op == 'stream':
		w = w * R.choice((1, 1, 1500)); o.s[s] = w; return 'write %d to %s:%s' % (len(w), n, s), lambda: put(p + ':' + s, w), m, True
	if op == 'rmstream':
		return 'rm %s:%s' % (n, s), lambda: os.unlink(p + ':' + s), m, o.s.pop(s, None) is not None
	if op == 'chmod':
		v = R.choice((0o600, 0o644, 0o666, 0o640, 0o620, 0o4755)); o.suid, o.o, o.r = v >> 11, v >> 6 & 7, v & 7
		if o.a:
			o.a = o.a[0], v >> 3 & 7
		else:
			o.g = v >> 3 & 7
		return 'chmod %o %s' % (v, n), lambda: os.chmod(p, v), m, True
	if op == 'chown':
		o.uid = R.choice((0, 1000)); o.suid = 0; u = o.uid; return 'chown %d %s' % (u, n), lambda: os.chown(p, u, 0), m, True
	if op == 'acl':
		o.a = R.choice((0, 4, 6)), R.choice((4, 6)); o.o, o.r = 6, R.choice((0, 4, 6)); x = acl((1, o.o, U32), (2, o.a[0], 1000), (4, 4, U32), (16, o.a[1], U32), (32, o.r, U32)); return 'acl %s mask %d other %d %s' % (*o.a, o.r, n), lambda: os.setxattr(p, ACL, x), m, True
	if op == 'noacl':
		if not o.a:
			return 'stat ' + n, lambda: os.stat(p) and None, m, True
		o.g = o.a[1]; o.a = None; return 'remove the acl of ' + n, lambda: os.removexattr(p, ACL), m, True
	z = p + ':' + s; o.s.setdefault(s, None)		# operations that have to be refused, on a stream that is there
	if o.s[s] is None:
		del o.s[s]; return 'stat %s:%s' % (n, s), lambda: os.stat(z) and None, m, False
	t, f = R.choice((('chmod 666 %s:%s', lambda: os.chmod(z, 0o666)), ('chown 5 %s:%s', lambda: os.chown(z, 5, 5)), ('acl %s:%s', lambda: os.setxattr(z, ACL, acl((1, 6, U32), (2, 6, 1000), (4, 6, U32), (16, 6, U32), (32, 6, U32)))), ('ln %s:%s z', lambda: os.link(z, M + '/z')), ('mv %s:%s z', lambda: os.rename(z, M + '/z'))))
	return t % (n, s), f, m, False

def model(seeds, steps, extra):
	bad = 0; kinds = {}
	for seed in range(seeds):
		R = random.Random(seed); fresh('64M'); mnt(); os.umask(0o022); os.chmod(M, 0o755); os.mkdir(M + '/d'); m = {}; hist = []; held = []
		for i in range(steps):
			t, f, new, ok = pick(R, m, seed * 1000 + i); r = err(f); hist.append('%s: %s' % (t, r)); m = new if ok else m
			if R.random() < .3:
				p = R.choice(NAMES) + ':' + R.choice(ST); err(lambda: held.append(os.open(M + '/' + p, os.O_RDONLY)))
			while len(held) > 3:
				os.close(held.pop(R.randrange(len(held))))
			if extra and R.random() < .15:
				os.sync(); drop('2'); hist.append('drop')
			if extra and R.random() < .05:
				[os.close(q) for q in held]; held = []; remount(); hist.append('new mount')
			a, b = view_model(m), view_disk()
			if (r == 'ok') != ok or a != b:
				bad += 1; k = t.split()[0]; kinds[k] = kinds.get(k, 0) + 1
				if bad < 6:
					note('    seed %d, step %d: %s' % (seed, i, '; '.join(hist[-7:]))); note('      ' + (differ(a, b) or 'the result is wrong'))
				break
		[os.close(q) for q in held]; os.sync(); x = d.st() if not sh('umount ' + M, True).returncode else 'busy'; 'use' in x and ' 0, marked but unused 0, owned twice 0' in x or note('    seed %d: %s' % (seed, x)); dmesg('KASAN|BUG|Oops|NULL', 4)
	chk('model%s, %d seeds of %d steps' % (', caches dropped and new mounts' if extra else '', seeds, steps), not bad, '%d seeds end with a difference; after %s' % (bad, kinds))

def s_model(): model(40, 100, 0)
def s_model2(): model(40, 100, 1)

def base_model():
	"""f with links in two directories and streams, and another file."""
	fresh('64M'); g3(); os.mkdir(M + '/d'); o, x = Obj(b'the a'), Obj(b'the b'); o.s = {'s': b's of a'}; x.s = {'s': b's of b' * 1500}; o.a = 4, 6; o.o, o.r = 6, 0
	put(M + '/a', o.v); put(M + '/a:s', o.s['s']); put(M + '/b', x.v); put(M + '/b:s', x.s['s']); g3um(); mnt(); os.umask(0o022); [os.chmod(M + '/' + n, m) for n, m in (('', 0o755), ('d', 0o755), ('a', 0o644), ('b', 0o644))]; os.link(M + '/a', M + '/d/a'); os.setxattr(M + '/a', ACL, acl((1, 6, U32), (2, 4, 1000), (4, 4, U32), (16, 6, U32), (32, 0, U32))); os.sync(); um(); keep(); return {'a': o, 'd/a': o, 'b': x}

def s_err():
	"""Each allocation of an operation fails in turn.  Either all of it is done or nothing, also after a new mount."""
	m0 = base_model(); failinit(); p = lambda n: (M + '/' + n).encode(); AC = acl((1, 6, U32), (2, 6, 1000), (4, 4, U32), (16, 6, U32), (32, 4, U32))
	def go(m, what):
		o = m['a']
		if what == 'rm a': del m['a']
		if what == 'rm d/a:s': del o.s['s']
		if what == 'mv a b': m['b'] = o; del m['a']
		if what == 'mv b a': m['a'] = m.pop('b')
		if what == 'ln a d/c': m['d/c'] = o
		if what == 'chmod 600 a': o.o, o.r, o.a = 6, 0, (4, 0)
		if what == 'chown 1000 d/a': o.uid = 1000
		if what == 'acl a': o.a, o.r = (6, 6), 4
		if what == 'create d/a:t': o.s['t'] = b''
	for what, f, a in (('rm a', 'unlink', (p('a'),)), ('rm d/a:s', 'unlink', (p('d/a:s'),)), ('mv a b', 'rename', (p('a'), p('b'))), ('mv b a', 'rename', (p('b'), p('a'))), ('ln a d/c', 'link', (p('a'), p('d/c'))), ('chmod 600 a', 'chmod', (p('a'), 0o600)), ('chown 1000 d/a', 'chown', (p('d/a'), 1000, 0)), ('acl a', 'setxattr', (p('a'), ACL.encode(), AC, len(AC), 0)), ('create d/a:t', 'creat', (p('d/a:t'), 0o644))):
		ids = {}; m1 = {k: ids.setdefault(id(v), copy.deepcopy(v)) for k, v in m0.items()}; go(m1, what); old, new = view_model(m0), view_model(m1); res = {}
		for n in range(1, 90):
			again(); x = view_disk(); fd = os.open(M + '/b:s', os.O_RDONLY)
			if n == 1 and x != old:
				chk('control: ' + what, False, differ(old, x))
			r, e, more = nth(n, f, *a); f == 'creat' and r >= 0 and os.close(r); want = new if r >= 0 else old; v = view_disk(); os.close(fd); os.sync(); um(); mnt('force'); w = view_disk(); um(); k = '%s%s%s' % (e, '; ' + differ(want, v) if v != want else '', '; new mount ' + differ(want, w) if w != want else ''); st = d.st(); st = '' if 'free 0, marked but unused 0, owned twice 0' in st and 'dirty' not in st else '; ' + st; res.setdefault(k + st, []).append(n); dmesg('KASAN|BUG:|NULL', 4)
			if not more:
				break
		w = {k: v for k, v in res.items() if k not in ('ok', 'Cannot allocate memory')}; chk('%s, %d allocations' % (what, sum(map(len, res.values()))), not w, '; '.join('%s: allocations %s' % q for q in (w or res).items())[:900])

def s_storm():
	"""Processes do random operations on the same names at the same time.  After it, all names of a file agree, and a new mount shows the same."""
	bad = bad2 = 0
	for seed in range(8):
		fresh('64M'); mnt(); os.umask(0o022); os.chmod(M, 0o755); os.mkdir(M + '/d'); [(put(M + '/' + n, b'0'), put(M + '/%s:s' % n, b'0')) for n in ('a', 'b')]; stop = time.time() + 8; pids = []
		for k in range(4):
			pid = os.fork()
			if not pid:
				R = random.Random(seed * 100 + k); i = 0; held = []; full = {n: Obj(b'') for n in NAMES}; [o.s.update(s=b'', t=b'') for o in full.values()]
				while time.time() < stop:
					i += 1; some = {n: full[n] for n in NAMES if R.random() < .8}; err(pick(R, some, k * 100000 + i)[1]); R.random() < .2 and err(lambda: held.append(os.open(M + '/%s:%s' % (R.choice(NAMES), R.choice(ST)), os.O_RDONLY)))
					if len(held) > 3:
						os.close(held.pop(0))
					if not k and not i % 50:
						err(lambda: drop('2'))
				os._exit(0)
			pids.append(pid)
		[os.waitpid(q, 0) for q in pids]; v = view_disk(); by = {}
		for n in NAMES:
			if isinstance(v[n], tuple):
				by.setdefault(os.stat(M + '/' + n).st_ino, []).append(n)
		w = ['%s: %s' % (p, x) for p, x in v.items() if isinstance(x, str)]
		for l in by.values():
			for n in l:
				w += ['%s and %s: %s' % (l[0], n, s) for s in ('', ':s', ':t') if v[n + s] != v[l[0] + s]] + ['%s:%s has %s, the file %s' % (n, s, v[n + ':' + s][1:4], v[n][1:4]) for s in ST if isinstance(v[n + ':' + s], tuple) and (v[n + ':' + s][1] != '%o' % (int(v[n][1], 8) & 0o777) or v[n + ':' + s][2:4] != v[n][2:4])]
		remount('force'); x = view_disk(); um(); y = differ(v, x); bad += bool(w); bad2 += bool(y); (w or y) and note('    seed %d: %s; new mount: %s; %s' % (seed, w[:4], y, d.st())); dmesg('locking|deadlock|KASAN|BUG|NULL|refcount|WARNING', 8)
	chk('the names of a file agree', not bad, '%d of 8 rounds are wrong' % bad); chk('a new mount shows the same', not bad2, '%d of 8 rounds differ' % bad2)

def s_storm3():
	for i in range(3):
		s_storm()

def s_undo():
	"""From some allocation on, all of them fail: the target of a rename is gone and cannot be put back."""
	fresh('64M'); g3(); put(M + '/x', b'the x'); put(M + '/aux', b'the aux'); put(M + '/aux:s', b's of aux'); g3um(); keep(); failinit(); F = '/sys/kernel/debug/failslab/'; res = {}; worst = []
	for k, v in (('probability', '100'), ('interval', '1'), ('task-filter', 'Y'), ('times', '-1')):
		open(F + k, 'w').write(v)
	mk = os.open('/proc/self/make-it-fail', os.O_RDWR); sp = os.open(F + 'space', os.O_WRONLY); a, b = (M + '/x').encode(), (M + '/aux').encode(); look = lambda: (rd(M + '/x'), rd(M + '/aux'), rd(M + '/aux:s'))
	old, new = ('the x', 'the aux', 's of aux'), (NONE, 'the x', NONE)
	for space in range(0, 60000, 64):
		again(); err(lambda: os.stat(M + '/aux')); err(lambda: os.stat(M + '/x')); os.write(sp, b'%d' % space); os.pwrite(mk, b'1', 0); r = libc.rename(a, b); e = os.strerror(ctypes.get_errno()) if r else 'ok'; os.pwrite(mk, b'0', 0); v = look(); n = err(lambda: os.stat(M + '/aux').st_nlink); os.sync(); um(); mnt('force'); w = look(); um(); st = d.st(); t = lambda q: 'old' if q == old else 'new' if q == new else repr(q)
		k = '%s: %s, links of aux %s; new mount %s; %s' % (e, t(v), n, t(w), st); res.setdefault(k, []).append(space); dmesg('KASAN|BUG:|NULL', 4)
		if v == new:
			break
	for k, l in res.items():
		note('  space %d to %d, %d times: %s' % (l[0], l[-1], len(l), k))
	bad = [k for k in res if not ('new mount old' in k or 'new mount new' in k or 'volume dirty' in k)]
	chk('a rename that fails is undone, or the volume is dirty', not bad, bad); os.close(mk); os.close(sp); open(F + 'probability', 'w').write('0')

def s_ovlc():
	"""Overlayfs above ntfs3: what it returns for a stream after a change in the lower layer, and ntfs3 as the upper layer."""
	O, X = W + '/o', W + '/x'; ov = lambda lo, up: (sh('mkdir -p %s %s/u %s/w' % (O, up, up)), sh('mount -t overlay -o lowerdir=%s,upperdir=%s/u,workdir=%s/w ovl %s' % (lo, up, up, O), True))[1]
	fresh('64M'); g3(); [(put(M + '/' + n, n.encode()), put(M + '/%s:s' % n, b's of ' + n.encode())) for n in 'abf']; g3um(); mnt(); r = ov(M, X); note('  ntfs3 below: rc %d %s' % (r.returncode, r.stderr.strip()[-80:])); see = lambda: [(p, rd(O + '/' + p)) for p in ('b', 'b:s', 'f:s')]
	note('  before: %s' % see()); os.rename(M + '/a', M + '/b'); os.unlink(M + '/f:s'); note('  after mv a b; rm f:s below: overlay %s; ntfs3 %s' % (see(), [rd(M + '/' + p) for p in ('b', 'b:s', 'f:s')])); drop('2'); note('  caches dropped: %s' % see()); sh('umount ' + O, True); um()
	fresh('64M'); mnt(); L = W + '/l'; sh('rm -rf %s %s; mkdir -p %s' % (X, L, L)); put(L + '/f:s', b'a file with a colon'); put(L + '/g', b'g'); r = ov(L, M); note('  ntfs3 above: rc %d %s' % (r.returncode, r.stderr.strip()[-80:]))
	if not r.returncode:
		x = err(lambda: open(O + '/f:s', 'ab').write(b'+') and None), err(lambda: open(O + '/g', 'ab').write(b'+') and None); n = sorted(os.listdir(M + '/u')); chk('copy up of a file "f:s" to ntfs3 makes no file "f"', 'f' not in n, 'f:s %s, g %s; the upper directory %s; read %s' % (*x, n, (rd(O + '/f:s'), rd(O + '/g'))))
	sh('umount ' + O, True); um(); dmesg(BADMSG, 6)

def s_mlock():
	"""A mount on f:s that another user namespace may not remove, and a rename of f there."""
	fresh('64M'); g3(); put(M + '/f', b'f'); put(M + '/f:s', b's'); put(M + '/g', b'g'); g3um(); mnt(); os.chmod(M, 0o777); [os.chown(M + '/' + n, 1000, 1000) for n in 'fg']; open(W + '/over', 'w').write('over'); os.chmod(W, 0o755)
	c = 'setpriv --reuid 1000 --regid 1000 --clear-groups unshare -Urm sh -c \'umount %s 2>&1 | head -1; mv %s %s 2>&1; grep -c " %s" /proc/self/mounts; cat %s 2>&1\''
	for on, a, b, q in (('f:s', 'f', 'h', 'h:s'), ('g', 'g', 'i', 'i')):
		p = M + '/' + on; sh('mount --bind %s/over %s' % (W, p)); r = sh(c % (p, M + '/' + a, M + '/' + b, p, M + '/' + q), True); n = sh('grep -c " %s" /proc/self/mounts' % p, True).stdout.strip(); note('  a mount on %s; in the namespace: umount, mv %s %s, mounts there, %s: %s; mounts outside after it: %s; names %s' % (on, a, b, q, r.stdout.strip().split('\n') + [r.stderr.strip()[-100:]], n, names_in())); sh('umount ' + p, True)
	um(); dmesg(BADMSG, 6)

def s_dirty():
	"""Remove a stream with dirty pages, then write another file: nothing of it is damaged."""
	bad = 0
	for i in range(24):
		fresh('64M'); g3(); put(M + '/f', b'f'); put(M + '/f:s', b'o' * 70000); g3um(); mnt(); h = os.open(M + '/f:s', os.O_RDWR); os.pwrite(h, b's' * (4 << 20), 0); i & 1 or os.close(h); os.unlink(M + ('/f:s' if i & 2 else '/f')); big = bytes([65 + i]) * (16 << 20); put(M + '/big', big); i & 4 and os.sync(); i & 1 and (os.pwrite(h, b'z' * 9000, 5000), os.close(h)); os.sync(); drop(); a = open(M + '/big', 'rb').read() == big; um(); st = d.st(); mnt('force'); b = open(M + '/big', 'rb').read() == big; um(); w = 'owned twice 0' not in st or not a or not b; bad += w; (w or i < 4) and note('    round %d: the big file %s, new mount %s; %s' % (i, a, b, st))
	chk('a big file after rm f:s with dirty pages', not bad, '%d of 24 rounds are wrong' % bad); dmesg(BADMSG, 4)

def s_manys():
	"""The time of a chmod and of a new ACL with many streams in the cache."""
	fresh('256M'); mnt(); f = M + '/f'; put(f, b'f'); n = 0; e = 'ok'
	while n < 100000 and e == 'ok':
		e = err(lambda: put('%s:%d' % (f, n), b's')); n += e == 'ok'
		if n in (1, 1000) or n % 5000 == 0 or e != 'ok':
			t = []
			for act in (lambda i: os.chmod(f, 0o600 + i % 2 * 4), lambda i: os.setxattr(f, ACL, acl((1, 6, U32), (2, 4 + i % 2 * 2, 1000), (4, 4, U32), (16, 6, U32), (32, 0, U32)))):
				l = []
				for i in range(9):
					t0 = time.perf_counter(); act(i); l.append(time.perf_counter() - t0)
				t.append(sorted(l)[4] * 1e6)
			os.removexattr(f, ACL); note('  %d streams (%s): chmod %d us, ACL %d us; the last stream %s, the file %s' % (n, e, *t, pst('%s:%d' % (f, n - 1)), pst(f)))
	um(); dmesg(BADMSG, 4)

if __name__ == '__main__':
	cur = sys.argv[3]
	for k, v in list(vars(k5).items()) + list(vars(k4).items()) + list(vars(rework).items()) + list(vars(d).items()) + list(globals().items()):
		if k.startswith('s_'):
			setattr(ads, k, v)
	ads.main()
