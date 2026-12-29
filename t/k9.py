#!/usr/bin/env python3
# Links: those that Windows made, read and changed by ntfs3; what ntfs3 makes as a link to a directory.
#   k9.py <out> <kernel name> <section>...
import os, stat, struct, subprocess, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ads, k7
from k7 import *
DL = kname in ('ndlm', 'ndl2m', 'nx22m', 'nfdm', 'nz23m', 'ngdm')		# the kernels that make a link to a directory as a directory

def rp(a):
	"""The reparse data of an attribute, in words."""
	if a['nonres']:
		return 'non-resident'
	b = a['data']; tag = struct.unpack_from('<I', b)[0]
	if tag not in (0xa000000c, 0xa0000003):
		return 'tag %#x' % tag
	so, sl, po, pl = struct.unpack_from('<4H', b, 8); h = 20 if tag == 0xa000000c else 16; u = lambda o, l: b[h + o:h + o + l].decode('utf-16-le', 'replace')
	return '%s, substitute %r, print %r%s' % ('symlink' if h == 20 else 'junction', u(so, sl), u(po, pl), ', flags %d' % struct.unpack_from('<I', b, 16)[0] if h == 20 else '')

def rec_of(names):
	"""name -> the flags of the record, of $STANDARD_INFORMATION and of each $FILE_NAME, and the reparse data, read without the kernel."""
	v = Vol(IMG); o = {}
	for r in range(24, 800):
		try:
			b = v.rec(r)
		except (SystemExit, Exception):
			break
		if b[:4] != b'FILE' or not b[0x16] & 1:
			continue
		at = list(attrs(b)); nm = [fname(a) for a in at if a['type'] == 0x30 and not a['nonres']]
		for n, _ in nm:
			if n in names:
				o[n] = 'record flags %#x, $STANDARD_INFORMATION %#x, $FILE_NAME %s, index root %s, reparse: %s' % (
				       struct.unpack_from('<H', b, 0x16)[0], [struct.unpack_from('<I', a['data'], 0x20)[0] for a in at if a['type'] == 0x10][0], ', '.join('%s %#x' % q for q in nm),
				       'yes' if any(a['type'] == 0x90 for a in at) else 'no', '; '.join(rp(a) for a in at if a['type'] == 0xc0) or 'none')
	v.f.close()
	return o

def types(dp):
	"""What readdir() says, before anything else has opened the inodes."""
	return {e.name: 'DT_LNK' if e.is_symlink() else 'DT_DIR' if e.is_dir(follow_symlinks=False) else 'DT_REG' for e in os.scandir(dp)}

def thru(p):
	t = os.stat(p)
	return 'a directory with %s' % sorted(os.listdir(p)) if stat.S_ISDIR(t.st_mode) else 'a file that starts %r' % open(p, 'rb').read(24)

def look(p, dt):
	try:
		s = os.lstat(p)
	except OSError as e:
		return 'readdir %s, lstat: %s' % (dt.get(os.path.basename(p)), e.strerror)
	k = 'symlink' if stat.S_ISLNK(s.st_mode) else 'directory' if stat.S_ISDIR(s.st_mode) else 'file'
	return 'readdir %s, lstat %s of %d bytes, readlink %r, ntfs_attrib %s, through it: %s' % (dt.get(os.path.basename(p)), k, s.st_size, err(lambda: os.readlink(p)) if k == 'symlink' else '-', fa(p), err(lambda: thru(p)))

def mo(opt):
	"""Mount, or say why not."""
	r = sh('mount -t ntfs3 -o loop%s %s %s' % (',' + opt if opt else '', IMG, M), True)
	return 'ok' if not r.returncode else 'mount fails: ' + r.stderr.strip().split(': ')[-1][:60]

def s_wlinks():
	"""Links that Windows Server 2025 made: read and follow them, rename them and set attributes, and make links for Windows to open."""
	src = OUT + '/win-links.raw'
	if not os.path.exists(src):
		note('  no volume from Windows'); return
	L = M + '/links'
	for opt in ('', 'native_symlink=raw', 'native_symlink=rel'):
		sh('cp --sparse=always %s %s' % (src, IMG)); r = mo(opt); note('## read with -o %s: %s' % (opt or '(nothing more)', r))
		if r != 'ok':
			continue
		dt = types(L)
		for n in sorted(dt):
			note('  %s: %s' % (n, look(L + '/' + n, dt)))
		um(); dmesg(BADMSG, 6)
	sh('cp --sparse=always %s %s' % (src, IMG)); N = ('dsym', 'fsym', 'rdsym', 'rfsym', 'junc', 'mjunc', 'psym'); N2 = [n + '2' for n in N[:6]]; b0 = rec_of(N + tuple(N2))
	note('## as Windows left them')
	for n in sorted(b0):
		note('  %s: %s' % (n, b0[n]))
	note('## rename the first of each, utimes() and system.ntfs_attrib with the archive bit more on the second, after a mount')
	mnt(); ren = {n: err(lambda: os.rename(L + '/' + n, L + '/r-' + n)) for n in N}
	ut = {n: err(lambda: os.utime(L + '/' + n, (1, 2), follow_symlinks=False)) for n in N2}
	def seta(n):
		v = struct.unpack('<I', os.getxattr(L + '/' + n, 'system.ntfs_attrib', follow_symlinks=False))[0]; os.setxattr(L + '/' + n, 'system.ntfs_attrib', struct.pack('<I', v | 0x20), follow_symlinks=False); return 'ok, from %#x' % v
	sa = {n: err(lambda: seta(n)) for n in N2}; os.sync(); um(); b1 = rec_of(['r-' + n for n in N] + N2)
	for n in N:
		note('  r-%s: rename %s; %s' % (n, ren[n], b1.get('r-' + n)))
	for n in N2:
		note('  %s: utimes %s, setxattr %s; %s' % (n, ut[n], sa[n], b1.get(n)))
	note('  ' + d.st()); mnt(); dt = types(L)
	note('## read again after a new mount')
	for n in sorted(dt):
		note('  %s: %s' % (n, look(L + '/' + n, dt)))
	note('## links made here, for Windows to open'); lin = M + '/lin'; os.makedirs(lin + '/sub/' + '/'.join(['n' * 120] * 4)); put(lin + '/sub/inside', b'inside sub'); put(lin + '/data.txt', b'data.txt in lin')
	T = (('hosts', 'C:/Windows/System32/drivers/etc/hosts'), ('cdata', 'C:data.txt'), ('f-rel', '../src/small'), ('d-rel', '../src/target_dir'), ('d-slash', '../src/target_dir/'), ('d-sub', 'sub'),
	     ('d-long', 'sub/' + '/'.join(['n' * 120] * 4)), ('f-here', 'data.txt'), ('d-abs', 'T:/src/target_dir'))
	mk = {n: err(lambda: os.symlink(t, lin + '/' + n)) for n, t in T}; hl = err(lambda: os.link(lin + '/d-sub', lin + '/d-hard', follow_symlinks=False)); os.sync(); um(); b2 = rec_of([n for n, _ in T] + ['d-hard'])
	for n, t in T:
		note('  %s -> %s: %s; %s' % (n, t if len(t) < 60 else '%d bytes' % len(t), mk[n], b2.get(n)))
	note('  d-hard, a hard link to d-sub: %s; %s' % (hl, b2.get('d-hard')))
	mnt(); dt = types(lin)
	for n in sorted(dt):
		note('  %s: %s' % (n, look(lin + '/' + n, dt)[:300]))
	um(); note('  ' + d.st()); dmesg(BADMSG, 8); sh('cp --sparse=always %s %s/back-%s.raw' % (IMG, OUT, kname))

NAT = ('C:/dir/f', 'C:data.txt', 'a:b', 'C:x', '/etc/hosts', 'dir/f', 'C:/', 'T:/dir', 'C:/x', 'c:/dir/f', 'C:\\dir\\f', 'dir', 'dir/', './dir', '../s/t1', '..', '.', 'dir/..', '/', '//srv/share/x', 'missing', 'missing/', 'a b', 'a\tb',
       '\u304b\u306a', '\U0001f600', 'x' * 100, 'x' * 255, 'd/' * 100 + 'e', '1:', ':', '::', 'C:', 'C:/dir/../dir/f', 'CC:/dir/f', '9:/dir/f', 'C:/dir/f:s', 'dir/f:s', 'C://dir//f', 'C:/DIR/F', 'Z:/dir/f', '-', 'C:/' + 'y' * 200)

def s_wlinks2():
	"""A link to a link to a directory, a link to a junction that Windows made, and a target like C:/dir: what ntfs3 stores, and what Windows makes of it."""
	src = OUT + '/win-links.raw'
	if not os.path.exists(src):
		note('  no volume from Windows'); return
	sh('cp --sparse=always %s %s' % (src, IMG)); mnt(); lin = M + '/lin'; os.makedirs(lin + '/sub'); put(lin + '/sub/inside', b'inside sub'); put(lin + '/data.txt', b'data.txt in lin')
	os.rename(M + '/links/junc', lin + '/wjunc'); os.rename(M + '/links/dsym', lin + '/wdsym'); os.rename(M + '/links/fsym', lin + '/wfsym')
	T = (('d1', 'sub'), ('d2', 'd1'), ('d3', 'd2'), ('dj', 'wjunc'), ('ds', 'wdsym'), ('f1', 'data.txt'), ('f2', 'f1'), ('fw', 'wfsym'), ('none', 'missing'), ('d1s', 'd1/'), ('thru', 'd1/inside'))
	mk = {n: err(lambda: os.symlink(t, lin + '/' + n)) for n, t in T}; os.sync(); um(); b = rec_of([n for n, _ in T]); mnt(); dt = types(lin)
	for n, t in T:
		note('  %s -> %s: %s; %s' % (n, t, mk[n], b.get(n)))
	for n in sorted(dt):
		note('  %s: %s' % (n, look(lin + '/' + n, dt)[:300]))
	um(); note('  ' + d.st()); dmesg(BADMSG, 8); sh('cp --sparse=always %s %s/back-dl2-%s.raw' % (IMG, OUT, kname))
	fresh('64M'); mnt(); os.makedirs(M + '/C:/dir'); os.mkdir(M + '/x'); r = [err(lambda: os.symlink(t, M + '/' + n)) for n, t in (('lc', 'C:/dir'), ('lx', 'x'))]; os.sync(); um(); b = rec_of(['lc', 'lx'])
	note('  with a directory C: that holds dir: ln -s C:/dir lc: %s; %s' % (r[0], b.get('lc'))); note('  ln -s x lx: %s; %s' % (r[1], b.get('lx'))); note('  ' + d.st()); dmesg(BADMSG, 4)

def s_native():
	"""Links with and without a drive, as they are stored and as they read back with native_symlink=raw and rel."""
	assert len(NAT) == 43 and len(set(NAT)) == 43
	for ao in ('ads=0', 'ads'):
		fresh('64M'); r = mo(ao); os.makedirs(M + '/dir'); os.makedirs(M + '/s'); put(M + '/dir/f', b'hi')
		mk = [err(lambda: os.symlink(t, M + '/s/t%d' % i)) for i, t in enumerate(NAT)]; os.sync(); um(); od = rec_of(['t%d' % i for i in range(len(NAT))])
		note('## made with -o %s' % ao)
		for i, t in enumerate(NAT):
			note('  t%d -> %r: %s; %s' % (i, t if len(t) < 60 else '%s... %d bytes' % (t[:12], len(t)), mk[i], (od.get('t%d' % i) or '').split('reparse: ')[-1][:160]))
		for o in ('', 'native_symlink=raw', 'native_symlink=rel', 'native_symlink=x'):
			r = mo(ao + (',' + o if o else ''))
			if r != 'ok':
				note('  -o %s,%s: %s' % (ao, o, r)); continue
			shown = sh("grep ' %s ' /proc/mounts | grep -o 'native_symlink=[a-z]*'" % M, True).stdout.strip(); rl = [err(lambda: os.readlink(M + '/s/t%d' % i)) for i in range(len(NAT))]
			same = [i for i, t in enumerate(NAT) if rl[i] == t and mk[i] == 'ok']; other = [(i, rl[i] if len(str(rl[i])) < 60 else str(rl[i])[:40] + '...') for i, t in enumerate(NAT) if rl[i] != t and mk[i] == 'ok']
			note('  -o %s%s (shown: %s): %d of %d made read back as written; the others: %s; cat t0: %s, t8: %s' % (ao, ',' + o if o else '', shown or 'nothing', len(same), mk.count('ok'), other,
			     err(lambda: open(M + '/s/t0', 'rb').read()), err(lambda: open(M + '/s/t8', 'rb').read())))
			if o == '':
				a = err(lambda: sh('mount -o remount,%s,native_symlink=rel %s' % (ao, M), True).returncode); x = err(lambda: os.readlink(M + '/s/t0'))
				b = err(lambda: sh('mount -o remount,%s %s' % (ao, M), True).returncode); y = err(lambda: os.readlink(M + '/s/t0')); note('    remount with rel: exit %s, t0 reads %r; remount without: exit %s, t0 reads %r' % (a, x, b, y))
			um()
		note('  ' + d.st()); dmesg(BADMSG, 6)

def as_nobody(f, root=None):
	"""Run f as an unprivileged user, inside a chroot if one is given."""
	r, w = os.pipe(); pid = os.fork()
	if not pid:
		try:
			if root:
				os.chroot(root); os.chdir('/')
			os.setgroups([]); os.setgid(65534); os.setuid(65534); x = err(f)
		except BaseException as e:
			x = repr(e)
		os.write(w, str(x).encode()); os._exit(0)
	os.close(w); os.waitpid(pid, 0); x = os.read(r, 4096).decode(); os.close(r)
	return x

def s_dbound():
	"""What a new link is made as: as root and as a user who may not search everything, at a mount point, behind "..", a bind mount and a chroot."""
	fresh('64M'); mnt(); t = M + '/top'; w = t + '/w'; b = ads.W + '/b'
	for p in (w + '/priv/hid2', w + '/pub/in', w + '/mp/under', M + '/secret/hid', t + '/sub'):
		os.makedirs(p)
	put(w + '/file', b'x'); os.chmod(w, 0o777); os.chmod(w + '/priv', 0o700); os.chmod(M + '/secret', 0o700); os.makedirs(b, exist_ok=True)
	run('mount --bind %s %s' % (t, b)); run('mount -t tmpfs none %s/mp' % w); os.mkdir(w + '/mp/under2')
	note('  modes: w %o, w/priv %o, secret %o, w/pub %o; w/mp is a mount point with under2, and has under on the volume' % tuple(os.stat(p).st_mode & 0o777 for p in (w, w + '/priv', M + '/secret', w + '/pub')))
	D, F = 'directory', 'file'
	CASES = [('root', w, 'pub', D), ('root', w, 'priv/hid2', D), ('root', w, 'pub/in', D), ('root', w, '../sub', F), ('root', w, '../sub/', D), ('root', w, '.', D), ('root', w, '..', D), ('root', w, 'pub/../pub', F),
		 ('root', w, 'mp', F), ('root', w, 'mp/under', F), ('root', w, 'mp/under2', F), ('root', w, 'file', F), ('root', w, 'missing', F), ('root', w, M + '/top/sub', F), ('root', w, 'pub/in/.', D),
		 ('user', w, 'pub', D), ('user', w, 'pub/in', D), ('user', w, 'priv/hid2', F), ('user', w, 'priv/none', F), ('user', w, 'priv', D), ('user', w, '../../secret/hid', F), ('user', w, '../../secret/none', F),
		 ('user', w, 'mp/under', F), ('user', w, '../w', F), ('user', w, 'file', F),
		 ('user through the bind mount', b + '/w', '../../secret/hid', F), ('user through the bind mount', b + '/w', 'pub', D), ('user through the bind mount', b + '/w', '../sub', F),
		 ('user in a chroot', '/w', '../../secret/hid', F), ('user in a chroot', '/w', '../secret/hid', F), ('user in a chroot', '/w', 'pub', D), ('user in a chroot', '/w', 'priv/hid2', F)]
	mk = []
	for i, (who, dp, tg, _) in enumerate(CASES):
		f = lambda: os.symlink(tg, '%s/o%02d' % (dp, i)); mk.append(err(f) if who == 'root' else as_nobody(f, t if 'chroot' in who else None))
	a = [fa('%s/o%02d' % (w, i)) for i in range(len(CASES))]; run('umount %s/mp' % w); run('umount ' + b); os.sync(); um(); od = ondisk(['o%02d' % i for i in range(len(CASES))])
	for i, (who, dp, tg, want) in enumerate(CASES):
		got = od.get('o%02d' % i); bad = mk[i] != 'ok' or got != (want if DL else F)
		note('  %s%s, in %s: symlink to %r: %s; made as a %s, ntfs_attrib %s' % ('BAD ' if bad else '', who, dp.replace(M, '').replace(ads.W, '') or '/', tg.replace(M, '<volume>'), mk[i], got, a[i]))
	note('  ' + d.st()); dmesg(BADMSG, 6)
	note('## a link to a directory after a new mount: rename, hard link, system.ntfs_attrib, unlink')
	fresh('64M'); mnt(); r = M + '/r'; os.makedirs(r + '/sub/in'); os.symlink('sub', r + '/dl'); os.symlink('sub/', r + '/dk'); os.symlink('sub/in', r + '/dm'); os.sync(); um(); b0 = rec_of(['dl', 'dk', 'dm']); mnt()
	a0 = [fa(r + '/' + n) for n in ('dl', 'dk', 'dm')]; rn = err(lambda: os.rename(r + '/dl', r + '/dl2')); hl = err(lambda: os.link(r + '/dk', r + '/dk2', follow_symlinks=False))
	sx = err(lambda: os.setxattr(r + '/dk', 'system.ntfs_attrib', struct.pack('<I', 0x420), follow_symlinks=False)); ut = err(lambda: os.utime(r + '/dm', (1, 2), follow_symlinks=False)); os.sync(); a1 = [fa(r + '/' + n) for n in ('dl2', 'dk', 'dk2', 'dm')]
	um(); b1 = rec_of(['dl2', 'dk', 'dk2', 'dm']); mnt(); dt = types(r); lk = {n: look(r + '/' + n, dt) for n in sorted(dt)}; un = [err(lambda: os.unlink(r + '/' + n)) for n in ('dk', 'dl2')]; th = err(lambda: thru(r + '/dk2')); os.sync(); um()
	bad = DL and (any('$STANDARD_INFORMATION 0x10000' not in v for v in list(b0.values()) + list(b1.values())) or any(v != 'DT_LNK' for k, v in dt.items() if k != 'sub'))
	note('  %sas made: %s; ntfs_attrib after a mount %s' % ('BAD ' if bad else '', b0, a0)); note('  rename dl dl2: %s; link dk dk2: %s; setxattr dk 0x420: %s; utimes dm: %s; ntfs_attrib %s' % (rn, hl, sx, ut, a1))
	for n in sorted(b1):
		note('  %s: %s' % (n, b1[n]))
	for n in lk:
		note('  after a new mount, %s: %s' % (n, lk[n]))
	note('  unlink dk, dl2: %s; through dk2 then: %s; %s' % (un, th, d.st())); r = sh('ntfsfix -n %s 2>&1 | tail -4' % IMG, True); note('  ntfsfix -n: ' + ' / '.join(r.stdout.strip().splitlines())); dmesg(BADMSG, 6)

def s_dlong():
	"""A link to a directory with a target too long for the record: what readdir() says when new, and after utimes() and a rename with a new mount each."""
	fresh('64M'); mnt(); t = M + '/t'; n = 'n' * 120; os.makedirs(t + '/' + '/'.join([n] * 5)); put(t + '/f', b'f')
	T = [('s', n), ('m', '/'.join([n] * 2)), ('l', '/'.join([n] * 5)), ('ls', '/'.join([n] * 5) + '/'), ('lf', './' * 300 + 'f'), ('lmiss', 'x' * 600)]
	mk = [err(lambda: os.symlink(x, t + '/' + l)) for l, x in T]; a = types(t); os.sync(); um(); b0 = rec_of([l for l, _ in T]); mnt(); b = types(t)
	ut = [err(lambda: os.utime(t + '/' + l, (1, 2), follow_symlinks=False)) for l, _ in T]; os.sync(); um(); mnt(); c = types(t); rn = [err(lambda: os.rename(t + '/' + l, t + '/r' + l)) for l, _ in T]; os.sync(); um(); b1 = rec_of(['r' + l for l, _ in T]); mnt(); e = types(t)
	lk = {l: look(t + '/r' + l, e) for l, _ in T}; um()
	for (l, x), m in zip(T, mk):
		ty = (a.get(l), b.get(l), c.get(l), e.get('r' + l)); bad = any(q != 'DT_LNK' for q in ty) or m != 'ok'
		note('  %s%s, target of %d bytes: symlink %s; readdir says %s when new, %s after a mount, %s after utimes and a mount, %s after a rename and a mount' % ('BAD ' if bad else '', l, len(x), m, *ty))
		note('    as made: %s' % b0.get(l)); note('    at the end: %s' % b1.get('r' + l)); note('    %s' % lk[l][:260].replace(n, 'n*120'))
	note('  ' + d.st()); dmesg(BADMSG, 6)

def s_drace():
	"""symlink() while the directories of its target are renamed, removed and made again, for 90 seconds."""
	fresh('64M'); mnt(); t = M + '/t'; os.makedirs(t + '/a/b/c/d'); os.makedirs(t + '/x'); stop = time.time() + 90; made = {}; n = [0] * 8
	def mk(i):
		k = 0
		while time.time() < stop:
			p = '%s/%sl%d-%d' % (t, 'x/' if i & 1 else '', i, k % 40); tg = ('a/b/c/d', 'a/b/c', 'a/b2/c/d', 'a/b', '../a/b/c/d/', 'a/b/c2/d')[k % 6]; tg = '../' + tg if i & 1 and tg[0] != '.' else tg
			if err(lambda: os.symlink(tg, p)) == 'ok':
				v = fa(p); made[v] = made.get(v, 0) + 1; err(lambda: os.stat(p)); err(lambda: os.unlink(p))
			k += 1
		n[i] = k
	def loop(i, f):
		k = 0
		while time.time() < stop:
			f(); k += 1
		n[i] = k
	ren = lambda a, b: (err(lambda: os.rename(t + a, t + b)), err(lambda: os.rename(t + b, t + a)))
	def rm():
		for p in ('/a/b/c/d', '/a/b2/c/d', '/a/b/c2/d'):
			err(lambda: os.rmdir(t + p)); err(lambda: os.mkdir(t + p))
	th = [threading.Thread(target=mk, args=(i,)) for i in range(4)] + [threading.Thread(target=loop, args=(4, lambda: ren('/a/b', '/a/b2'))), threading.Thread(target=loop, args=(5, lambda: ren('/a/b/c', '/a/b/c2'))),
	      threading.Thread(target=loop, args=(6, rm)), threading.Thread(target=loop, args=(7, lambda: (err(lambda: os.listdir(t)), err(lambda: os.listdir(t + '/a/b')))))]
	[x.start() for x in th]; [x.join() for x in th]; left = sorted(os.listdir(t)); os.sync(); um(); st = d.st()
	note('  %sloops: symlink %s, rename b %d, rename c %d, rmdir and mkdir %d, readdir %d; links made by ntfs_attrib %s; left %s; %s' % ('' if st.startswith(CLEAN) else 'BAD ', n[:4], n[4], n[5], n[6], n[7], made, left, st))
	r = sh('ntfsfix -n %s 2>&1 | tail -3' % IMG, True); note('  ntfsfix -n: ' + ' / '.join(r.stdout.strip().splitlines())); dmesg(BADMSG, 12)

def s_dcase():
	"""Links to a directory named in another case, with nocase, and with windows_names."""
	for opt in ('', 'nocase', 'nocase,iocharset=utf8', 'windows_names'):
		fresh('64M'); mnt(opt); t = M + '/t'; os.makedirs(t + '/Sub/In'); T = [('a', 'Sub'), ('b', 'SUB'), ('c', 'sub/in'), ('e', 'Sub/In'), ('g', 'Sub/IN/')]
		mk = [err(lambda: os.symlink(x, t + '/' + l)) for l, x in T]; os.sync(); um(); od = ondisk([l for l, _ in T]); mnt(opt); dt = types(t)
		mk2 = [err(lambda: os.symlink(x, t + '/' + l + '2')) for l, x in T]; lk = [err(lambda: thru(t + '/' + l)) for l, _ in T]; os.sync(); um(); od2 = ondisk([l + '2' for l, _ in T])
		note('## -o %s' % (opt or '(nothing more)'))
		for i, (l, x) in enumerate(T):
			note('  symlink to %r: %s, made as a %s; readdir %s, through it %s; made again after a new mount: %s, a %s' % (x, mk[i], od.get(l), dt.get(l), lk[i], mk2[i], od2.get(l + '2')))
		note('  ' + d.st()); dmesg(BADMSG, 6)

if __name__ == '__main__':
	k7.cur = sys.argv[3]
	for k, v in list(vars(k5).items()) + list(vars(k5.k4).items()) + list(vars(rework).items()) + list(vars(d).items()) + list(vars(k7).items()) + list(globals().items()):
		if k.startswith('s_'):
			setattr(ads, k, v)
	ads.main()
