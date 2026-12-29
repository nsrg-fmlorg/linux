#!/usr/bin/env python3
# Returns that need a damaged volume, made to happen once by a hook that only the test kernels have,
# and what a review found: names that differ only in case, a full record, links.
#   kb.py <out> <kernel name> <section>...
import glob, os, struct, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ads, k7, k8, rindex
from k8 import *

HP = '/sys/module/ntfs3/parameters/test_'
PLAIN = 'mount -t ntfs3 -o loop %s %s' % (IMG, M); NOCASE = 'mount -t ntfs3 -o loop,nocase %s %s' % (IMG, M)

def hooks():
	return os.path.exists(HP + 'hook')

def hset(bit):
	open(HP + 'hook', 'w').write(str(1 << bit))

def hget():
	return int(open(HP + 'hook').read())

def seen():
	"""The branches that were taken since the last call."""
	v = int(open(HP + 'seen').read()); open(HP + 'seen', 'w').write('0')
	return [i for i in range(16) if v >> i & 1]

def tryum():
	try:
		um(); return 'ok'
	except SystemExit as e:
		return str(e)[:80]

def s_hfrm():
	"""The two returns of EINVAL in the write into a frame that two segments share."""
	if not hooks():
		note('  no hooks in this kernel'); return
	c = 4096; size = 16 << 20
	fresh('64M'); g3(); want = bytearray(size)
	with open(M + '/f', 'wb', 0) as f, open(M + '/g', 'wb', 0) as g:
		f.truncate(size)
		for v in range(1, size // c, 3):
			b = A[v * c % (1 << 20):][:c]; f.seek(v * c); f.write(b); g.write(b); want[v * c:v * c + c] = b
	g3um(); want = bytes(want); s0 = f_attr('f'); un = [q[0] for q in s0[1:] if q[0] % 16]
	hole = lambda v: not any(want[v * c:v * c + c])
	after = [x for b in un for x in [y for y in range(b, b - b % 16 + 16) if hole(y)][:1]]
	note('  ntfs-3g made the file: %d segments, %d of them start inside a frame, %d holes right behind such a start' % (len(s0), len(un), len(after)))
	if not after:
		return
	v = after[0]; p = M + '/f'; w = B[:c]; new = want[:v * c] + w + want[v * c + c:]; sh('cp --sparse=always %s %s.0' % (IMG, IMG))
	def rd(x):
		q = err(lambda: open(p, 'rb').read())
		return q if isinstance(q, str) else 'right' if q == x else '%d clusters wrong' % sum(q[i * c:][:c] != x[i * c:][:c] for i in range(len(x) // c))
	for bit, what in ((None, 'no hook'), (0, 'the segment that was looked up does not have the cluster'), (1, 'no segment is found for the start of the frame')):
		for again in (False, True):
			sh('cp --sparse=always %s.0 %s' % (IMG, IMG)); mnt('force'); seen(); fd = os.open(p, os.O_RDWR)
			if bit is not None:
				hset(bit)
			e = err(lambda: os.pwrite(fd, w, v * c)); left = hget(); sn = seen()
			e2 = err(lambda: os.pwrite(fd, w, v * c)) if again else 'not tried'
			ef = err(lambda: os.fsync(fd)); os.close(fd); exp = new if c in (e, e2) else want
			x = rd(exp); os.sync(); u = tryum(); st = d.st(); mnt('force'); y = rd(exp); u2 = tryum()
			ok = (e == c if bit is None else e == 'Invalid argument' and not left) and (0 in sn or bit == 0) and (not again or bit is None or e2 == c) and x == y == 'right' and st.startswith(CLEAN) and u == u2 == 'ok'
			note('  %s%s: write of cluster %d: %s, the hook is %s, the branch for a frame that starts in the segment before was %s; the same write again: %s; fsync %s; read %s, umount %s, %s; after a new mount read %s' % (
				'' if ok else 'BAD ', what, v, 'ok' if e == c else e, 'still set' if left else 'used up' if bit is not None else 'not set', 'taken' if 0 in sn else 'NOT taken', 'ok' if e2 == c else e2, ef, x, u, st, y))
			dmesg(BADMSG, 6)
	sh('rm -f %s.0' % IMG)

def s_hrp():
	"""The returns of ni_reparse_tag() without a tag: the entry in $Reparse has to go with the file all the same."""
	if not hooks():
		note('  no hooks in this kernel'); return
	BR = {1: 'resident tag read', 2: 'resident data too short', 3: 'non-resident, not read', 4: 'non-resident tag read', 5: 'non-resident, the read fails'}
	for n, bits in ((10, ((None, 'no hook'), (2, 'the resident data is shorter than a tag'))),
			(1000, ((None, 'no hook'), (3, 'the attribute does not begin at 0 or has less than 4 valid bytes'), (4, 'the tag cannot be read from the disk')))):
		for bit, what in bits:
			fresh('64M'); mnt(); os.symlink('a' * n, M + '/l'); os.symlink('b' * n, M + '/keep'); os.sync(); um(); a = rindex.check(IMG); mnt(); seen()
			if bit is not None:
				hset(bit)
			r = err(lambda: os.unlink(M + '/l')); os.sync(); ex = os.path.lexists(M + '/l'); u = tryum(); left = hget(); sn = seen(); b = rindex.check(IMG); st = d.st()
			mnt(); k = err(lambda: os.readlink(M + '/keep')); ex2 = os.path.lexists(M + '/l'); um()
			ok = r == 'ok' and not ex and not ex2 and not left and 'entries without a file 0 ' in b and 'files without an entry 0 ' in b and st.startswith(CLEAN) and k == 'b' * n and u == 'ok'
			note('  %ssymlink of %d characters, %s: unlink %s, the hook is %s, taken: %s; before: %s; after: %s; the link is %s; the other link reads %s; umount %s; %s' % (
				'' if ok else 'BAD ', n, what, r, 'still set' if left else 'used up' if bit is not None else 'not set', [BR.get(i, i) for i in sn], a, b, 'still there' if ex or ex2 else 'gone', 'right' if k == 'b' * n else k, u, st))
			dmesg(BADMSG, 6)

def s_hnc():
	"""ni_fname_name() has seen the name in another case, and then the list of attributes cannot be followed."""
	if not hooks():
		note('  no hooks in this kernel'); return
	for bit in (None, 5):
		fresh('64M'); run(PLAIN); put(M + '/File', b'the file'); run('umount ' + M); run(NOCASE); seen()
		if bit is not None:
			hset(bit)
		r = err(lambda: os.unlink(M + '/file')); left = hget(); os.sync(); u = tryum(); run(PLAIN.replace('-o loop', '-o loop,force')); names = sorted(n for n in os.listdir(M) if n[0] != '$' and n != 'System Volume Information'); dat = k7.rd(M + '/File'); run('umount ' + M)
		rec = ondisk(['File']); fix = sh('ntfsfix -n %s' % IMG, True)
		note('  %s: unlink of "file" where the record has "File": %s, the hook is %s; umount %s; without nocase the directory has %s, File reads %s; a record in use with the name File: %s; %s; ntfsfix -n: rc %d' % (
			'no hook' if bit is None else 'the list ends in an error', r, 'still set' if left else 'used up' if bit is not None else 'not set', u, names, dat, 'yes' if rec else 'no', d.st(), fix.returncode))
		dmesg(BADMSG, 6)

def s_hcs():
	"""attr_check_segments() when the entry behind the last segment has no attribute."""
	if not hooks():
		note('  no hooks in this kernel'); return
	for op, mode in (('collapse', d.COLLAPSE), ('punch', d.KEEP | d.PUNCH)):
		for bit in (None, 7):
			want = bytes(border_file()); s0 = segs('f'); mnt('sparse'); p = M + '/f'; fd = os.open(p, os.O_RDWR)
			if bit is not None:
				hset(bit)
			r = err(lambda: d.falloc(fd, mode, 32 * C, 16 * C)); left = hget(); os.close(fd)
			exp = want if r != 'ok' else want[:32 * C] + want[48 * C:] if op == 'collapse' else want[:32 * C] + bytes(16 * C) + want[48 * C:]
			def rd():
				q = err(lambda: open(p, 'rb').read())
				return q if isinstance(q, str) else 'as expected' if q == exp else 'as before' if q == want else 'WRONG, %d bytes' % len(q)
			x = rd(); os.sync(); u = tryum(); st = d.st(); mnt('sparse,force'); y = rd(); um()
			note('  %s of 16 clusters in a file of %d segments, %s: %s, the hook is %s; read %s; umount %s; %s; after a new mount read %s' % (
				op, len(s0), 'no hook' if bit is None else 'the entry behind the last segment has no attribute', r, 'still set' if left else 'used up' if bit is not None else 'not set', x, u, st, y))
			dmesg(BADMSG, 6)

def s_haf():
	"""attr_allocate_frame() when a segment cannot be removed: a compressed file of ntfs-3g with many segments, each frame written again with data that does not compress."""
	haf(False)

def s_haf2():
	"""The same with a file that ntfs3 wrote into a compressed directory."""
	haf(True)

def s_naf2():
	"""The same without the hook: every frame is written again and read back."""
	haf(True, False)

def haf(by3, hook=True):
	if hook and not hooks():
		note('  no hooks in this kernel'); return
	fresh('128M'); g_opt('compression'); os.mkdir(M + '/d'); sh('setfattr -h -v 0x00080000 -n system.ntfs_attrib %s/d' % M); p = M + '/d/f'
	fr = 16 * C; n = 300; want = []
	if by3:
		g3um(); mnt()
	with open(p, 'wb', 0) as f, open(M + '/d/g', 'wb', 0) as g:	# the two files grow in turn
		for i in range(n):
			b = b''.join(b'%06d text %d ' % (i, k // 40) for k in range(6000))[:fr - 5000] + A[i * 5000 % (1 << 20):][:5000]; f.write(b); g.write(b); want.append(b)
			if by3:
				os.fsync(f.fileno()); os.fsync(g.fileno())
	if by3:
		um()
	else:
		g3um()
	s0 = segs('f'); mnt(); hook and (seen(), hset(6)); fd = os.open(p, os.O_RDWR); hit = None; errs = []
	for i in range(n):
		b = B[i * 13 % 4096:][:fr]; e = err(lambda: os.pwrite(fd, b, i * fr)); e2 = err(lambda: os.fsync(fd))
		if hook and not hget():
			hit = (i, 'ok' if e == fr else e, e2); break
		if e != fr or e2 != 'ok':
			errs.append((i, e, e2))
		want[i] = b
	os.close(fd); sn = seen() if hook else []
	def rd():
		q = err(lambda: open(p, 'rb').read())
		if isinstance(q, str):
			return q
		bad = [i for i in range(n) if q[i * fr:][:fr] != want[i] and not (hit and i == hit[0])]
		return 'right but for the frame of the failure' if not bad else '%d frames wrong, first %s' % (len(bad), bad[:4])
	x = rd(); os.sync(); u = tryum(); st = d.st(); s1 = segs('f'); mnt('force'); y = rd(); um()
	note('  compressed file of %d frames in %d segments; with the hook set, each frame written again: %s; the loop that removes a segment was %s; read %s; umount %s; %s; after a new mount read %s' % (
		n, len(s0), ('the hook was used at frame %d: write %s, fsync %s' % hit if hit else 'the hook is still set after all frames') if hook else 'no hook, errors %s, then %d segments' % (errs[:4], len(s1)), ('reached' if 6 in sn else 'not reached') if hook else 'not watched', x, u, st, y))
	dmesg(BADMSG, 8)

def s_g3c():
	"""A compressed file that ntfs-3g wrote, read by this kernel: one made alone, one that grew in turn with another file."""
	fr = 16 * C
	for n, two in ((300, False), (40, True), (300, True)):
		fresh('128M'); g_opt('compression'); os.mkdir(M + '/d'); sh('setfattr -h -v 0x00080000 -n system.ntfs_attrib %s/d' % M); p = M + '/d/f'; want = b''
		with open(p, 'wb', 0) as f, open(M + '/d/g', 'wb', 0) as g:
			for i in range(n):
				b = b''.join(b'%06d text %d ' % (i, k // 40) for k in range(6000))[:fr - 5000] + A[i * 5000 % (1 << 20):][:5000]; f.write(b); want += b
				if two:
					g.write(b)
		g3um(); s0 = segs('f'); mnt()
		q = err(lambda: open(p, 'rb').read()); u = tryum()
		note('  ntfs-3g wrote a compressed file of %d frames%s, %d segments: read %s; umount %s' % (
			n, ', in turn with another file' if two else '', len(s0), q if isinstance(q, str) else 'right' if q == want else 'WRONG, %d bytes' % len(q), u))
		dmesg(BADMSG, 6)

def seg_why(v, x):
	"""Which check of mi_enum_attr() refuses this non-resident attribute record, read from the code of the master."""
	asize = len(x); flags, = struct.unpack_from('<H', x, 12); ext = flags & 0x80ff; ro, cu = struct.unpack_from('<HB', x, 0x20); svcn, evcn = struct.unpack_from('<QQ', x, 0x10)
	alloc, data, valid = struct.unpack_from('<QQQ', x, 0x28); w = []; m = v.cs - 1
	asize < 0x40 and w.append('asize < SIZEOF_NONRESIDENT'); ro > asize and w.append('run_off > asize')
	svcn > (evcn + 1) % (1 << 64) and w.append('svcn > evcn + 1'); valid > data and w.append('valid_size > data_size'); data > alloc and w.append('data_size > alloc_size'); alloc & m and w.append('alloc_size not on a cluster')
	if not svcn and ext:
		if asize < 0x48:
			w.append('asize < SIZEOF_NONRESIDENT_EX')
		else:
			tot, = struct.unpack_from('<Q', x, 0x40); tot & m and w.append('total_size not on a cluster'); tot > alloc and w.append('total_size > alloc_size')
	else:
		cu and w.append('c_unit set in a record that is not the first of a sparse or compressed attribute'); alloc > os.path.getsize(IMG) and w.append('alloc_size > volume')
	return 'size %d, flags %#x, run_off %#x, c_unit %d, vcn %d..%d, alloc %d, data %d, valid %d%s: %s' % (
		asize, flags, ro, cu, svcn, evcn if evcn < 1 << 63 else -1, alloc, data, valid, ', total %d' % struct.unpack_from('<Q', x, 0x40)[0] if ro >= 0x48 else '', '; '.join(w) or 'passes')

def seg_dump(what):
	"""The headers of all $DATA with several segments on the image, then what ntfs3 reads."""
	v = Vol(IMG); base = {}; names = {}
	for r in range(sum(l for _, _, l in v.runs) * v.cs // v.rs):
		try:
			q = v.rec(r)
		except SystemExit:
			break
		if q[:4] != b'FILE' or not q[0x16] & 1:
			continue
		b = struct.unpack_from('<Q', q, 0x20)[0] & 0xffffffffffff or r
		for t in attrs(q):
			x = t['raw']
			if t['type'] == 0x30 and not t['nonres']:
				names[r] = t['data'][0x42:0x42 + 2 * t['data'][0x40]].decode('utf-16le', 'replace')
			if t['nonres'] and t['type'] == 0x80:
				o = struct.unpack_from('<H', x, 10)[0]; base.setdefault((b, bytes(x[o:o + 2 * x[9]])), []).append((r, x))
	v2 = v; n = 0
	for (b, nm), l in sorted(base.items()):
		if len(l) < 2:
			continue
		n += 1; l.sort(key=lambda t: struct.unpack_from('<Q', t[1], 0x10)[0])
		note('  %s: record %d (%s)%s, %d segments' % (what, b, names.get(b, '?'), ' stream ' + nm.decode('utf-16le') if nm else '', len(l)))
		for r, x in l[:3] + l[-1:] if len(l) > 4 else l:
			note('    in record %d: %s' % (r, seg_why(v2, x)))
	v.f.close(); n or note('  %s: no $DATA with several segments' % what)
	mnt('force'); bad = {}; ok = 0
	for d_, _, fs in os.walk(M):
		for f in fs:
			e = err(lambda: len(open(os.path.join(d_, f), 'rb').read()))
			if isinstance(e, str):
				bad[os.path.join(d_, f)[len(M):]] = e
			else:
				ok += 1
	u = tryum(); note('  %s: ntfs3 read %d files, failed on %s; umount %s' % (what, ok, bad or 'none', u)); dmesg(BADMSG, 6)

def s_seghdr():
	"""What is in the attribute records of a compressed file with several segments, written by ntfs-3g and by Windows, and does ntfs3 read it?"""
	fr = 16 * C
	fresh('128M'); g_opt('compression'); os.mkdir(M + '/d'); sh('setfattr -h -v 0x00080000 -n system.ntfs_attrib %s/d' % M)
	with open(M + '/d/f', 'wb', 0) as f:
		for i in range(300):
			f.write(b''.join(b'%06d text %d ' % (i, k // 40) for k in range(6000))[:fr - 5000] + A[i * 5000 % (1 << 20):][:5000])
	g3um(); seg_dump('ntfs-3g, compressed, 300 frames')
	for n in sorted(glob.glob(OUT + '/win-*.raw')):
		sh('cp --sparse=always %s %s; truncate -s +4096 %s' % (n, IMG, IMG)); seg_dump('Windows, ' + os.path.basename(n)[4:-4])

def s_wlinksg3():
	"""A compressed file of several segments that ntfs-3g wrote on a volume of Windows, kept as ntfs-3g left it for Windows to read and check."""
	import hashlib
	src = OUT + '/win-links.raw'
	if not os.path.exists(src):
		note('  no volume from Windows'); return
	fr = 16 * C; sh('cp --sparse=always %s %s' % (src, IMG)); g_opt('compression'); os.mkdir(M + '/d'); sh('setfattr -h -v 0x00080000 -n system.ntfs_attrib %s/d' % M); h = hashlib.sha256(); n = 0
	with open(M + '/d/f', 'wb', 0) as f:
		for i in range(300):
			b = b''.join(b'%06d text %d ' % (i, k // 40) for k in range(6000))[:fr - 5000] + A[i * 5000 % (1 << 20):][:5000]; f.write(b); h.update(b); n += len(b)
	g3um(); sh('cp --sparse=always %s %s/back-g3c-%s.raw' % (IMG, OUT, kname))
	note('  d/f: %d bytes, sha256 %s' % (n, h.hexdigest().upper())); seg_dump('ntfs-3g on the volume of Windows, compressed, 300 frames')

def s_junrm():
	"""rmdir() and unlink() of a link to a directory that someone else made: junctions and directory symlinks of Windows, and a junction set through ntfs-3g."""
	import stat
	def go(what, names):
		before = '%s %s' % (rindex.check(IMG), rindex.tags(IMG)); mnt('force')
		for n in names:
			p = M + '/' + n
			try:
				m = os.lstat(p).st_mode; t = 'symlink' if stat.S_ISLNK(m) else 'directory' if stat.S_ISDIR(m) else 'file'
			except OSError as e:
				note('  %s: %s: lstat %s' % (what, n, e.strerror)); continue
			r = err(lambda: os.rmdir(p)); u = err(lambda: os.unlink(p)) if r != 'ok' else '-'
			note('  %s: %s is a %s; rmdir: %s; unlink: %s; still there: %s' % (what, n, t, r, u, os.path.lexists(p)))
		u = tryum(); note('  %s: umount %s; %s; $Reparse before: %s; after: %s %s' % (what, u, d.st(), before, rindex.check(IMG), rindex.tags(IMG))); dmesg(BADMSG, 6)
	src = OUT + '/win-links.raw'
	if os.path.exists(src):
		sh('cp --sparse=always %s %s' % (src, IMG)); go('Windows', ['links/' + n for n in ('junc', 'mjunc', 'dsym', 'rdsym', 'fsym')])
	else:
		note('  no volume from Windows')
	fresh('64M'); g3(); os.mkdir(M + '/sub'); os.mkdir(M + '/j0'); os.symlink('sub', M + '/g0')
	sn = '\\??\\C:\\sub'.encode('utf-16-le'); pn = 'C:\\sub'.encode('utf-16-le')
	b = struct.pack('<HHHH', 0, len(sn), len(sn) + 2, len(pn)) + sn + bytes(2) + pn + bytes(2)
	sh('setfattr -h -n system.ntfs_reparse_data -v 0x%s %s/j0' % ((struct.pack('<IHH', 0xA0000003, len(b), 0) + b).hex(), M)); g3um()
	go('ntfs-3g', ['j0', 'g0'])

def s_negd():
	"""With nocase, two names that differ only in case: remove one, then use the other."""
	def others():
		return sorted(n for n in os.listdir(M) if n[0] != '$' and n != 'System Volume Information')
	for gone, kept in (('a', 'A'), ('A', 'a')):
		fresh('64M'); run(PLAIN); put(M + '/a', b'the file a'); put(M + '/A', b'the file A'); run('umount ' + M); run(NOCASE)
		r = err(lambda: os.unlink(M + '/' + gone)); r1 = k7.rd(M + '/' + kept)
		def wr():
			fd = os.open(M + '/' + kept, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644); os.write(fd, b'new data'); os.close(fd)
		r2 = err(wr); now = others(); os.sync(); u = tryum(); run(PLAIN.replace('-o loop', '-o loop,force')); o = {n: k7.rd(M + '/' + n) for n in others()}; run('umount ' + M)
		bad = r != 'ok' or r1 != 'the file ' + kept or r2 != 'ok' or o != {kept: 'new data'}
		note('  %sfiles a and A, with nocase: rm %s: %s; then read %s: %s; write to %s with O_CREAT: %s; names %s; umount %s; without nocase %s; %s' % ('BAD ' if bad else '', gone, r, kept, r1, kept, r2, now, u, o, d.st())); dmesg(BADMSG, 6)
	for gone, kept in (('d', 'D'), ('D', 'd')):
		fresh('64M'); run(PLAIN); os.mkdir(M + '/d'); os.mkdir(M + '/D'); put(M + '/%s/in' % kept, b'inside'); run('umount ' + M); run(NOCASE)
		r = err(lambda: os.rmdir(M + '/' + gone)); r1 = err(lambda: sorted(os.listdir(M + '/' + kept))); r2 = err(lambda: os.mkdir(M + '/' + kept)); now = others(); os.sync(); u = tryum(); run(PLAIN.replace('-o loop', '-o loop,force')); o = {n: err(lambda: sorted(os.listdir(M + '/' + n))) for n in others()}; run('umount ' + M)
		bad = r != 'ok' or r1 != ['in'] or r2 != 'File exists' or o != {kept: ['in']}
		note('  %sdirectories d and D, with nocase: rmdir %s: %s; then ls %s: %s; mkdir %s: %s; names %s; umount %s; without nocase %s; %s' % ('BAD ' if bad else '', gone, r, kept, r1, kept, r2, now, u, o, d.st())); dmesg(BADMSG, 6)

def rec_state(name):
	"""Free bytes of the base record, the bytes for the mapping pairs of $DATA and its runs, and whether there is an attribute list."""
	v = Vol(IMG); n, b = base_of(v, name); v.f.close(); used, size = struct.unpack_from('<II', b, 0x18); at = attrs(b)
	da = [t for t in at if t['type'] == 0x80 and not t['raw'][9]]; x = da[0]['raw'] if da else b''
	nonres = bool(da and da[0]['nonres'])
	return {'free': size - used, 'list': any(t['type'] == 0x20 for t in at), 'sparse': bool(nonres and struct.unpack_from('<H', x, 0x0c)[0] & 0x8000), 'pairs': len(x) - struct.unpack_from('<H', x, 0x20)[0] if nonres else None, 'runs': [(l, n_) for _, l, n_ in d.runs(x)][:3] if nonres else None}

def room(how, opt, sparse=False, hook=None):
	"""A file grows again when its record is full and its mapping pairs have 8 bytes: clusters of 512 bytes, and the only free run is above LCN 2^23, which takes 4 bytes."""
	p = M + '/v'
	for kind in ('one run', 'three runs'):
		k7.CL = '-c 512'; fresh('6G'); k7.CL = ''; mnt('sparse' if sparse else '')
		with open(p, 'wb', 0) as f, open(M + '/x', 'wb', 0) as g:
			for i in range(1 if kind == 'one run' else 3):
				f.write(A[:4096]); os.fsync(f.fileno()); g.write(A[:4096]); os.fsync(g.fileno())
		os.sync(); um(); s0 = rec_state('v'); mnt()
		os.truncate(p, 0); os.sync(); um(); s1 = rec_state('v'); mnt(); free = s1['free']; i = 0; rl = []
		while free > 600:
			rl.append(err(lambda: os.link(p, '%s/L%02d%s' % (M, i, 'x' * 97)))); free -= 296; i += 1
		if free >= 96:
			rl.append(err(lambda: os.link(p, '%s/L%02d%s' % (M, i, 'y' * ((free - 90) // 2 - 3)))))
		n = 0	# fill the volume, then free one piece of 64 MiB that lies above LCN 2^23
		for size in (64 << 20, 1 << 20, 1 << 16):
			while True:
				fd = os.open('%s/pad%03d' % (M, n), os.O_WRONLY | os.O_CREAT); r = err(lambda: d.falloc(fd, 0, 0, size)); os.close(fd)
				if r != 'ok':
					os.unlink('%s/pad%03d' % (M, n)); break
				n += 1
		os.sync(); um(); s2 = rec_state('v'); high = None
		for j in range(n):
			q = rec_state('pad%03d' % j)
			if q['runs'] and len(q['runs']) == 1 and q['runs'][0][1] == (64 << 20) // 512 and q['runs'][0][0] >= 1 << 23:
				high = (j, q['runs'][0][0]); break
		if not high:
			note('  %s: no piece of 64 MiB in one run above LCN 2^23 among %d' % (kind, n)); continue
		mnt(opt); os.unlink('%s/pad%03d' % (M, high[0]))
		fd = os.open(p, os.O_WRONLY); want = A[:1 << 20] * 17
		def op():
			if how == 'fallocate':
				return err(lambda: d.falloc(fd, 0, 0, 17 << 20))
			os.lseek(fd, 0, 0)
			return err(lambda: None if os.write(fd, want) == len(want) else 'short')
		if hook is not None:
			seen(); hset(hook)
		r = op()
		if hook is not None:
			r = '%s with the hook, which is %s, the short first run was %s; the file is %s; then once more: %s' % (r, 'still set' if hget() else 'used up', 'taken' if 8 in seen() else 'not taken', err(lambda: 'there, %d bytes' % os.fstat(fd).st_size), op())
			open(HP + 'hook', 'w').write('0')
		r2 = err(lambda: os.fsync(fd)); r3 = err(lambda: os.close(fd)); sz = err(lambda: os.stat(p).st_size); err(os.sync); u = tryum(); s3 = rec_state('v'); st = d.st(); mnt('force'); got = err(lambda: open(p, 'rb').read()); um()
		rd = got if isinstance(got, str) else 'nothing' if not got else 'right' if got == want else 'zeroes' if not got.strip(bytes(1)) else 'WRONG'; n2 = len(got) if isinstance(got, bytes) else 0
		lost = how != 'fallocate' and r == 'ok' and rd != 'right' or 'marked but unused 0' not in st
		note('  %sthe file had %s (%s bytes for the mapping pairs); after truncate to 0: %s; links to fill the record: %s; then %s; the volume filled with %d files, the one at LCN %d removed; %s of 17 MiB%s: %s, fsync %s, close %s, size %s; then %s; umount %s; %s; after a new mount %d bytes, %s' % (
			'BAD ' if lost else '', kind, s0['pairs'], s1, sorted(set(rl)), s2, n, high[1], how, ' with -o ' + opt if opt else '', r, r2, r3, sz, s3, u, st, n2, rd)); dmesg(BADMSG, 6)

def s_room():
	"""A file grows again when its record is full and its mapping pairs have 8 bytes: clusters of 512 bytes, and the only free run is above LCN 2^23, which takes 4 bytes."""
	room('fallocate', '')

def s_rooms():
	"""The same for a sparse file, where a hole is filled: write() and fallocate()."""
	room('write', 'sparse', True); room('fallocate', 'sparse', True)

def s_hund():
	"""The way back when the rest of the runs finds no new segment: ni_insert_nonresident() fails once for a file that had no clusters, and ni_create_attr_list() once for a sparse one."""
	if not hooks():
		note('  no hooks in this kernel'); return
	room('fallocate', '', False, 8); room('write', 'sparse', True, 11)

def s_hdc():
	"""With nocase, ntfs_d_compare() cannot compare two names for a while: a name is made beside an older negative dentry in the other case, and then that one is made too."""
	if not hooks():
		note('  no hooks in this kernel'); return
	lo, up = '\u00e9t\u00e9', '\u00c9T\u00c9'
	def mk(n):
		return err(lambda: os.close(os.open(M + '/' + n, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)))
	for what in ('create', 'link', 'rename'):
		fresh('64M'); run(NOCASE); put(M + '/src', b'src'); s0 = err(lambda: os.stat(M + '/' + up) and None)
		hset(9); r1 = mk(lo)
		if what == 'create':
			r2 = mk(up)
		elif what == 'link':
			r2 = err(lambda: os.link(M + '/src', M + '/' + up))
		else:
			r2 = err(lambda: os.rename(M + '/src', M + '/' + up))
		open(HP + 'hook', 'w').write('0')
		names = sorted(n for n in os.listdir(M) if n[0] != '$' and n != 'System Volume Information'); u = tryum(); two = lo in names and up in names
		note('  %sstat %s: %s; then, while the names cannot be compared: create %s: %s; %s %s: %s; names %s; umount %s; %s' % ('BAD ' if two else '', ascii(up), s0, ascii(lo), r1, what, ascii(up), r2, ascii(names), u, d.st())); dmesg(BADMSG, 6)

def s_hperm():
	"""symlink() to a directory when the permission to search the directory cannot be read."""
	if not hooks():
		note('  no hooks in this kernel'); return
	for bit in (None, 10):
		fresh('64M'); mnt(); os.mkdir(M + '/sub')
		if bit is not None:
			hset(bit)
		r = err(lambda: os.symlink('sub', M + '/l')); left = hget(); ex = os.path.lexists(M + '/l'); os.sync(); um(); k = ondisk(['l'])
		note('  %s: symlink to sub: %s, the hook is %s; the link is %s, a %s; %s' % ('no hook' if bit is None else 'inode_permission() returns EIO', r, 'still set' if left else 'used up' if bit is not None else 'not set', 'there' if ex else 'not there', k.get('l'), d.st())); dmesg(BADMSG, 4)

def s_dhandle():
	"""readlink() of a symlink to a path on a drive through a file handle, after a new mount: its dentry is not connected to the root."""
	import ctypes
	libc = ctypes.CDLL(None, use_errno=True)
	class FH(ctypes.Structure):
		_fields_ = [('bytes', ctypes.c_uint), ('type', ctypes.c_int), ('h', ctypes.c_ubyte * 128)]
	for opt in ('', 'ads=0', 'ads=0,native_symlink=rel'):
		fresh('64M'); mnt(opt); shown = sh("grep ' %s ' /proc/mounts | cut -d' ' -f4" % M, True).stdout.strip(); os.makedirs(M + '/a/b'); os.mkdir(M + '/tgt'); put(M + '/tgt/f', b'in tgt'); q = M + '/a/b/l'
		mk = err(lambda: os.symlink('C:/tgt/f', q)); byname = err(lambda: os.readlink(q)); fh = FH(); fh.bytes = 128; mid = ctypes.c_int()
		if libc.name_to_handle_at(-100, q.encode(), ctypes.byref(fh), ctypes.byref(mid), 0):
			note('  -o %s: name_to_handle_at: %s' % (opt, os.strerror(ctypes.get_errno()))); um(); continue
		um(); mnt(opt); mfd = os.open(M, os.O_RDONLY); fd = libc.open_by_handle_at(mfd, ctypes.byref(fh), os.O_PATH | os.O_NOFOLLOW)
		if fd < 0:
			res = 'open_by_handle_at: ' + os.strerror(ctypes.get_errno())
		else:
			buf = ctypes.create_string_buffer(4096); n = libc.readlinkat(fd, b'', buf, 4096)
			res = repr(buf.raw[:n].decode()) if n >= 0 else os.strerror(ctypes.get_errno()); os.close(fd)
		os.close(mfd); after = err(lambda: os.readlink(q)); thru = err(lambda: open(q, 'rb').read().decode()); um()
		note('  -o %s (shown: %s): symlink to C:/tgt/f at a/b/l: %s; readlink by name %r; after a new mount, readlink through a file handle: %s; then by name %r, read through it: %s' % (opt or '(nothing more)', shown, mk, byname, res, after, thru)); dmesg(BADMSG, 4)

def s_relsub():
	"""Symlinks whose print name is empty, set through ntfs-3g: a relative one and one to a path on a drive. lstat() and readlink()."""
	fresh('64M'); g3(); os.mkdir(M + '/sub'); put(M + '/sub/f', b'in sub')
	for n, sub, flags in (('rel', 'sub\\f', 1), ('abs', '\\??\\C:\\sub\\f', 0)):
		put(M + '/' + n, b''); sn = sub.encode('utf-16-le'); b = struct.pack('<HHHHI', 0, len(sn), len(sn), 0, flags) + sn
		sh('setfattr -h -n system.ntfs_reparse_data -v 0x%s %s/%s' % ((struct.pack('<IHH', 0xA000000C, len(b), 0) + b).hex(), M, n))
	g3um()
	for opt in ('', 'native_symlink=rel'):
		mnt(opt)
		for n in ('rel', 'abs'):
			q = M + '/' + n; ls = err(lambda: os.lstat(q).st_size); t = err(lambda: os.readlink(q)); f = err(lambda: open(q, 'rb').read(20).decode())
			note('  %s-o %s: %s: lstat size %s, readlink %r (%d characters), through it %s' % ('' if ls == len(t) or (opt and n == 'abs') else 'BAD ', opt or '(nothing more)', n, ls, t, len(t), f))
		um()
	note('  ' + d.st()); dmesg(BADMSG, 6)

def s_dcolon():
	"""With ads, a symlink to a directory whose name begins or ends with a colon, and one to a stream."""
	for opt in ('ads', 'ads=0'):
		fresh('64M'); mnt(opt); T = ['d:', ':d', 'sub/d:', 'dd:', 'f:s']; os.mkdir(M + '/sub'); put(M + '/f', b'f')
		mkd = [err(lambda: os.mkdir(M + '/' + x)) for x in T[:4]]
		mk = [err(lambda: os.symlink(x, '%s/l%d' % (M, i))) for i, x in enumerate(T)]; os.sync(); um(); od = ondisk(['l%d' % i for i in range(len(T))])
		note('  -o %s: mkdir %s: %s' % (opt or '(nothing more)', T[:4], mkd))
		for i, x in enumerate(T):
			note('  -o %s: symlink to %r: %s, made as a %s' % (opt or '(nothing more)', x, mk[i], od.get('l%d' % i)))
		note('  ' + d.st()); dmesg(BADMSG, 6)

def s_roomw():
	"""The same with write(): with and without delalloc. Is data lost after a write that returned no error?"""
	room('write', ''); room('write', 'delalloc')

def s_ncrem():
	"""nocase switched on or off by a remount: can a name be made next to the same name in the other case, and is a name still found in the other case?"""
	def opt():
		return 'nocase' in [l.split()[3] for l in open('/proc/mounts') if l.split()[1] == M][0].split(',')
	def mk(n):
		return err(lambda: os.close(os.open(M + '/' + n, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)))
	def st(n):
		return err(lambda: os.stat(M + '/' + n) and None)
	for first, then in (('', 'nocase'), ('nocase', 'nocase'), ('nocase', 'rw'), ('', 'rw')):
		fresh('64M'); mnt(first); o0 = opt(); put(M + '/Old', b'old'); p0 = st('old'); sh('mount -o remount,%s %s' % (then, M)); o1 = opt()
		s1 = st('a'); r1 = mk('A'); r2 = mk('a'); r3 = err(lambda: os.mkdir(M + '/B')); s2 = st('b'); p1 = st('old'); p2 = st('OLD')
		put(M + '/Gone', b'gone'); g0 = st('Gone'); g1 = st('gone'); g2 = err(lambda: os.unlink(M + '/gone')); g3 = st('Gone'); g4 = err(lambda: open(M + '/Gone', 'rb').read().decode())
		names = sorted(n for n in os.listdir(M) if n[0] != '$' and n != 'System Volume Information'); u = tryum(); two = 'a' in names and 'A' in names
		note('  %smounted with "%s" (nocase in /proc/mounts: %s), stat old: %s; then remount,%s (nocase: %s): stat a: %s; create A: %s; create a with O_EXCL: %s; mkdir B: %s; stat b: %s; stat old: %s; stat OLD: %s; a new file Gone: stat Gone: %s, stat gone: %s, unlink gone: %s, then stat Gone: %s, read Gone: %s; names %s; umount %s; %s' % (
			'BAD ' if two and o1 else '', first or 'no option', o0, p0, then, o1, s1, r1, r2, r3, s2, p1, p2, g0, g1, g2, g3, g4, names, u, d.st())); dmesg(BADMSG, 4)

def s_ncmsg():
	"""What a remount says when it asks for nocase, by mount(8) and by mount(2), and when it does not ask."""
	import ctypes
	libc = ctypes.CDLL(None, use_errno=True)
	def opt():
		return 'nocase' in [l.split()[3] for l in open('/proc/mounts') if l.split()[1] == M][0].split(',')
	def raw(data):
		r = libc.mount(b'none', M.encode(), None, 32, data.encode() if data is not None else None)
		return 'ok' if r == 0 else os.strerror(ctypes.get_errno())
	for first, how, arg in (('', 'mount(8)', 'nocase'), ('nocase', 'mount(8)', 'nocase'), ('nocase', 'mount(8)', 'rw'), ('', 'mount(8)', 'rw'),
			('', 'mount(2)', 'nocase'), ('nocase', 'mount(2)', 'nocase'), ('nocase', 'mount(2)', None), ('nocase', 'mount(2)', 'discard'), ('', 'mount(2)', None)):
		fresh('64M'); mnt(first); o0 = opt(); sh('dmesg -C')
		if how == 'mount(8)':
			r = sh('mount -o remount,%s %s' % (arg, M), True); res = 'exit %d, it printed %r' % (r.returncode, (r.stdout + r.stderr).strip())
		else:
			res = raw(arg)
		o1 = opt(); k = [l.split('] ', 1)[-1] for l in sh('dmesg', True).stdout.splitlines() if 'nocase' in l]; u = tryum()
		note('  mounted with "%s" (nocase: %s); remount by %s with %s: %s; nocase then: %s; kernel log: %s; umount %s' % (first or 'no option', o0, how, repr(arg), res, o1, k or 'nothing about nocase', u))

def s_lnk():
	"""link() on a symlink to a directory and on one to a file."""
	fresh('64M'); mnt(); os.mkdir(M + '/sub'); put(M + '/f', b'f'); os.symlink('sub', M + '/l'); os.symlink('f', M + '/lf'); r = {}
	for n in ('l', 'lf'):
		r[n] = err(lambda: os.link(M + '/' + n, M + '/' + n + '2', follow_symlinks=False))
	os.sync(); um(); k = ondisk(['l', 'lf'])
	note('  ln -s sub l; ln -s f lf; then ln -P l l2: %s; ln -P lf lf2: %s; the records are %s; %s' % (r['l'], r['lf'], k, d.st())); dmesg(BADMSG, 4)

def s_optrace():
	"""readlink() and symlink() while the mount options are replaced by a remount, 40 s."""
	fresh('64M'); mnt(); os.mkdir(M + '/sub'); os.symlink('C:/x', M + '/abs'); stop = time.time() + 40; cnt = {}
	def loop(name, fn):
		n = 0
		while time.time() < stop:
			err(fn); n += 1
		cnt[name] = n
	def mk():
		os.symlink('sub', M + '/t'); os.unlink(M + '/t')
	def rm():
		sh('mount -o remount,native_symlink=rel %s; mount -o remount,native_symlink=raw %s; mount -o remount,noads %s; mount -o remount,ads %s' % (M, M, M, M), True)
	th = [threading.Thread(target=loop, args=a) for a in (('readlink', lambda: os.readlink(M + '/abs')), ('readlink 2', lambda: os.readlink(M + '/abs')), ('symlink', mk), ('remount', rm))]
	[t.start() for t in th]; [t.join() for t in th]; um()
	note('  40 s: %s; %s' % (sorted(cnt.items()), d.st())); dmesg(BADMSG, 12)

def s_unc():
	"""Links from Windows whose print name is empty or has a prefix: a volume mount point, UNC names, a long path."""
	src = OUT + '/win-nt.raw'
	if not os.path.exists(src):
		note('  no volume from Windows'); return
	for opt in ('', 'native_symlink=rel'):
		sh('cp --sparse=always %s %s' % (src, IMG)); r = sh('mount -t ntfs3 -o loop%s %s %s' % (',' + opt if opt else '', IMG, M), True)
		if r.returncode:
			note('  -o %s: mount fails: %s' % (opt, r.stderr.strip())); continue
		sh('dmesg -C'); L = M + '/nt'
		for n in sorted(os.listdir(L)):
			q = L + '/' + n; ls = err(lambda: os.lstat(q).st_size); t = err(lambda: os.readlink(q)); f = err(lambda: sorted(os.listdir(q)) if os.path.isdir(q) else open(q, 'rb').read(20).decode())
			m = sh("dmesg -c | grep -c 'drive separator'", True).stdout.strip()
			note('  -o %s: %s: lstat size %s, readlink %s%s, through it %s; "missing drive separator" in the log %s times' % (opt or '(nothing more)', n, ls, repr(t), ' (%d characters)' % len(t) if t not in ('Invalid argument',) else '', f, m))
		um(); dmesg(BADMSG, 6)

if __name__ == '__main__':
	k7.cur = sys.argv[3]
	for k, v in list(vars(k5).items()) + list(vars(k5.k4).items()) + list(vars(rework).items()) + list(vars(d).items()) + list(vars(k7).items()) + list(vars(k8).items()) + list(globals().items()):
		if k.startswith('s_'):
			setattr(ads, k, v)
	ads.main()
