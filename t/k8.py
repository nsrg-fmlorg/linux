#!/usr/bin/env python3
# Writes into holes of frames at the border of two segments, collapse with a full record,
# and files with several segments that ntfs-3g and Windows have written.
#   k8.py <out> <kernel name> <section>...
import glob, os, struct, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ads, k7, ntfspoke
from k7 import *
T = rework.T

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


def s_colstale():
	"""Collapse the second segment, let another file fill the volume, write to the first file."""
	c = 4096; fresh('128M'); mnt(); p = M + '/f'; want = b''; t0 = time.time(); at = lambda w: print('colstale at %d s: %s' % (time.time() - t0, w), flush=True)
	with open(p, 'wb', 0) as f, open(M + '/g', 'wb', 0) as g:
		for i in range(900):
			b = A[(i * c + 7) % (1 << 19):][:c]
			for h in (f, g):
				h.write(b); os.fsync(h.fileno())
			want += b
			i % 100 or at('wrote %d' % i)
	put(M + '/h', bytes(4 << 20)); at('h')
	os.sync(); um(); s0 = segs('f'); n, n2 = s0[0][1] + 1, s0[1][1] + 1; mnt(); fd = os.open(p, os.O_RDWR); r = err(lambda: d.falloc(fd, d.COLLAPSE, n * c, (n2 - n) * c)); os.close(fd)
	want = want[:n * c] + want[n2 * c:]; k = 0
	with open(M + '/n', 'wb', 0) as f:
		while err(lambda: f.write(struct.pack('<Q', k) * 512)) == c:
			k += 1; k % 2000 or at('filled %d' % k)
	at('full'); os.unlink(M + '/h'); os.sync(); at('sync')
	os.sync(); q = open(p, 'rb').read(); a = [i for i in range(len(want) // c) if q[i * c:][:c] != want[i * c:][:c]]; z = sum(q[i * c:][:c] == q[i * c:][:8] * 512 for i in a)
	fd = os.open(p, os.O_RDWR); w = b'W' * c * (n2 - n); os.pwrite(fd, w, n * c); os.fsync(fd); os.close(fd); want = want[:n * c] + w + want[n2 * c:]; os.sync(); um(); mnt('force')
	q = err(lambda: open(M + '/n', 'rb').read()); bad = [i for i in range(k) if q[i * c:][:c] != struct.pack('<Q', i) * 512]; f = err(lambda: open(p, 'rb').read() == want); um()
	note('  collapse %d..%d: %s; the other file has %d clusters; read: %d clusters wrong, %d of them from the other file; after a write to the first file and a new mount: %d clusters of the other file have changed, the first file is as written: %s; %s' % (n, n2 - 1, r, k, len(a), z, len(bad), f, d.st())); dmesg(BADMSG, 8)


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
	dmesg(BADMSG, 6); res = {}
	for q in s[:-1]:		# the same ranges as holes: the check of the segments is before each of them too
		for a, n in ((q[0], q[1] + 1 - q[0]), (q[1] + 1 - unit, 2 * unit), (q[0] + unit, unit)):
			a = a // unit * unit; n = max(unit, n // unit * unit)
			if (a + n) * c >= len(all):
				continue
			get(); mnt('force'); p = M + '/' + name; fd = os.open(p, os.O_RDWR); e = err(lambda: d.falloc(fd, d.KEEP | d.PUNCH, a * c, n * c)); os.close(fd); w = all[:a * c] + bytes(n * c) + all[(a + n) * c:] if e == 'ok' else all
			x = err(lambda: open(p, 'rb').read() == w); os.sync(); um(); mnt('force'); y = err(lambda: open(p, 'rb').read() == w); um(); v = Vol(IMG); k = v_check(v); v.f.close(); z = sh("dmesg | grep -oE 'ntfs3.*(attr|inode).*' | sort | uniq -c; dmesg -C", True).stdout; z and note('    hole of %d clusters at %d of %d: %s' % (n, a, q[0], z.strip())); t = (e, x, y, k); res[t] = res.get(t, 0) + 1
	note('  %s: %d segments; punch hole, read, read after a new mount, clusters:' % (what, len(s)))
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
	for k, v in list(globals().items()):
		if k.startswith('s_'):
			setattr(ads, k, v)
	ads.main()
