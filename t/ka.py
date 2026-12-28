#!/usr/bin/env python3
# Data that was written and not yet written out, in the range of a collapse that fails.
#   ka.py <out> <kernel name> <section>...
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ads, k7
from k7 import *

def dirty(what, p, old, off, ln, wo, wl):
	"""Write wl bytes at wo without fsync, collapse ln bytes at off, and read."""
	mnt(); fd = os.open(p, os.O_RDWR); new = B[:wl]; os.pwrite(fd, new, wo); mid = old[:wo] + new + old[wo + wl:]
	r = err(lambda: d.falloc(fd, d.COLLAPSE, off, ln)); os.close(fd); want = mid[:off] + mid[off + ln:] if r == 'ok' else mid
	def state():
		g = err(lambda: open(p, 'rb').read())
		return g if not isinstance(g, bytes) else 'right' if g == want else 'as before the write' if g == old else 'the write is there, the collapse too' if g == mid[:off] + mid[off + ln:] else 'WRONG, %d bytes for %d' % (len(g), len(want))
	a = state(); os.sync(); um(); mnt('force'); b = state(); um(); st = d.st(); bad = (a, b) != ('right', 'right') or not st.startswith(CLEAN)
	note('  %s%s: write of %d bytes at %d, no fsync; collapse of %d bytes at %d: %s; read %s, after a new mount %s; %s' % ('BAD ' if bad else '', what, wl, wo, ln, off, r, a, b, st)); dmesg(BADMSG, 6)

def s_colldirty():
	"""A collapse that fails, over data that is only in the page cache."""
	old = A[:64 * C]
	for what, off, ln, wo, wl in (('a range that is no multiple of the cluster size', 2 * C, 100, 2 * C, 2 * C), ('a start that is no multiple of the cluster size', 2 * C + 512, 2 * C, 3 * C, C),
				       ('a range that ends behind the file', 32 * C, 64 * C, 40 * C, 8 * C), ('a range that works', 2 * C, 2 * C, 2 * C, 4 * C), ('a range that works, the write behind it', 2 * C, 2 * C, 8 * C, C)):
		fresh('64M'); mnt(); put(M + '/f', old); os.sync(); um(); dirty('one segment, ' + what, M + '/f', old, off, ln, wo, wl)
	# several segments: each cluster is a run of its own
	for what in ('all of the first segment', 'all of the first segment and 10 clusters', 'all but one cluster of the first segment', 'no multiple of the cluster size in the first segment'):
		fresh('128M'); mnt()
		with open(M + '/f', 'wb', 0) as f, open(M + '/g', 'wb', 0) as g:
			for i in range(900):
				b = A[(i * C + 7) % (1 << 19):][:C]
				for h in (f, g):
					os.pwrite(h.fileno(), b, i * C); os.fsync(h.fileno())
		old = b''.join(A[(i * C + 7) % (1 << 19):][:C] for i in range(900)); os.sync(); um(); s0 = segs('f')
		if len(s0) < 3:
			note('  only %s' % s0); break
		n = s0[0][1] + 1; off, ln = {'all of the first segment': (0, n * C), 'all of the first segment and 10 clusters': (0, (n + 10) * C), 'all but one cluster of the first segment': (0, (n - 1) * C)}.get(what, (C, 100))
		dirty('%d segments, %s' % (len(s0), what), M + '/f', old, off, ln, 0, 4 * C)

if __name__ == '__main__':
	k7.cur = sys.argv[3]
	for k, v in list(vars(k5).items()) + list(vars(k5.k4).items()) + list(vars(rework).items()) + list(vars(d).items()) + list(vars(k7).items()) + list(globals().items()):
		if k.startswith('s_'):
			setattr(ads, k, v)
	ads.main()
