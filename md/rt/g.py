# g.py <phase> [args]: RAID5 of 4 disks grown to 6, crashed on the way, and taken up again
import os, sys, time, random, threading, subprocess, mmap, struct
D = ['/dev/vd' + c for c in 'abcdef']; LOG = '/dev/vdg'; MD = '/dev/md0'; Y = '/sys/block/md0/md/'
CH = 1024; ROWS = 202; N = ROWS * 3 * CH // 8; MIX = N * 8 // CH // 5	# the new row that is partly past the old end
def sh(c, t=300):
	r = subprocess.run(c, shell=True, capture_output=True, text=True, timeout=t); o = (r.stdout + r.stderr).strip()
	print('  $', c, '->', r.returncode, o.replace('\n', ' | ')[:300]); return r.returncode
def rd(f):
	try: return open(Y + f).read().strip()
	except OSError as e: return 'E%d' % e.errno
def wr(f, v):
	try: open(Y + f, 'w').write(str(v)); print('  write', f, v)
	except OSError as e: print('  write', f, v, 'FAILED', e)
def speed(lo, hi):
	open('/proc/sys/dev/raid/speed_limit_min', 'w').write(str(lo)); open('/proc/sys/dev/raid/speed_limit_max', 'w').write(str(hi))
def st(): return ' '.join('%s=%s' % (f, rd(f).replace(' ', '')) for f in 'sync_action sync_completed reshape_position resync_start sync_max array_size'.split()) + ' size=' + open('/sys/block/md0/size').read().strip()
def crash(): print('CRASH', st()); time.sleep(.2); open('/proc/sysrq-trigger', 'w').write('b'); time.sleep(60)
def pat(b, v): return struct.pack('<qq', b, v) * 256
def logged():
	v = {}; d = open(LOG, 'rb').read()
	for i in range(0, len(d), 512):
		m, b, x = struct.unpack_from('<qqq', d, i)
		if m != 0x6d64: break
		v[b] = max(v.get(b, 0), x)
	return v, i
class Writer(threading.Thread):
	stop = False
	def run(s):
		v, off = logged(); fd = os.open(MD, os.O_RDWR | os.O_DIRECT | os.O_DSYNC); lf = os.open(LOG, os.O_WRONLY | os.O_DSYNC); m = mmap.mmap(-1, 4096); s.n = 0; t = int(time.time())
		while not s.stop:
			b = random.randrange(N); x = (t << 20) + s.n; m[:] = pat(b, x); os.pwrite(fd, m, b * 4096)
			os.pwrite(lf, struct.pack('<qqq', 0x6d64, b, x).ljust(512, b'\0'), off); off += 512; s.n += 1; time.sleep(.002)
def verify(w):
	v, _ = logged(); bad = old = 0; first = None; os.sync(); open('/proc/sys/vm/drop_caches', 'w').write('3')
	with open(MD, 'rb') as f:
		for b in range(N):
			d = f.read(4096); n, x = struct.unpack_from('<qq', d) if len(d) == 4096 else (-1, 0)
			if n != b or d != pat(n, x): bad += 1; first = b if first is None else first
			elif x < v.get(b, 0): old += 1
	print('RESULT', w, 'blocks', N, 'wrong', bad, 'first', first, 'lost', old, 'acked', len(v))
def running(): return rd('sync_action') not in ('idle', 'frozen')
def wait(w, stop=None):
	p = None; t = time.time()
	while running() or 'reshape' in open('/proc/mdstat').read():
		q = (rd('sync_completed'), rd('reshape_position'))
		if q != p: p = q; t = time.time()
		if time.time() - t > 20:
			print('HANG', w, st()); print(open('/proc/mdstat').read())
			for i in os.listdir('/proc'):
				if i.isdigit() and 'md0_' in open('/proc/%s/comm' % i).read(): print(open('/proc/%s/comm' % i).read().strip(), open('/proc/%s/stack' % i).read().replace('\n', ' '))
			crash()
		if stop and stop(): return
		time.sleep(.05)
	print('DONE', w, st())
def row():
	try: return int(rd('sync_completed').split()[0]) // CH
	except ValueError: return -1
def asm(): 
	sh('mdadm -E %s | grep -E "Reshape pos|State :|Events|Resync|Raid Dev"' % D[0]); r = sh('mdadm --assemble %s %s' % (MD, ' '.join(D))); time.sleep(.3); print('ASSEMBLED', st()); return r
def finish(w):
	wait(w); time.sleep(1); verify(w + ' before the second assembly'); sh('mdadm --stop ' + MD); speed(200000, 2000000); asm(); time.sleep(.5); wait(w + ' 2'); verify(w + ' after')
	for a in ('check', 'repair', 'check'): wr('sync_action', a); time.sleep(.3); wait(a); print('MISMATCH', a, rd('mismatch_cnt'))
	verify(w + ' repaired'); print('FINISHED', w, st())
P = sys.argv[1]; A = sys.argv[2:]
if P == 'make':
	speed(200000, 2000000); sh('mdadm -CR %s -e1.2 -l5 -c512 -n4 --bitmap=none --data-offset=16M --size=%dK %s' % (MD, ROWS * 512, ' '.join(D[:4]))); time.sleep(.5); wait('resync')
	with open(MD, 'wb') as f:
		for b in range(N): f.write(pat(b, 1))
	os.sync(); verify('new'); sh('mdadm %s --add %s' % (MD, ' '.join(D[4:])))
	speed(4000, 4000); w = Writer(daemon=True); w.start(); sh('mdadm --grow %s -n6' % MD); time.sleep(random.uniform(3, 11)); print('ROW', row(), 'mixed', MIX, 'writes', w.n); crash()
rate = int(A[0]) if A else 200000
if P == 'plan': speed(min(rate, 200000), rate); asm(); w = Writer(daemon=True); w.start(); wait('plan'); w.stop = True; time.sleep(.2); finish('plan')
if P == 'quiet': speed(min(rate, 200000), rate); asm(); finish('quiet')
if P in ('freeze', 'stop'):
	speed(4000, 4000); asm()
	for i in range(3):
		time.sleep(random.uniform(1, 3)); print('BEFORE', P, st())
		if P == 'freeze': wr('sync_action', 'frozen'); print('FROZEN', st()); wr('sync_action', 'idle'); time.sleep(.3)
		else: sh('mdadm --stop ' + MD); asm()
		print('AFTER', P, st())
		if not running(): break
	speed(200000, 2000000); finish(P)
if P == 'slow':	# nothing but a low speed limit until the mixed row is done
	speed(1000, 1000); asm(); wait('slow', lambda: row() > MIX + 1); print('PASSED', row(), MIX, st()); speed(200000, 2000000); finish('slow')
if P == 'pause':	# start read-only, stop before the mixed row, then go on
	speed(200000, 2000000); open('/sys/module/md_mod/parameters/start_ro', 'w').write('1'); asm(); wr('sync_max', MIX * CH); sh('mdadm --readwrite ' + MD); time.sleep(5); print('PAUSED', MIX * CH, st()); wr('sync_max', 'max'); finish('pause')
