# Hold a read delegation until told that something conflicts with it.
import fcntl, os, signal, struct, sys, time
F_SETDELEG = 1024 + 16
told = []
signal.signal(signal.SIGIO, lambda *a: told.append(1))
fd = os.open(sys.argv[1], os.O_RDONLY)
os.read(fd, 16)
try:
    fcntl.fcntl(fd, F_SETDELEG, struct.pack('IHH', 0, fcntl.F_RDLCK, 0))
except OSError as e:
    print('FAIL: F_SETDELEG', e)
    sys.exit(1)
print('PASS: an application holds a delegation', flush=True)
end = time.time() + 40
while not told and time.time() < end:
    time.sleep(0.2)
print('MEASURE: the holder was', 'told' if told else 'not told')
time.sleep(1)
fcntl.fcntl(fd, F_SETDELEG, struct.pack('IHH', 0, fcntl.F_UNLCK, 0))
