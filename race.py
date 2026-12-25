"""Change the group and the sticky bit, and see if something puts them back."""
import os, signal, sys
f = sys.argv[1]
run = True
def stop(*_):
    global run
    run = False
signal.signal(signal.SIGTERM, stop)
n = gid = mode = 0
while run:
    n += 1
    g = 4001 if n & 1 else 4000
    os.chown(f, -1, g)
    for _ in range(20):
        if os.stat(f).st_gid != g:
            gid += 1
            break
    m = 0o1000 if n & 1 else 0
    os.chmod(f, (os.stat(f).st_mode & 0o777) | m)
    for _ in range(20):
        if os.stat(f).st_mode & 0o1000 != m:
            mode += 1
            break
print(f'RESULT race: {n} rounds, group put back {gid}, mode put back {mode}', flush=True)
