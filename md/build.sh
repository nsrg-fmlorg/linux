#!/bin/bash
# build.sh <kernel>: s = v7.0, d = with a delay where the race is, p = the same delay and the fix, f = v7.0 and the check of the reshape first
set -e; K=$1; sudo apt-get -q update > /dev/null; sudo apt-get -qy install libelf-dev bc bison flex ccache > /dev/null; mkdir -p work
git init -q k; cd k; for i in 1 2 3; do git fetch -q --depth 1 https://github.com/torvalds/linux.git refs/tags/v7.0 && break; sleep 20; done; git checkout -q FETCH_HEAD
case $K in p) patch -f -p0 < ../md/hang.diff;; esac
case $K in d|p) python3 - <<'X'
f='drivers/md/raid5.c'; s=open(f).read(); a='	for (i = 0; i < reshape_sectors; i += RAID5_STRIPE_SECTORS(conf)) {'
p=s.index('\t\tatomic_inc(&conf->reshape_stripes);\n', s.index('static sector_t reshape_request')); s=s[:p]+'\t\tusleep_range(200, 300);\n'+s[p:]
open(f,'w').write(s.replace('#include <linux/blkdev.h>\n','#include <linux/blkdev.h>\n#include <linux/delay.h>\n',1))
X
;; f) python3 - <<'X'
f='drivers/md/md.c'; s=open(f).read(); r='	if (mddev->resync_offset < MaxSector)\n		return ACTION_RESYNC;\n\n'; h='	if (mddev->reshape_position != MaxSector)\n		return ACTION_RESHAPE;\n\n'
assert s.count(r+h)==1; open(f,'w').write(s.replace(r+h,h+r))
X
;; esac
git diff; echo "-$K" > localversion; make -s ARCH=x86_64 allnoconfig; cat ../md/cfg >> .config; make -s olddefconfig; grep -E 'CONFIG_(MD_|64BIT)' .config
make -s -j$(nproc) CC="ccache gcc" bzImage 2>&1 | grep -E 'rror|warning: |ld: ' | head; cp arch/x86/boot/bzImage .config ../work/
