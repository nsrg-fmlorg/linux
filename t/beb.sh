# s390x (64 bit, big-endian, KASAN) under TCG, on the tree with all that is on the list.
# $N: bsent (that tree, with the two fixes of others) or bnew (with the diff for the frame, the one for $Reparse, and the test hooks that tell which branch ran).
# be5.c: writes into the holes of a sparse file of ntfs-3g.  be4.c: symlinks made and removed.
K=none; . t/get.sh
ap $P/sent-all.diff; ap $P/zhl-1.diff; ap $P/shao-1.diff; ap $P/cho-1.diff	# the two fixes of others that a write into a hole needs
if [ $N = bnew ] || [ $N = fnew ]; then for p in zfrm-1 rp2-1 hk-core hk-frm hk-rp; do ap $P/$p.diff; done; fi
X=s390x-linux-gnu-
mk() { command make ARCH=s390 CROSS_COMPILE=$X CC="ccache ${X}gcc" "$@"; }
mk -s defconfig; scripts/config -d DEBUG_INFO -d DEBUG_INFO_BTF -d DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT -e DEBUG_INFO_NONE -d MODULES -d WERROR -d NTFS_FS -e NTFS3_FS -e NTFS3_FS_POSIX_ACL -e NLS_UTF8 -e DEVTMPFS -e BLK_DEV_INITRD -e RD_GZIP -e VIRTIO_MENU -e VIRTIO_PCI -e VIRTIO_BLK -e FHANDLE -e SYSFS -d KVM -d NETFILTER -d WLAN -d SOUND -e KASAN
mk -s olddefconfig; grep -E 'CONFIG_(NTFS3_FS|CPU_BIG_ENDIAN|KASAN|VIRTIO_BLK|64BIT)=' .config
mk -s -j$(nproc) bzImage; ccache -s | head -5; cd $HOME
BL='be5 be4'; case $N in f*) BL=be6;; esac
Q() { timeout 2400 qemu-system-s390x -M s390-ccw-virtio -cpu max,zpci=on -m 2G -smp 2 -nographic -kernel linux/arch/s390/boot/bzImage -initrd initrd -append "console=ttysclp0 panic=-1 $1" -drive file=b,if=virtio,format=raw < /dev/null > log 2>&1 || echo "qemu $?"; grep -aE '^## |KASAN|BUG|WARNING|ntfs3|Oops|Unhandled' log || true; grep -qa '^## end' log || tail -40 log; }
for B in $BL; do
  rm -rf r initrd b; mkdir -p r m; ${X}gcc -static -O2 -Wall -o r/init $T/$B.c; (cd r; echo init | cpio -o -H newc | gzip > ../initrd)
  truncate -s 64M b; mkntfs -F -Q -q b
  if [ $B = be6 ]; then	# ntfs-3g makes the file empty, ntfs3 writes it, then the writes at the borders of its segments
    sudo ntfs-3g b m; sudo truncate -s 32M m/f; sudo umount m; sleep 1
    echo "## ---- $B on $N"; Q be6=1
    python3 -I $T/segs.py b f 2>&1 | cut -c1-600 | tail -1 > sg; cat sg
    BD=$(python3 -I -c 'import ast, sys; print(",".join(str(q[0]) for q in ast.literal_eval(sys.stdin.read().split(": ", 1)[1])[1:]))' < sg); echo "## borders: $BD"
    Q "be6=2 b=$BD"; python3 -I $T/segs.py b f 2>&1 | cut -c1-600 | tail -1
    continue
  fi
  if [ $B = be5 ]; then
    sudo ntfs-3g b m
    sudo python3 -I -c '
c = 4096
with open("m/f", "wb", 0) as f, open("m/g", "wb", 0) as g:
    f.truncate(4096 * c)
    for v in range(1, 4096, 3):
        b = bytes([v % 251 + 1]) * c; f.seek(v * c); f.write(b); g.write(b)
'
    sudo umount m; sleep 1
  else	# links with other tags than the one of ntfs3: symlinks of ntfs-3g, and junctions set through ntfs-3g
    sudo ntfs-3g b m; sudo mkdir m/sub
    for i in 0 1 2 3; do sudo ln -s sub m/g$i; done
    for i in 0 1; do sudo mkdir m/j$i; sudo setfattr -h -n system.ntfs_reparse_data -v 0x$(python3 -I -c '
import struct
s = "\\??\\C:\\sub".encode("utf-16-le"); p = "C:\\sub".encode("utf-16-le")
b = struct.pack("<HHHH", 0, len(s), len(s) + 2, len(p)) + s + bytes(2) + p + bytes(2)
print((struct.pack("<IHH", 0xA0000003, len(b), 0) + b).hex())') m/j$i || echo "setfattr j$i failed"; done
    sudo umount m; sleep 1
    echo "## before: $(python3 -I -c "import sys; sys.path.insert(0, '$T'); import rindex; print(rindex.check('b'), rindex.tags('b'))" 2>&1 | tail -1)"
  fi
  echo "## ---- $B on $N"
  timeout 2400 qemu-system-s390x -M s390-ccw-virtio -cpu max,zpci=on -m 2G -smp 2 -nographic -kernel linux/arch/s390/boot/bzImage -initrd initrd -append 'console=ttysclp0 panic=-1' -drive file=b,if=virtio,format=raw < /dev/null > log 2>&1 || echo "qemu $?"
  grep -aE '^## |KASAN|BUG|WARNING|ntfs3|Oops|Unhandled' log || true; grep -qa '^## end' log || tail -40 log
  if [ $B = be5 ]; then python3 -I $T/segs.py b f 2>&1 | cut -c1-600 | tail -3; else echo "## after: $(python3 -I -c "import sys; sys.path.insert(0, '$T'); import rindex; print(rindex.check('b'), rindex.tags('b'))" 2>&1 | tail -1)"; fi
done
