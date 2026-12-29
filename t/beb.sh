# s390x (64 bit, big-endian, KASAN) under TCG, on the tree with all that is on the list.
# $N: bsent (that tree) or bnew (with the diff for the frame, the one for $Reparse, and the test hooks that tell which branch ran).
# be5.c: writes into the holes of a sparse file of ntfs-3g.  be4.c: symlinks made and removed.
K=none; . t/get.sh
ap $P/sent-all.diff; ap $P/zhl-1.diff
if [ $N = bnew ]; then for p in zfrm-1 rp2-1 hk-core hk-frm hk-rp; do ap $P/$p.diff; done; fi
X=s390x-linux-gnu-
mk() { command make ARCH=s390 CROSS_COMPILE=$X CC="ccache ${X}gcc" "$@"; }
mk -s defconfig; scripts/config -d DEBUG_INFO -d DEBUG_INFO_BTF -d DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT -e DEBUG_INFO_NONE -d MODULES -d WERROR -d NTFS_FS -e NTFS3_FS -e NTFS3_FS_POSIX_ACL -e NLS_UTF8 -e DEVTMPFS -e BLK_DEV_INITRD -e RD_GZIP -e VIRTIO_MENU -e VIRTIO_PCI -e VIRTIO_BLK -e FHANDLE -e SYSFS -d KVM -d NETFILTER -d WLAN -d SOUND -e KASAN
mk -s olddefconfig; grep -E 'CONFIG_(NTFS3_FS|CPU_BIG_ENDIAN|KASAN|VIRTIO_BLK|64BIT)=' .config
mk -s -j$(nproc) bzImage; ccache -s | head -5; cd $HOME
for B in be5 be4; do
  rm -rf r initrd b; mkdir -p r m; ${X}gcc -static -O2 -Wall -o r/init $T/$B.c; (cd r; echo init | cpio -o -H newc | gzip > ../initrd)
  truncate -s 64M b; mkntfs -F -Q -q b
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
  fi
  echo "## ---- $B on $N"
  timeout 2400 qemu-system-s390x -M s390-ccw-virtio -cpu max,zpci=on -m 2G -smp 2 -nographic -kernel linux/arch/s390/boot/bzImage -initrd initrd -append 'console=ttysclp0 panic=-1' -drive file=b,if=virtio,format=raw < /dev/null > log 2>&1 || echo "qemu $?"
  grep -aE '^## |KASAN|BUG|WARNING|ntfs3|Oops|Unhandled' log || true; grep -qa '^## end' log || tail -40 log
  if [ $B = be5 ]; then python3 -I $T/segs.py b f || echo 'segs failed'; else echo "## $(python3 -I $T/rindex.py b)" || echo 'rindex failed'; fi
done
