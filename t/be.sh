# $A: s390 (64 bit) or mips (32 bit), both big-endian, under TCG.
# $N: base, lbl (the label set), v2 (the 13 for the names of streams), v2lbl (both).
#     kbase, k01, kdl: symbolic links (be3.c), without the diffs, with those for junctions and drives, and with those for links to directories.
#     gbase, gall: files with several segments (be2.c), without the diffs and with those for them.
case $N in bsent|bnew|fsent|fnew) . t/beb.sh; exit 0;; esac
K=none; . t/get.sh
case $N in v2*) for p in $P/v2-*.diff; do ap $p; done;; esac
case $N in *lbl) for p in $P/lbl-*.diff; do ap $p; done;; two) ap $P/s02-1.diff; ap $P/vcn-1.diff;; hdr) ap $P/hdr-1.diff;;
  nc) ap $P/nc-1.diff; ap $P/nc5-2.diff; ap $P/nc5-3.diff; ap $P/nc5-4.diff;;
  gsn) for p in sn-1 sn-2 sn-3 sn-4; do ap $P/$p.diff; done;;
  k01) for p in lin-1 s01-1 s01-2 s01-3; do ap $P/$p.diff; done;;
  k01n) for p in m1-1 m1-2 m1-3; do ap $P/$p.diff; done;;
  ncn) for p in m5-1 m5-2 m5-3 m5-4 m5-5; do ap $P/$p.diff; done;;
  kdl) for p in dl-1 dl-2 s02-1; do ap $P/$p.diff; done;;
  gall) for p in shao-1 frm-1 coll-1 coll-2 coll-3 coll-4 coll-5 str-1 str-2 str-3; do ap $P/$p.diff; done;; esac
TO=900; B=be; case $N in g*) B=be2; TO=3000;; k*) B=be3;; esac
if [ $A = s390 ]; then X=s390x-linux-gnu-; D=defconfig; I=bzImage; else X=mips-linux-gnu-; D=malta_defconfig; I=vmlinux; fi
mk() { command make ARCH=$A CROSS_COMPILE=$X CC="ccache ${X}gcc" "$@"; }
mk -s $D; scripts/config -d DEBUG_INFO -d DEBUG_INFO_BTF -d DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT -e DEBUG_INFO_NONE -d MODULES -d WERROR -d NTFS_FS -e NTFS3_FS -e NTFS3_FS_POSIX_ACL -e NLS_UTF8 -e DEVTMPFS -e BLK_DEV_INITRD -e RD_GZIP -e VIRTIO_MENU -e VIRTIO_PCI -e VIRTIO_BLK -e FHANDLE -d KVM -d NETFILTER -d WLAN -d SOUND
[ $A = s390 ] && scripts/config -e KASAN
[ $A = mips ] && scripts/config -d CPU_LITTLE_ENDIAN -e CPU_BIG_ENDIAN
mk -s olddefconfig; grep -E 'CONFIG_(NTFS3_FS|CPU_BIG_ENDIAN|KASAN|VIRTIO_BLK|64BIT|32BIT)=' .config
mk -s -j$(nproc) $I; ccache -s | head -5; cd $HOME
mkdir -p r m; ${X}gcc -static -O2 -Wall -o r/init $T/$B.c; (cd r; echo init | cpio -o -H newc | gzip > ../initrd)
truncate -s 32M b; mkntfs -F -Q -q b; sudo ntfs-3g -o streams_interface=windows b m; sudo sh -c 'printf "old file" > m/old; printf "old stream" > m/old:strm'; sudo umount m; sleep 1
if [ $B = be2 ]; then truncate -s 64M b; mkntfs -F -Q -q b; sudo ntfs-3g b m; sudo sh -c ': > m/n; dd if=/dev/zero of=m/sp bs=1 count=1 seek=8M status=none'; sudo umount m; sleep 1; fi
if [ $A = s390 ]; then
  timeout $TO qemu-system-s390x -M s390-ccw-virtio -cpu max,zpci=on -m 2G -smp 2 -nographic -kernel linux/arch/s390/boot/bzImage -initrd initrd -append 'console=ttysclp0 panic=-1' -drive file=b,if=virtio,format=raw < /dev/null > log 2>&1 || echo "qemu $?"
else
  timeout $TO qemu-system-mips -M malta -m 256 -nographic -no-reboot -kernel linux/vmlinux -initrd initrd -append 'console=ttyS0 panic=-1' -drive file=b,if=virtio,format=raw < /dev/null > log 2>&1 || echo "qemu $?"
fi
grep -aE '^## |KASAN|BUG|WARNING|ntfs3|Oops|Unhandled' log || true; grep -qa '^## end' log || tail -40 log
if [ $B = be2 ]; then python3 -I $T/segs.py b n sp || echo 'segs failed'; fi
