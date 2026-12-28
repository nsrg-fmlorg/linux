# $1: the chain.  Kernels with KASAN and lockdep after the sets of the chain,
# and the warnings of W=123 with sparse after each diff that is marked with w.
K=none; . t/get.sh
mk() { command make CC='ccache gcc' "$@"; }
mk -s x86_64_defconfig kvm_guest.config
scripts/config -e BLK_DEV_LOOP -e NTFS3_FS_POSIX_ACL -e FANOTIFY -e FHANDLE -e NLS_UTF8 -e NLS_ISO8859_1 -e VIRTIO_FS -e FUSE_FS -e OVERLAY_FS -e NET_9P -e NET_9P_VIRTIO -e 9P_FS -e TMPFS -e MAGIC_SYSRQ \
  -e USER_NS -e MD -e BLK_DEV_DM -e DM_LOG_WRITES -e DEBUG_FS -e FAULT_INJECTION -e FAILSLAB -e NFSD -e NFSD_V4 -e NFS_FS -e NFS_V4 -e NFS_V4_2 -e FAULT_INJECTION_DEBUG_FS \
  -d WERROR -d NTFS_FS -e NTFS3_FS -e NTFS3_LZX_XPRESS -e KASAN -e KASAN_GENERIC -d KASAN_INLINE -e KASAN_OUTLINE -e PROVE_LOCKING -e DEBUG_ATOMIC_SLEEP -e DETECT_HUNG_TASK
[ $1 = x ] && scripts/config -e NTFS3_64BIT_CLUSTER
mk -s olddefconfig
for c in NTFS3_FS KASAN PROVE_LOCKING DETECT_HUNG_TASK FAILSLAB FAULT_INJECTION_DEBUG_FS NTFS3_FS_POSIX_ACL; do grep -q "^CONFIG_$c=y" .config || { echo "no $c"; exit 1; }; done
git clone -q --depth 1 https://git.kernel.org/pub/scm/devel/sparse/sparse.git $HOME/sparse && make -s -C $HOME/sparse -j4 && sudo make -s -C $HOME/sparse PREFIX=/usr/local install
mkdir $HOME/o
out() { mk -s olddefconfig; mk -s -j$(nproc) bzImage; cp arch/x86/boot/bzImage $HOME/o/$1; echo "== kernel $1 $(cat fs/ntfs3/*.[ch] | sha256sum | cut -c1-16)"; }
# The warnings of fs/ntfs3 now, without the line numbers.
warn() {
  : > $HOME/ws-now
  for c in W=1 W=2 W=3 C=2; do
    rm -f fs/ntfs3/*.o fs/ntfs3/lib/*.o; r=0; mk -j$(nproc) $c fs/ntfs3/ > $HOME/x 2>&1 || r=$?
    [ $(grep -c ' CC ' $HOME/x) -gt 10 ] || { tail -20 $HOME/x; exit 1; }
    echo "$1 $c: exit $r, CC $(grep -c ' CC ' $HOME/x), CHECK $(grep -c ' CHECK ' $HOME/x)"; grep 'error:' $HOME/x || true
    grep -E 'warning:|error:' $HOME/x | sed -E "s/:[0-9]+(:[0-9]+)?:/:/; s/^/$c /" | sort -u >> $HOME/ws-now || true
  done
  sort -o $HOME/ws-now $HOME/ws-now
}
# s <diff>...: apply.  w <diff>...: apply one by one and show the new warnings and checkpatch.
s() { for p in "$@"; do ap $P/$p; done; }
w() {
  mk -s prepare; warn before; cp $HOME/ws-now $HOME/ws-last
  for p in "$@"; do
    ap $P/$p; warn $p; echo "-- new warnings after $p"; comm -13 $HOME/ws-last $HOME/ws-now; echo "--"; cp $HOME/ws-now $HOME/ws-last
    perl scripts/checkpatch.pl --strict --no-signoff --ignore COMMIT_MESSAGE,MISSING_SIGN_OFF $P/$p || true
  done
}
all() { ls $P | grep -E "^$1-[0-9]+\.diff$"; }
case $1 in
a) out plainm; w $(all send); out sendm; w coll-1.diff coll-2.diff colls-3.diff coll-4.diff colls-5.diff; out scm;;
b) w $(all coll); out collm; w $(all str); out cstrm;;
x) w $(all coll) $(all str);;	# the same with LCNs of 64 bits, warnings only
c) w $(all s01) s02-1.diff vcn-1.diff $(all lbl) $(all dl); out fivem;;
d) s $(all v2); out v2m; w $(all lbl) dl-1.diff dla-2.diff; out v2fm;;
e) s $(all v2); w $(all del); out v2dm;;
f) s $(all l); out l2m; s $(all coll); out lcm; s str-1.diff; out lcs1m; s str-2.diff; out lcsm; s $(all dell); out lcsdm;;
g) w hdr-1.diff; git checkout -q .; w frm-1.diff;;	# each on its own, warnings only
h) out plainm; s shao-1.diff; out shaom; s frm-1.diff; out shfm; s cho-1.diff; out shfcm;;
i) for p in $(all l | head -13); do s $p; out p${p%.diff}m; done;;	# after each of the diffs from the list
n) out nplainm; w s02-1.diff; git checkout -q .; w vcn-1.diff; s s02-1.diff; out ntwom; git checkout -q .; w hdr-1.diff; out nhdrm;;	# on the master of 2026-12-28, each set on its own
*) exit 1;;
esac
git diff --stat | tail -3; ccache -s | head -8
