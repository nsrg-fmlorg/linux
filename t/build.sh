# $1: the chain.  Kernels with KASAN and lockdep after the sets of the chain,
# and the warnings of W=123 with sparse after each diff that is marked with w.
K=none; CHAIN=$1; . t/get.sh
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
    [ $c != W=3 ] || { echo "-- raw $1 W=3 __compiletime_assert: $(grep -c '__compiletime_assert' $HOME/x) lines"; grep -B4 -A4 '__compiletime_assert' $HOME/x | head -30; echo "-- end raw"; }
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
# After all that has been sent: does each set that has not been sent still compile there?
cc() { n=$1; shift; s "$@"; r=0; mk -j$(nproc) W=1 fs/ntfs3/ > $HOME/x 2>&1 || r=$?; echo "== on-sent $n: exit $r, CC $(grep -c ' CC ' $HOME/x)"; grep -E 'error:|warning:' $HOME/x || true; git checkout -q .; }
# wg <name> <diff>...: apply a set and show the warnings that are new with it.
wg() { n=$1; shift; s "$@"; warn $n; echo "-- new warnings after $n"; comm -13 $HOME/ws-last $HOME/ws-now; echo "--"; cp $HOME/ws-now $HOME/ws-last; }
all() { ls $P | grep -E "^$1-[0-9]+\.diff$"; }
case $1 in
# On the master of 2026-12-28.
p) out nplainm; s shao-1.diff; out nshaom; s cho-1.diff; out nshcm; s frm-1.diff; out nshcfm;;	# the two from the list, then the frame
q) w frm-1.diff; out nfrmm; s shao-1.diff; out nshfm;;	# the frame on its own
r) w $(all coll); out ncollm; w $(all str); out ncstrm; s shao-1.diff frm-1.diff; out nallm;;
x) w $(all coll) $(all str); git checkout -q .; s $(all coll) need16.diff; out ncollxm;;	# LCNs of 64 bits
u) out nplainm; w nc-1.diff; out nncm; git checkout -q .; w pun-1.diff; out npunm;;	# two small ones, each on its own
nc) out nplainm; w nc-1.diff; out nn1m; w nc5-2.diff; out nn2m; w nc5-3.diff; out nn3m; w nc5-4.diff; out nn4m; git checkout -q .; s nco-1.diff nc-2.diff; out nncom; git checkout -q .; s $(all v2); out nv2m; s nc-1.diff nc5-2.diff nc5-3.diff nc5-4.diff; out nv2n4m;;	# ni_fname_name, the index, the lookup, the place of an entry; the two as they were; the names set from the list, alone and under these
v) out nplainm; s lin-1.diff; out nlinm; w s01-1.diff; out n011m; w s01-2.diff s01-3.diff; out n01m;;	# junctions and drives, after the diff for colons from the list
y) w s01-1.diff s01-2.diff s01-3.diff; out n01am; git checkout -q .; w dl-1.diff; out ndl1m; w dl-2.diff; out ndlm; s s02-1.diff; out ndl2m;;	# the same on its own; links to directories
n) w $(all sn); out nsnm; w $(all snc); out nscm;;	# the set for mapping pairs, then the collapse set carried over to it
z) out nplainm; w cw-1.diff; out ncwm; git checkout -q .; s $(all send); out nsendm; git checkout -q .; w $(all sn); out nsnm;;	# the write-out before a collapse on its own, the set for mapping pairs as it was and as it is
t) s $(all l); out l2nm; s $(all coll); out lcnm; s str-1.diff; out lcs1nm; s str-2.diff; out lcs2nm; s str-3.diff; out lcsnm;;	# after the diffs from the list
m) out nplainm; s $(all sn); out nsnm; s $(all snc); out nscm;;	# the set for mapping pairs and the collapse set after it
e) w nc-1.diff nc5-2.diff nc5-3.diff nc5-4.diff; git checkout -q .; s $(all v2); out nv2m; s nc-1.diff nc5-2.diff nc5-3.diff nc5-4.diff; out nv2n4m;;	# the names set from the list, alone and under the four for nocase
a) s sent-all.diff zhl-1.diff; git add fs/ntfs3 Documentation/filesystems; git -c user.name=ci -c user.email=ci@ci commit -qm sent; out nsentm
   cc reparse rp2-1.diff; cc nocase nc-1.diff nc5-2.diff nc5-3.diff nc5-4.diff; cc mapping $(all zmap); cc collapse $(all zmap) $(all zcol); cc streams $(all zmap) $(all zcol) $(all zstr)
   cc 01-v2 $(all z01); cc dirlink $(all dlv); cc frame zfrm-1.diff; cc header zhdr-1.diff
   s rp2-1.diff nc-1.diff nc5-2.diff nc5-3.diff nc5-4.diff $(all zmap) $(all zcol) $(all zstr) $(all z01) $(all dlv) zfrm-1.diff zhdr-1.diff; out nsallm; s shao-1.diff; out nsallshm;;	# the tree with all that is on the list, and the other sets on it
mla) out mlplainm; s sentml-all.diff zhl-1.diff; out mlsentm; warn sent; cp $HOME/ws-now $HOME/ws-last
   wg reparse rp2-1.diff; wg nocase nc-1.diff nc5-2.diff nc5-3.diff nc5-4.diff; wg mapping $(all zmap); wg collapse $(all zcol); wg streams $(all zstr)
   wg 01-v2 $(all z01); wg dirlink $(all dlv); wg frame zfrm-1.diff; wg header zhdr-1.diff; out mlallm;;	# the mainline with all that is on the list, and the other sets on it
h) s sent-all.diff zhl-1.diff; git add fs/ntfs3 Documentation/filesystems; git -c user.name=ci -c user.email=ci@ci commit -qm sent; out nsentm
   s nc-1.diff nc5-2.diff nc5-3.diff; out nsn3m; git checkout -q .
   s zfrm-1.diff hk-core.diff hk-frm.diff; out nhfrm; git checkout -q .
   s rp2-1.diff hk-core.diff hk-rp.diff; out nhrpm; git checkout -q .
   s rp2-1.diff nc-1.diff nc5-2.diff nc5-3.diff nc5-4.diff $(all zmap) $(all zcol) $(all zstr) $(all z01) $(all dlv) zfrm-1.diff zhdr-1.diff hk-old.diff; out nhallm; git checkout -q .
   s $(all y) hk-new.diff; out nhfixm;;	# the tree with all that is on the list; test hooks on the frame, on $Reparse, on all sets as they were reviewed and as they are now
i) s sent-all.diff zhl-1.diff; git add fs/ntfs3 Documentation/filesystems; git -c user.name=ci -c user.email=ci@ci commit -qm sent; out nsentm
   s shao-1.diff cho-1.diff zfrm-1.diff hk-core.diff hk-frm.diff; out nhfrm; git checkout -q .
   s rp2-1.diff nc-1.diff nc5-2.diff nc5-3.diff nc5-4.diff $(all zmap) $(all zcol) $(all zstr) $(all z01) $(all dlv) zfrm-1.diff zhdr-1.diff hk-old.diff; out nhallm; git checkout -q .
   s $(all y) hk-new.diff; out nhfixm;;	# the frame with the two fixes of others that a write into a hole needs; all sets as reviewed and as they are now
lv) s lin-1.diff; w m1-1.diff; out n011lm; w m1-2.diff m1-3.diff; out n01lm;;	# junctions and drives after the diff for colons from the list
k3) out nplainm; w undo-1.diff short-1.diff; out nusm; git checkout -q .; s sent-all.diff zhl-1.diff rp2-1.diff zfrm-1.diff; git add fs/ntfs3 Documentation/filesystems; git -c user.name=ci -c user.email=ci@ci commit -qm sent
   w $(all x | head -5); out nx5m; w $(all x | tail -17); out nx22m;;	# the two for a failed extend on the master; then all sets as they are now, after all that is on the list
un) out nplainm; w undo-1.diff; out nundom;;	# the clusters of a failed extend
u2) out nplainm; git checkout -q .; s sent-all.diff zhl-1.diff rp2-1.diff; out nsrpm;;	# the master, and all that is on the list with the fix for $Reparse
k4) for f in $T/mbox/*.patch; do echo "-- checkpatch $(basename $f)"; perl scripts/checkpatch.pl --strict $f || true; done
   w $(all fm); out nfmm; git checkout -q .; w $(all fn); out nfnm; git checkout -q .; w $(all f1); out nf1m; git checkout -q .; w $(all fd); out nfdm; git checkout -q .
   s sent-all.diff zhl-1.diff rp2-1.diff zfrm-1.diff; git add fs/ntfs3 Documentation/filesystems; git -c user.name=ci -c user.email=ci@ci commit -qm sent
   w $(all x); out nx22m;;	# the four sets that changed, each on the master; then all sets after all that is on the list
hx) s sent-all.diff zhl-1.diff rp2-1.diff zfrm-1.diff $(all x) hk-new.diff; out nhxm;;	# all sets as they are now, with the test hooks
kn) out nplainm; w $(all fn); out nfnm; git checkout -q .
   s sent-all.diff zhl-1.diff rp2-1.diff zfrm-1.diff $(all x | head -10); git add fs/ntfs3 Documentation/filesystems; git -c user.name=ci -c user.email=ci@ci commit -qm sent
   w x-11.diff; s $(all x | tail -11); out nx22m;;	# the six for nocase on the master, with the message of a remount; then all sets
pm) out nplainm;;	# the master as it is
m5a) w $(all gm | head -4); out ngm4m; w $(all gm | sed -n 5,6p); out ngm6m; w $(all gm | tail -1); out ngmm; git checkout -q .; w $(all gc); out ngcm;;	# the set for mapping pairs on the master, after four and after all seven; the collapse set on the master
m5b) w $(all gn); out ngnm; git checkout -q .; w $(all g1); out ng1m; git checkout -q .; w $(all gd); out ngdm;;	# nocase, junctions and drives, links to directories, each on the master
z9) for f in $T/mbox/*.patch; do echo "-- checkpatch $(basename $f)"; perl scripts/checkpatch.pl --strict $f || true; done
   s sent-all.diff zhl-1.diff rp2-1.diff zfrm-1.diff; git add fs/ntfs3 Documentation/filesystems; git -c user.name=ci -c user.email=ci@ci commit -qm sent
   w $(all z); out nz23m;;	# all sets as they are now, after all that is on the list
hz) s sent-all.diff zhl-1.diff rp2-1.diff zfrm-1.diff; git add fs/ntfs3 Documentation/filesystems; git -c user.name=ci -c user.email=ci@ci commit -qm sent
   s $(all z) hk-z.diff; out nhzm; git checkout -q .; s $(all x) hk-o.diff; out nhoxm; git checkout -q .; s $(all x); out nx22m;;	# with the test hooks: all sets as they are now, and as they were reviewed; those without the hooks
o) w m5-1.diff; out nm1m; w m5-2.diff; out nm2m;;	# the first of the five, then the first two
j) w m5-1.diff m5-2.diff m5-3.diff; out nm3m; w m5-4.diff; out nm4m; w m5-5.diff; out nn5m;;	# names in the other case, five on the master
l) w m1-1.diff; out n011vm; w m1-2.diff m1-3.diff; out n01vm; git checkout -q .
   s mcs-1.diff mcs-2.diff; w mcs-3.diff; s mcs-4.diff mcs-5.diff; out ncolsm;;	# junctions and drives, then the collapse set, each on the master
k) s sent-all.diff zhl-1.diff; git add fs/ntfs3 Documentation/filesystems; git -c user.name=ci -c user.email=ci@ci commit -qm sent; out nsentm
   s y-01.diff y-02.diff y-03.diff y-04.diff; w y-05.diff; s $(all y | tail -20); out ny5m;;	# all sets as they are now, after all that is on the list
k2) out nplainm; s sent-all.diff zhl-1.diff; git add fs/ntfs3 Documentation/filesystems; git -c user.name=ci -c user.email=ci@ci commit -qm sent; out nsentm
   s y-01.diff y-02.diff y-03.diff y-04.diff; w y-05.diff; s $(all y | tail -20); out ny5m;;	# all sets as they are now, after all that is on the list
g) s sent-all.diff zhl-1.diff; git add fs/ntfs3 Documentation/filesystems; git -c user.name=ci -c user.email=ci@ci commit -qm sent
   s y-01.diff; w y-02.diff; s y-03.diff y-04.diff; w y-05.diff; s y-06.diff y-07.diff y-08.diff y-09.diff y-10.diff y-11.diff y-12.diff; w y-13.diff; s y-14.diff; w y-15.diff
   s y-16.diff y-17.diff y-18.diff; w y-19.diff y-20.diff y-21.diff; s y-22.diff y-23.diff y-24.diff y-25.diff
   r=0; mk -j$(nproc) W=1 fs/ntfs3/ > $HOME/x 2>&1 || r=$?; echo "== all 25: exit $r, CC $(grep -c ' CC ' $HOME/x)"; grep -E 'error:|warning:' $HOME/x || true
   for p in $(all y); do echo "-- checkpatch $p"; perl scripts/checkpatch.pl --strict --no-signoff --ignore COMMIT_MESSAGE,MISSING_SIGN_OFF $P/$p || true; done;;	# the warnings of the patches that changed after the review, on the same tree
*) exit 1;;
esac
git diff --stat | tail -3; ccache -s | head -8
