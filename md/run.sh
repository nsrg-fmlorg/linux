#!/bin/bash
# run.sh <count>: the kernels are in k/<name>/bzImage
mkdir -p out; sudo apt-get -q update > /dev/null; sudo apt-get -qy install qemu-system-x86 > /dev/null; sudo chmod 666 /dev/kvm
(cd md; mkdir -p apk; python3 apk.py alpine-baselayout busybox musl mdadm python3 util-linux-misc blockdev coreutils grep sed | cut -c1-100; python3 cpio.py; mv rd.gz ..)
g() { local dir=$1 k=$2 t=$3 a=; for d in a b c d e f; do a="$a -drive file=$dir/$d,if=virtio,format=raw,cache=unsafe"; done
echo "## $dir $k $t"; timeout -k 5 420 qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 1024 -kernel k/$k/bzImage -initrd rd.gz -display none -monitor none -no-reboot -serial stdio $a -drive file=$dir/g,if=virtio,format=raw,cache=unsafe -append "console=ttyS0 panic=5 T=$t" < /dev/null 2>&1 | tr -d '\r' | grep -av '^\['; }
one() { local i=$1; mkdir d$i; for d in a b c d e f; do truncate -s 160M d$i/$d; done; truncate -s 64M d$i/g
g d$i s make; c() { rm -rf d$i-$1; cp -r d$i d$i-$1; }
for t in plan quiet freeze stop; do c x; g d$i-x s $t; done
for t in freeze stop; do c x; g d$i-x f $t; done
g d$i d quiet; echo "## again"; c x; g d$i-x d quiet; c x; g d$i-x d slow; c x; g d$i-x d pause; c x; g d$i-x p quiet; c x; g d$i-x s quiet; rm -rf d$i d$i-x; }
for i in $(seq $1); do one $i > out/$i.log 2>&1 & [ $((i % 2)) = 0 ] && wait; done; wait
grep -hE '^(##|RESULT|HANG|MISMATCH|FINISHED|PASSED|PAUSED|DONE|BEFORE|AFTER|Trace)|Error' out/*.log > out/ALL; cat out/ALL
