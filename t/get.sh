# The tree and the patches of kernel $K, in $HOME/linux.
U=https://github.com/Paragon-Software-Group/linux-ntfs3.git; C=1d02cfd3728388f8a2faf25e251e4bb7ac664898; P=$PWD/t/patches; T=$PWD/t
# Chains whose name starts with ml are on the mainline of 2026-12-28, which has the ntfs3 pull for 7.5.
case ${CHAIN:-} in ml*) U=https://github.com/torvalds/linux.git; C=ec4bfec84a86f7dc056c3d44d7bf27e394e2c2d7;; esac
git init -q $HOME/linux; for i in 1 2 3 4; do git -C $HOME/linux fetch -q --depth 1 $U $C && break; sleep 30; done
git -C $HOME/linux checkout -q FETCH_HEAD; git -C $HOME/linux log -1 --format='%H %cs'
export CCACHE_DIR=$HOME/.cache/ccache CCACHE_MAXSIZE=1G CCACHE_COMPILERCHECK=content
export KBUILD_BUILD_TIMESTAMP=2026-12-23 KBUILD_BUILD_USER=ci KBUILD_BUILD_HOST=ci
L=$(ls $P/$K-*.diff 2>/dev/null || true)
ap() { patch -p1 -F0 -f -i $1 < /dev/null > $HOME/pl || { cat $HOME/pl; echo "$1: failed"; exit 1; }; if grep -qiE 'fuzz|FAILED|reject' $HOME/pl; then cat $HOME/pl; exit 1; fi; echo "== applied $(basename $1)"; }
cd $HOME/linux
