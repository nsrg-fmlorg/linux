#!/bin/sh
# build.sh stock|new: a small Samba in /opt/<name>
set -eu
B=093aa9f0a030d143e7041efb17dd7951a97e9b62; T=$PWD; mkdir -p $RUNNER_TEMP/$1; cd $RUNNER_TEMP/$1
git init -q .; git fetch -q --depth 1 https://github.com/samba-team/samba.git $B; git checkout -q FETCH_HEAD
git config user.name ci; git config user.email ci@localhost
[ $1 = stock ] || git am -q $T/smb/*.patch
export PYTHONHASHSEED=1 WAF_MAKE=1
python3 buildtools/bin/waf configure --prefix=/opt/$1 --enable-debug --without-ad-dc --without-ldb-lmdb --disable-python --without-pam --without-ads --without-ldap --without-winbind --without-json --without-libarchive --without-systemd --disable-cups --disable-avahi --without-quotas --without-gettext --with-shared-modules='!vfs_snapper' --bundled-libraries=ALL,'!popt' > ../$1.conf 2>&1 || { tail -20 ../$1.conf; exit 1; }
python3 buildtools/bin/waf install -j2 > ../$1.build 2>&1 || { grep -A8 error: ../$1.build | head -40; tail -5 ../$1.build; exit 1; }
grep -A6 'posix_acls.*warning' ../$1.build || :
/opt/$1/sbin/smbd -V
