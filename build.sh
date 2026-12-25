#!/bin/sh
# build.sh stock|new: a small Samba in /opt/<name>
set -eu
B=90457660b180e435e95dd0a1f46c6aa63b50af50; T=$PWD; mkdir -p $RUNNER_TEMP/$1; cd $RUNNER_TEMP/$1
git init -q .; git fetch -q --depth 1 https://github.com/samba-team/samba.git $B; git checkout -q FETCH_HEAD
git config user.name ci; git config user.email ci@localhost
[ $1 = stock ] || git am -q $T/smb/*.patch
if [ $1 = nocheck ]; then
	grep -q 'if (dir_acl && ace->attr == ALLOW_ACE &&' source3/smbd/posix_acls.c
	sed -i 's/if (dir_acl && ace->attr == ALLOW_ACE &&/if (false \&\& dir_acl \&\& ace->attr == ALLOW_ACE \&\&/' source3/smbd/posix_acls.c
	git diff | cat
fi
export PYTHONHASHSEED=1 WAF_MAKE=1
python3 buildtools/bin/waf configure --prefix=/opt/$1 --enable-debug --without-ad-dc --without-ldb-lmdb --disable-python --without-pam --without-ads --without-ldap --without-winbind --without-json --without-libarchive --without-systemd --disable-cups --disable-avahi --without-quotas --without-gettext --with-shared-modules='!vfs_snapper' > ../$1.conf 2>&1 || { tail -20 ../$1.conf; exit 1; }
{ python3 buildtools/bin/waf build -j4 && python3 buildtools/bin/waf install -j4; } > ../$1.build 2>&1 || { grep -aA8 'error:' ../$1.build | head -40; tail -40 ../$1.build | cut -c1-400; exit 1; }
grep -A6 'posix_acls.*warning' ../$1.build || :
/opt/$1/sbin/smbd -V
