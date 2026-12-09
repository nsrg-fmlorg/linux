#!/bin/sh
# Teach pynfs the provisional attribute xdacl, a struct nfsacl41, and add its
# tests.  Run from the kernel tree, before pynfs is built.  The number is the
# argument, 95 without one.
set -eu
N=${1:-95}
X=.pynfs/nfs4.1/xdrdef/nfs4.x
sed -i 's/^typedef nfsacl41        fattr4_sacl;/&\ntypedef nfsacl41        fattr4_xdacl;/' $X
sed -i "s/^const FATTR4_SACL               = 59;/&\nconst FATTR4_XDACL              = $N;/" $X
cp .github/ci/st_xdacl.py .pynfs/nfs4.1/server41tests/
sed -i 's/"st_courtesy.py",/&\n           "st_xdacl.py",/' .pynfs/nfs4.1/server41tests/__init__.py
grep -n 'xdacl\|XDACL' $X
