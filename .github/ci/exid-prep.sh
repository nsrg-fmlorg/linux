#!/bin/sh
# Add the tests of the EXCHANGE_ID flag to pynfs.  Run from the kernel tree,
# before pynfs is built.
set -eu
cp .github/ci/st_exid.py .pynfs/nfs4.1/server41tests/
sed -i 's/"st_courtesy.py",/&\n           "st_exid.py",/' .pynfs/nfs4.1/server41tests/__init__.py
grep -n st_exid .pynfs/nfs4.1/server41tests/__init__.py
