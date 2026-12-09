#!/bin/sh
# Teach pynfs the attribute ACL_Choice of draft-ietf-nfsv4-acls-update-06
# 5.9.1 at its provisional number (the argument, 94 without one), and add
# the tests.  Run after xdacl-prep.sh, before pynfs is built.
set -eu
N=${1:-94}
X=.pynfs/nfs4.1/xdrdef/nfs4.x
D=$(dirname "$0")
grep -q fattr4_acl_choice $X && exit 0
cat >> $X <<XDR

/* draft-ietf-nfsv4-acls-update-06 5.9.1, provisional number */
struct nfs4acdi {
	uint32_t	acd_offset;
	uint32_t	acd_length;
};
struct nfs4acas {
	bitmap4		aca_bits;
	nfs4acdi	aca_ditems<>;
	opaque		aca_dpool<>;
};
typedef nfs4acas	fattr4_acl_choice;
const FATTR4_ACL_CHOICE		= $N;
XDR
cp $D/st_draft06.py .pynfs/nfs4.1/server41tests/
sed -i 's/"st_courtesy.py",/&\n           "st_draft06.py",/' .pynfs/nfs4.1/server41tests/__init__.py
grep -n 'acl_choice\|ACL_CHOICE' $X
