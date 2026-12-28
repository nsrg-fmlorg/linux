/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _UAPI_LINUX_NFS4_SID_H
#define _UAPI_LINUX_NFS4_SID_H

#include <linux/types.h>

#define NFS4_SID_MAX_SUB	15

/* A Windows security identifier, MS-DTYP 2.4.2.2.  Unused @sub are zero. */
struct nfs4_sid {
	__u8	revision;	/* 1 */
	__u8	num_sub;
	__u8	authority[6];	/* big endian */
	__le32	sub[NFS4_SID_MAX_SUB];
};

/* For PR_SET_NFS4_SIDS */
#define NFS4_SIDS_COMPLETE	0x01	/* no SID of the user is missing */
#define NFS4_SIDS_MAX		4096

#endif /* _UAPI_LINUX_NFS4_SID_H */
