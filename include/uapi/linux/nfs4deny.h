/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * The value of the extended attribute security.nfs4deny.
 */
#ifndef _UAPI_LINUX_NFS4DENY_H
#define _UAPI_LINUX_NFS4DENY_H

#include <linux/types.h>

#define NFS4DENY_VERSION	1
#define NFS4DENY_MAX_ENTRIES	1024

/* e_type */
#define NFS4DENY_ALLOW		0
#define NFS4DENY_DENY		1

/* e_flags */
#define NFS4DENY_FILE_INHERIT	0x1	/* on a directory: for new files */
#define NFS4DENY_DIR_INHERIT	0x2	/* on a directory: for new directories */
#define NFS4DENY_INHERIT_ONLY	0x4	/* not for the directory itself */

/* e_who */
#define NFS4DENY_OWNER		0
#define NFS4DENY_GROUP		1	/* the owning group */
#define NFS4DENY_EVERYONE	2
#define NFS4DENY_NAMED_USER	3	/* e_id is a uid */
#define NFS4DENY_NAMED_GROUP	4	/* e_id is a gid */

/* e_perm: 4 read, 2 write, 1 execute or search, as in a mode */

struct nfs4deny_entry {
	__le16	e_type;
	__le16	e_flags;
	__le16	e_who;
	__le16	e_perm;
	__le32	e_id;		/* 0 unless e_who is a named one */
};

struct nfs4deny_xattr {
	__le32	a_version;
	struct nfs4deny_entry	a_entries[];
};

#endif /* _UAPI_LINUX_NFS4DENY_H */
