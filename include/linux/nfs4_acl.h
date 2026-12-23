/* SPDX-License-Identifier: GPL-2.0 */
/*
 * NFSv4 ACLs (RFC 8881 section 6) in memory, and how a filesystem that has
 * them offers them to the rest of the kernel.
 */
#ifndef _LINUX_NFS4_ACL_H
#define _LINUX_NFS4_ACL_H

#include <linux/types.h>
#include <linux/uidgid.h>

enum nfs4_acl_whotype {
	NFS4_ACL_WHO_NAMED = 0,
	NFS4_ACL_WHO_OWNER,
	NFS4_ACL_WHO_GROUP,
	NFS4_ACL_WHO_EVERYONE,
	NFS4_ACL_WHO_STRING,	/* a name with no local id */
};

enum nfs4_acl_type {
	NFS4ACL_NONE = 0,
	NFS4ACL_ACL,
	NFS4ACL_DACL,
	NFS4ACL_SACL,
};

struct nfs4_ace {
	u32		type;
	u32		flag;
	u32		access_mask;
	int		whotype;
	union {
		kuid_t	who_uid;
		kgid_t	who_gid;
		struct {
			const char	*who_str;
			u32		who_strlen;
		};
	};
};

struct nfs4_acl {
	u32		flag;		/* dacl and sacl only */
	u32		naces;
	struct nfs4_ace	aces[];
};

#endif /* _LINUX_NFS4_ACL_H */
